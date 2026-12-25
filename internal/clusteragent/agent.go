// Package clusteragent discovers running Kubernetes container workloads and
// pushes bounded digest snapshots to Parcelot's cluster-sync API. It runs as a
// small external scheduled agent, never inside parcelot-api.
package clusteragent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/deployments"
	"github.com/dvorinka/parcelot/internal/egress"
)

const (
	InClusterTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	InClusterCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	InClusterNamespace = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
)

// Config configures the Kubernetes discovery agent.
type Config struct {
	APIURL      string
	Token       string
	CAFile      string
	Insecure    bool
	Namespace   string
	Cluster     string
	Source      string
	HTTPTimeout time.Duration
	InCluster   bool
}

// Workload matches the Parcelot cluster-sync API item contract.
type Workload struct {
	Namespace      string     `json:"namespace"`
	Workload       string     `json:"workload"`
	Kind           string     `json:"kind"`
	ImageReference string     `json:"image_reference"`
	Tag            string     `json:"tag,omitempty"`
	Digest         string     `json:"digest,omitempty"`
	Environment    string     `json:"environment"`
	Node           string     `json:"node,omitempty"`
	Source         string     `json:"source"`
	ObservedAt     *time.Time `json:"observed_at,omitempty"`
}

// SyncRequest matches the POST /api/v1/deployments/cluster-sync body.
type SyncRequest struct {
	Cluster   string     `json:"cluster"`
	Source    string     `json:"source"`
	Prune     *bool      `json:"prune,omitempty"`
	Workloads []Workload `json:"workloads"`
}

// SyncResponse captures the API's sync result subset.
type SyncResponse struct {
	Cluster     string `json:"cluster"`
	SyncedCount int    `json:"synced_count"`
	PrunedCount int    `json:"pruned_count"`
}

type podList struct {
	Items []pod `json:"items"`
}

type pod struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName   string `json:"nodeName"`
		Containers []struct {
			Name  string `json:"name"`
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		ContainerStatuses []struct {
			Name    string `json:"name"`
			Image   string `json:"image"`
			ImageID string `json:"imageID"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// DefaultConfigFromEnvironment resolves standard in-cluster Kubernetes
// configuration when flags are not supplied.
func DefaultConfigFromEnvironment() Config {
	cfg := Config{
		APIURL:      strings.TrimSpace(os.Getenv("PARCELOT_KUBE_API_URL")),
		Token:       strings.TrimSpace(os.Getenv("PARCELOT_KUBE_TOKEN")),
		CAFile:      strings.TrimSpace(os.Getenv("PARCELOT_KUBE_CA_FILE")),
		Namespace:   strings.TrimSpace(os.Getenv("PARCELOT_CLUSTER_AGENT_NAMESPACE")),
		Cluster:     strings.TrimSpace(os.Getenv("PARCELOT_CLUSTER_AGENT_CLUSTER")),
		Source:      strings.TrimSpace(os.Getenv("PARCELOT_CLUSTER_AGENT_SOURCE")),
		HTTPTimeout: 20 * time.Second,
	}
	if host, port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")), strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT")); cfg.APIURL == "" && host != "" && port != "" {
		cfg.APIURL = "https://" + host + ":" + port
		cfg.InCluster = true
	}
	if cfg.APIURL != "" && (cfg.InCluster || strings.HasPrefix(cfg.APIURL, "https://")) && cfg.Token == "" {
		if data, err := os.ReadFile(InClusterTokenPath); err == nil {
			cfg.Token = strings.TrimSpace(string(data))
		}
	}
	if cfg.CAFile == "" && cfg.InCluster {
		if _, err := os.Stat(InClusterCAPath); err == nil {
			cfg.CAFile = InClusterCAPath
		}
	}
	if cfg.Namespace == "" && cfg.InCluster {
		if data, err := os.ReadFile(InClusterNamespace); err == nil {
			cfg.Namespace = strings.TrimSpace(string(data))
		}
	}
	if cfg.Cluster == "" {
		cfg.Cluster = "default"
	}
	if cfg.Source == "" {
		cfg.Source = "kubernetes-agent"
	}
	return cfg
}

func newHTTPClient(cfg Config) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.HasPrefix(strings.ToLower(cfg.APIURL), "https://") {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.Insecure} // #nosec G402 - explicit operator opt-in for lab clusters
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("read kube CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("kube CA file contains no valid certificates")
			}
			tlsCfg.RootCAs = pool
		}
		transport.TLSClientConfig = tlsCfg
	}
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: egress.WrapTransport(transport)}, nil
}

// Discover lists running pods and converts each running container image into
// a bounded workload entry with node, namespace, environment and digest facts.
func Discover(ctx context.Context, cfg Config) ([]Workload, error) {
	if strings.TrimSpace(cfg.APIURL) == "" {
		return nil, errors.New("kube API URL is required (set PARCELOT_KUBE_API_URL or run in-cluster)")
	}
	base, err := url.Parse(strings.TrimRight(cfg.APIURL, "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("invalid kube API URL %q", cfg.APIURL)
	}
	path := "/api/v1/pods"
	if ns := strings.TrimSpace(cfg.Namespace); ns != "" {
		path = "/api/v1/namespaces/" + url.PathEscape(ns) + "/pods"
	}
	endpoint := strings.TrimRight(cfg.APIURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	client, err := newHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("kube API pods list: %d %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	var listed podList
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&listed); err != nil {
		return nil, fmt.Errorf("decode kube pod list: %w", err)
	}
	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		source = "kubernetes-agent"
	}
	now := time.Now().UTC()
	observed := now
	out := make([]Workload, 0, len(listed.Items))
	seen := map[string]bool{}
	for _, p := range listed.Items {
		if p.Status.Phase != "" && p.Status.Phase != "Running" {
			continue
		}
		workload := strings.TrimSpace(p.Metadata.Name)
		kind := "Pod"
		if len(p.Metadata.OwnerReferences) > 0 {
			owner := p.Metadata.OwnerReferences[0]
			if name := strings.TrimSpace(owner.Name); name != "" {
				workload = name
			}
			if k := strings.TrimSpace(owner.Kind); k != "" {
				kind = k
			}
		}
		if workload == "" {
			continue
		}
		imageIDByName := map[string]string{}
		for _, st := range p.Status.ContainerStatuses {
			imageIDByName[st.Name] = st.ImageID
		}
		env := deployments.ClassifyEnvironment(
			p.Metadata.Namespace,
			p.Metadata.Labels["environment"],
			p.Metadata.Labels["env"],
			p.Metadata.Labels["app.kubernetes.io/environment"],
		)
		for _, ct := range p.Spec.Containers {
			image := strings.TrimSpace(ct.Image)
			if image == "" {
				continue
			}
			key := workload + "\x00" + kind + "\x00" + image
			if seen[key] {
				continue
			}
			seen[key] = true
			digest := extractDigest(imageIDByName[ct.Name])
			if digest == "" {
				digest = extractDigest(image)
			}
			out = append(out, Workload{
				Namespace:      strings.TrimSpace(p.Metadata.Namespace),
				Workload:       workload,
				Kind:           kind,
				ImageReference: image,
				Digest:         digest,
				Environment:    env,
				Node:           strings.TrimSpace(p.Spec.NodeName),
				Source:         source,
				ObservedAt:     &observed,
			})
		}
	}
	return out, nil
}

var sha256DigestPattern = regexp.MustCompile(`sha256:[0-9a-f]{64}`)

func extractDigest(raw string) string {
	m := sha256DigestPattern.FindString(strings.ToLower(strings.TrimSpace(raw)))
	return m
}

// BuildSyncRequest wraps discovered workloads in the Parcelot cluster-sync
// payload shape.
func BuildSyncRequest(cfg Config, workloads []Workload, prune bool) SyncRequest {
	cluster := strings.TrimSpace(cfg.Cluster)
	if cluster == "" {
		cluster = "default"
	}
	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		source = "kubernetes-agent"
	}
	if workloads == nil {
		workloads = []Workload{}
	}
	return SyncRequest{Cluster: cluster, Source: source, Prune: &prune, Workloads: workloads}
}

// Push posts one snapshot to the authenticated Parcelot control plane.
func Push(ctx context.Context, apiBaseURL, token string, reqBody SyncRequest) (SyncResponse, error) {
	base := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if base == "" {
		return SyncResponse{}, errors.New("parcelot API URL is required")
	}
	if strings.TrimSpace(token) == "" {
		return SyncResponse{}, errors.New("parcelot API token is required")
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return SyncResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/deployments/cluster-sync", strings.NewReader(string(payload)))
	if err != nil {
		return SyncResponse{}, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	client := &http.Client{Timeout: 30 * time.Second, Transport: egress.WrapTransport(transport)}
	resp, err := client.Do(httpReq)
	if err != nil {
		return SyncResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return SyncResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SyncResponse{}, fmt.Errorf("cluster sync failed: %d %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out SyncResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return SyncResponse{}, fmt.Errorf("decode cluster sync response: %w", err)
	}
	return out, nil
}
