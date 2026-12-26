package clusteragent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoverMapsRunningPodWorkloads(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/pods" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer kube-token" {
			t.Fatalf("missing kube bearer: %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{
						"name": "web-7d9f-abc", "namespace": "shop-production",
						"labels":          map[string]string{"app": "web", "environment": "production"},
						"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f"}},
					},
					"spec": map[string]any{
						"nodeName": "node-1",
						"containers": []map[string]string{
							{"name": "web", "image": "ghcr.io/acme/web:1.4.2"},
							{"name": "sidecar", "image": "ghcr.io/acme/web:1.4.2"},
						},
					},
					"status": map[string]any{
						"phase": "Running",
						"containerStatuses": []map[string]string{
							{"name": "web", "image": "ghcr.io/acme/web:1.4.2", "imageID": "docker-pullable://ghcr.io/acme/web@" + digest},
						},
					},
				},
				{
					"metadata": map[string]any{"name": "done-job", "namespace": "shop-production"},
					"spec":     map[string]any{"containers": []map[string]string{{"name": "job", "image": "busybox:1"}}},
					"status":   map[string]any{"phase": "Succeeded"},
				},
			},
		})
	}))
	defer kube.Close()
	cfg := Config{APIURL: kube.URL, Token: "kube-token", Cluster: "prod", Source: "kube-agent"}
	workloads, err := Discover(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(workloads) != 1 {
		t.Fatalf("workloads = %d, want 1: %+v", len(workloads), workloads)
	}
	w := workloads[0]
	if w.Workload != "web-7d9f" || w.Kind != "ReplicaSet" || w.Namespace != "shop-production" {
		t.Fatalf("unexpected workload identity: %+v", w)
	}
	if w.ImageReference != "ghcr.io/acme/web:1.4.2" || w.Digest != digest || w.Node != "node-1" {
		t.Fatalf("unexpected image fields: %+v", w)
	}
	if w.Environment != "production" || w.Source != "kube-agent" || w.ObservedAt == nil {
		t.Fatalf("unexpected metadata: %+v", w)
	}
}

func TestPushPostsSnapshotAndChecksAuth(t *testing.T) {
	var got SyncRequest
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/deployments/cluster-sync" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer parcelot-token" {
			t.Fatalf("auth = %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cluster": got.Cluster, "synced_count": len(got.Workloads), "pruned_count": 1})
	}))
	defer api.Close()
	reqBody := BuildSyncRequest(Config{Cluster: "prod", Source: "agent"}, []Workload{{Workload: "web", ImageReference: "nginx:1.27"}}, true)
	res, err := Push(context.Background(), api.URL, "parcelot-token", reqBody)
	if err != nil {
		t.Fatal(err)
	}
	if res.SyncedCount != 1 || res.PrunedCount != 1 || got.Cluster != "prod" || len(got.Workloads) != 1 {
		t.Fatalf("unexpected push result: %+v payload=%+v", res, got)
	}
	if _, err := Push(context.Background(), api.URL, "", reqBody); err == nil {
		t.Fatal("empty API token must fail")
	}
	if _, err := Discover(context.Background(), Config{}); err == nil {
		t.Fatal("empty kube API URL must fail")
	}
}
