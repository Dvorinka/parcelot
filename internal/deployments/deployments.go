// Package deployments extracts container workloads and their environments
// from repository Docker Compose and Kubernetes configuration files.
package deployments

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// Deployment is one workload/container image reference found in repository
// configuration.
type Deployment struct {
	SourcePath      string `json:"source_path"`
	Workload        string `json:"workload"`
	Environment     string `json:"environment"`
	ImageReference  string `json:"image_reference"`
	ImageRepository string `json:"image_repository"`
	ImageTag        string `json:"image_tag"`
	ImageDigest     string `json:"image_digest"`
}

type composeDocument struct {
	Services map[string]struct {
		Image       string `yaml:"image"`
		Environment any    `yaml:"environment"`
	} `yaml:"services"`
}

type k8sPodSpec struct {
	Containers     []k8sContainer `yaml:"containers"`
	InitContainers []k8sContainer `yaml:"initContainers"`
}

type k8sContainer struct {
	Name  string `yaml:"name"`
	Image string `yaml:"image"`
}

type k8sMetadata struct {
	Name        string            `yaml:"name"`
	Namespace   string            `yaml:"namespace"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

type k8sDocument struct {
	APIVersion string      `yaml:"apiVersion"`
	Kind       string      `yaml:"kind"`
	Metadata   k8sMetadata `yaml:"metadata"`
	Spec       struct {
		Containers     []k8sContainer `yaml:"containers"`
		InitContainers []k8sContainer `yaml:"initContainers"`
		Template       struct {
			Metadata k8sMetadata `yaml:"metadata"`
			Spec     k8sPodSpec  `yaml:"spec"`
		} `yaml:"template"`
		JobTemplate struct {
			Spec struct {
				Template struct {
					Metadata k8sMetadata `yaml:"metadata"`
					Spec     k8sPodSpec  `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		} `yaml:"jobTemplate"`
	} `yaml:"spec"`
}

var envTokenRe = regexp.MustCompile(`[a-z]+`)

// ClassifyEnvironment maps free-form labels, namespaces, filenames and env
// values onto production, staging, development or unknown.
func ClassifyEnvironment(texts ...string) string {
	joined := strings.ToLower(strings.Join(texts, " "))
	tokens := envTokenRe.FindAllString(joined, -1)
	for _, token := range tokens {
		switch token {
		case "prod", "production", "prd", "live":
			return "production"
		}
	}
	for _, token := range tokens {
		switch token {
		case "stage", "staging", "stg", "preprod", "uat":
			return "staging"
		}
	}
	for _, token := range tokens {
		switch token {
		case "dev", "development", "test", "testing", "qa", "local", "sandbox", "preview":
			return "development"
		}
	}
	return "unknown"
}

// ParseImage splits an image reference into repository, tag and digest.
// References may include a registry host and port.
func ParseImage(reference string) (repository, tag, digest string) {
	ref := strings.TrimSpace(reference)
	if ref == "" {
		return "", "", ""
	}
	if idx := strings.Index(ref, "@"); idx >= 0 {
		digest = strings.TrimSpace(ref[idx+1:])
		ref = ref[:idx]
	}
	lastSlash := strings.LastIndex(ref, "/")
	if idx := strings.LastIndex(ref, ":"); idx > lastSlash {
		tag = ref[idx+1:]
		ref = ref[:idx]
	}
	return strings.TrimSpace(ref), strings.TrimSpace(tag), strings.TrimSpace(digest)
}

// ParseConfig parses one repository config file. It returns nil when the file
// is not a recognized compose or Kubernetes deployment document.
func ParseConfig(filePath, content string) []Deployment {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	if isComposePath(filePath) {
		if out := parseCompose(filePath, content); len(out) > 0 {
			return out
		}
		return nil
	}
	if out := parseKubernetes(filePath, content); len(out) > 0 {
		return out
	}
	return nil
}

func isComposePath(filePath string) bool {
	name := strings.ToLower(path.Base(strings.ReplaceAll(filePath, "\\", "/")))
	return name == "compose.yml" || name == "compose.yaml" ||
		(name == "docker-compose.yml" || name == "docker-compose.yaml" ||
			strings.HasPrefix(name, "docker-compose.") ||
			strings.HasPrefix(name, "compose.")) &&
			(strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml"))
}

func parseCompose(filePath, content string) []Deployment {
	var doc composeDocument
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	names := make([]string, 0, len(doc.Services))
	for name := range doc.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	out := []Deployment{}
	fileEnv := ClassifyEnvironment(filePath)
	for _, name := range names {
		svc := doc.Services[name]
		image := strings.TrimSpace(svc.Image)
		if image == "" {
			continue
		}
		env := composeEnvironment(fileEnv, svc.Environment)
		repo, tag, digest := ParseImage(image)
		out = append(out, Deployment{
			SourcePath: filePath, Workload: "compose/" + name, Environment: env,
			ImageReference: image, ImageRepository: repo, ImageTag: tag, ImageDigest: digest,
		})
	}
	return out
}

func composeEnvironment(fileEnv string, raw any) string {
	env := fileEnv
	values := map[string]string{}
	switch v := raw.(type) {
	case map[string]any:
		for k, val := range v {
			values[strings.ToLower(k)] = strings.TrimSpace(toString(val))
		}
	case []any:
		for _, item := range v {
			entry := toString(item)
			if k, val, ok := strings.Cut(entry, "="); ok {
				values[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(val)
			}
		}
	case map[string]string:
		for k, val := range v {
			values[strings.ToLower(k)] = val
		}
	}
	for _, key := range []string{"environment", "app_env", "node_env", "rails_env", "env", "deploy_env"} {
		if val := values[key]; val != "" {
			if classified := ClassifyEnvironment(val); classified != "unknown" {
				return classified
			}
		}
	}
	return env
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func parseKubernetes(filePath, content string) []Deployment {
	docs := splitYAMLDocuments(content)
	out := []Deployment{}
	fileEnv := ClassifyEnvironment(filePath)
	for _, raw := range docs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var doc k8sDocument
		if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
			continue
		}
		kind := strings.TrimSpace(doc.Kind)
		if kind == "" {
			continue
		}
		var containers []k8sContainer
		switch strings.ToLower(kind) {
		case "pod":
			containers = append(containers, doc.Spec.Containers...)
			containers = append(containers, doc.Spec.InitContainers...)
		case "deployment", "statefulset", "daemonset", "replicaset", "replicationcontroller", "job":
			containers = append(containers, doc.Spec.Template.Spec.Containers...)
			containers = append(containers, doc.Spec.Template.Spec.InitContainers...)
		case "cronjob":
			containers = append(containers, doc.Spec.JobTemplate.Spec.Template.Spec.Containers...)
			containers = append(containers, doc.Spec.JobTemplate.Spec.Template.Spec.InitContainers...)
		default:
			continue
		}
		if len(containers) == 0 {
			continue
		}
		metadata := doc.Metadata
		if metadata.Name == "" {
			metadata = doc.Spec.Template.Metadata
		}
		envTexts := []string{fileEnv, metadata.Namespace}
		for k, v := range metadata.Labels {
			switch strings.ToLower(k) {
			case "environment", "env", "app.kubernetes.io/environment", "deployment.environment":
				envTexts = append(envTexts, v)
			}
		}
		for k, v := range metadata.Annotations {
			switch strings.ToLower(k) {
			case "environment", "env", "deployment.environment":
				envTexts = append(envTexts, v)
			}
		}
		env := ClassifyEnvironment(envTexts...)
		workload := strings.ToLower(kind)
		if metadata.Name != "" {
			workload += "/" + metadata.Name
		}
		for _, container := range containers {
			image := strings.TrimSpace(container.Image)
			if image == "" {
				continue
			}
			repo, tag, digest := ParseImage(image)
			item := Deployment{
				SourcePath: filePath, Workload: workload, Environment: env,
				ImageReference: image, ImageRepository: repo, ImageTag: tag, ImageDigest: digest,
			}
			out = append(out, item)
		}
	}
	return out
}

func splitYAMLDocuments(content string) []string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	docs := []string{}
	cur := []string{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" || trimmed == "..." {
			if len(cur) > 0 {
				docs = append(docs, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		docs = append(docs, strings.Join(cur, "\n"))
	}
	return docs
}
