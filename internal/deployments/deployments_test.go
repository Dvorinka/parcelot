package deployments

import "testing"

func TestParseImage(t *testing.T) {
	cases := []struct{ ref, repo, tag, digest string }{
		{"ghcr.io/acme/web:1.2.3", "ghcr.io/acme/web", "1.2.3", ""},
		{"ghcr.io/acme/web@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "ghcr.io/acme/web", "", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{"localhost:5000/team/app:latest", "localhost:5000/team/app", "latest", ""},
		{"nginx", "nginx", "", ""},
	}
	for _, tc := range cases {
		repo, tag, digest := ParseImage(tc.ref)
		if repo != tc.repo || tag != tc.tag || digest != tc.digest {
			t.Errorf("ParseImage(%q) = %q %q %q, want %q %q %q", tc.ref, repo, tag, digest, tc.repo, tc.tag, tc.digest)
		}
	}
}

func TestParseDockerComposeDeployment(t *testing.T) {
	content := `
services:
  web:
    image: ghcr.io/acme/web:1.4.0
    environment:
      NODE_ENV: production
  worker:
    image: ghcr.io/acme/worker:1.4.0
`
	got := ParseConfig("deploy/docker-compose.prod.yml", content)
	if len(got) != 2 {
		t.Fatalf("deployments = %#v, want 2", got)
	}
	byWorkload := map[string]Deployment{}
	for _, d := range got {
		byWorkload[d.Workload] = d
	}
	web := byWorkload["compose/web"]
	if web.Environment != "production" || web.ImageRepository != "ghcr.io/acme/web" || web.ImageTag != "1.4.0" || web.SourcePath != "deploy/docker-compose.prod.yml" {
		t.Fatalf("web deployment = %#v", web)
	}
	if got := ClassifyEnvironment("docker-compose.yml"); got != "unknown" {
		t.Fatalf("staging/development classification = %q", got)
	}
	if got := ClassifyEnvironment("docker-compose.staging.yml"); got != "staging" {
		t.Fatalf("staging classification = %q", got)
	}
}

func TestParseKubernetesDeployments(t *testing.T) {
	content := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  labels:
    app: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: ghcr.io/acme/web:2.0.0
      initContainers:
        - name: migrate
          image: ghcr.io/acme/migrate@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: api
  namespace: staging
spec:
  template:
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:2.0.0
`
	got := ParseConfig("k8s/web.yaml", content)
	if len(got) != 3 {
		t.Fatalf("deployments = %#v, want 3", got)
	}
	if got[0].Environment != "production" || got[0].ImageDigest != "" || got[0].Workload != "deployment/web" {
		t.Fatalf("web = %#v", got[0])
	}
	if got[1].Environment != "production" || got[1].ImageDigest == "" {
		t.Fatalf("migrate = %#v", got[1])
	}
	if got[2].Environment != "staging" || got[2].Workload != "statefulset/api" {
		t.Fatalf("api = %#v", got[2])
	}
	if nl := ParseConfig("README.md", "# not a deployment"); nl != nil {
		t.Fatalf("non-YAML config should produce no deployments: %#v", nl)
	}
}
