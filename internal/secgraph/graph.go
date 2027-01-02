// Package secgraph constructs deterministic attack-path graphs spanning
// project -> package -> advisory -> image -> deployment -> runtime workload -> owner
// and renders JSON and escaped Graphviz DOT views.
package secgraph

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const Schema = "parcelot.secgraph.v1"

// Node is one vertex in the unified security graph.
type Node struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"` // project | package | advisory | image | deployment | runtime_workload | owner
	Label    string         `json:"label"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// Edge connects two nodes in the security graph.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"` // depends_on | affected_by | packaged_in | deployed_as | running_as | owned_by
}

// ChainRecord is the flat relational row assembled from store tables.
type ChainRecord struct {
	ProjectID         string
	ProjectName       string
	ScanRequestID     string
	PackageName       string
	PackageVersion    string
	PackagePURL       string
	Ecosystem         string
	VulnerabilityID   string
	Severity          string
	Reachability      string
	ReachabilityTier  string
	KEVExploited      bool
	ImageRef          string
	ImageDigest       string
	AttestationStatus string
	DeploymentName    string
	DeploymentEnv     string
	RuntimeNamespace  string
	RuntimeWorkload   string
	Owner             string
}

// AttackPath is one ranked end-to-end exposure chain with evidence links.
type AttackPath struct {
	ID                string            `json:"id"`
	ProjectID         string            `json:"project_id"`
	ProjectName       string            `json:"project_name"`
	PackageName       string            `json:"package_name"`
	PackageVersion    string            `json:"package_version"`
	PackagePURL       string            `json:"package_purl"`
	Ecosystem         string            `json:"ecosystem"`
	VulnerabilityID   string            `json:"vulnerability_id"`
	Severity          string            `json:"severity"`
	Reachability      string            `json:"reachability"`
	ReachabilityTier  string            `json:"reachability_tier"`
	KEVExploited      bool              `json:"kev_exploited"`
	ProductionExposed bool              `json:"production_exposed"`
	RuntimeLive       bool              `json:"runtime_live"`
	ImageRef          string            `json:"image_ref,omitempty"`
	ImageDigest       string            `json:"image_digest,omitempty"`
	AttestationStatus string            `json:"attestation_status,omitempty"`
	DeploymentName    string            `json:"deployment_name,omitempty"`
	DeploymentEnv     string            `json:"deployment_env,omitempty"`
	RuntimeNamespace  string            `json:"runtime_namespace,omitempty"`
	RuntimeWorkload   string            `json:"runtime_workload,omitempty"`
	Owner             string            `json:"owner,omitempty"`
	RiskScore         int               `json:"risk_score"`
	EvidenceLinks     map[string]string `json:"evidence_links"`
}

// Summary counts key security graph subsets.
type Summary struct {
	TotalPaths               int `json:"total_paths"`
	ReachableProductionPaths int `json:"reachable_production_paths"`
	RuntimeLivePaths         int `json:"runtime_live_paths"`
	KEVPaths                 int `json:"kev_paths"`
	NodeCount                int `json:"node_count"`
	EdgeCount                int `json:"edge_count"`
}

// Filter controls optional graph filtering during Build.
type Filter struct {
	ReachableOnly  bool
	ProductionOnly bool
	KEVOnly        bool
	Owner          string
	Severity       string
	Limit          int
}

// Graph is the serialized parcelot.secgraph.v1 payload.
type Graph struct {
	Schema      string       `json:"schema"`
	GeneratedAt time.Time    `json:"generated_at"`
	Summary     Summary      `json:"summary"`
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	AttackPaths []AttackPath `json:"attack_paths"`
}

func severityRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func isProductionEnv(env string) bool {
	e := strings.ToLower(strings.TrimSpace(env))
	return e == "production" || e == "prod"
}

func scorePath(p AttackPath) int {
	score := severityRank(p.Severity) * 10
	switch p.Reachability {
	case "reachable":
		score += 30
	case "imported":
		score += 10
	}
	if p.KEVExploited {
		score += 40
	}
	if p.ProductionExposed {
		score += 35
	}
	if p.RuntimeLive {
		score += 50
	}
	return score
}

// Build converts relational chain records into a deterministic, deduplicated Graph.
func Build(records []ChainRecord, f Filter, now time.Time) Graph {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	wantSev := severityRank(f.Severity)
	wantOwner := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(f.Owner), "@"))
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	var paths []AttackPath
	for _, r := range records {
		reach := strings.ToLower(strings.TrimSpace(r.Reachability))
		if reach == "" {
			reach = "unknown"
		}
		tier := strings.ToLower(strings.TrimSpace(r.ReachabilityTier))
		if tier == "" {
			tier = "unknown"
		}
		sev := strings.ToUpper(strings.TrimSpace(r.Severity))
		if sev == "" {
			sev = "UNKNOWN"
		}
		if wantSev > 0 && severityRank(sev) < wantSev {
			continue
		}
		if f.ReachableOnly && reach != "reachable" {
			continue
		}
		prod := isProductionEnv(r.DeploymentEnv) || (r.RuntimeWorkload != "" && isProductionEnv(r.RuntimeNamespace))
		if f.ProductionOnly && !prod {
			continue
		}
		if f.KEVOnly && !r.KEVExploited {
			continue
		}
		ownerNorm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.Owner), "@"))
		if wantOwner != "" && ownerNorm != wantOwner {
			continue
		}
		id := fmt.Sprintf("%s|%s|%s|%s|%s|%s", r.ProjectID, r.PackagePURL, r.VulnerabilityID, r.ImageDigest, r.DeploymentName, r.RuntimeWorkload)
		links := map[string]string{
			"project": "/projects/" + r.ProjectID,
		}
		if r.ScanRequestID != "" {
			links["scan"] = "/scans/" + r.ScanRequestID
		}
		if r.PackagePURL != "" {
			links["package_risk"] = "/packages/risk?subject_key=" + r.PackagePURL
		}
		if r.VulnerabilityID != "" {
			links["vulnerability"] = "/vulnerabilities?q=" + r.VulnerabilityID
		}
		if r.DeploymentName != "" || r.RuntimeWorkload != "" {
			links["deployments"] = "/integrations?section=registries"
		}
		p := AttackPath{
			ID:                id,
			ProjectID:         r.ProjectID,
			ProjectName:       r.ProjectName,
			PackageName:       r.PackageName,
			PackageVersion:    r.PackageVersion,
			PackagePURL:       r.PackagePURL,
			Ecosystem:         r.Ecosystem,
			VulnerabilityID:   r.VulnerabilityID,
			Severity:          sev,
			Reachability:      reach,
			ReachabilityTier:  tier,
			KEVExploited:      r.KEVExploited,
			ProductionExposed: prod,
			RuntimeLive:       r.RuntimeWorkload != "",
			ImageRef:          r.ImageRef,
			ImageDigest:       r.ImageDigest,
			AttestationStatus: r.AttestationStatus,
			DeploymentName:    r.DeploymentName,
			DeploymentEnv:     r.DeploymentEnv,
			RuntimeNamespace:  r.RuntimeNamespace,
			RuntimeWorkload:   r.RuntimeWorkload,
			Owner:             r.Owner,
			EvidenceLinks:     links,
		}
		p.RiskScore = scorePath(p)
		paths = append(paths, p)
	}

	sort.Slice(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]
		if a.RuntimeLive != b.RuntimeLive {
			return a.RuntimeLive
		}
		if a.ProductionExposed != b.ProductionExposed {
			return a.ProductionExposed
		}
		if a.KEVExploited != b.KEVExploited {
			return a.KEVExploited
		}
		aReach := a.Reachability == "reachable"
		bReach := b.Reachability == "reachable"
		if aReach != bReach {
			return aReach
		}
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		return a.ID < b.ID
	})

	if len(paths) > limit {
		paths = paths[:limit]
	}

	nodeMap := map[string]Node{}
	edgeMap := map[string]Edge{}
	addNode := func(n Node) {
		if _, ok := nodeMap[n.ID]; !ok {
			nodeMap[n.ID] = n
		}
	}
	addEdge := func(from, to, kind string) {
		key := from + "\x00" + kind + "\x00" + to
		if _, ok := edgeMap[key]; !ok {
			edgeMap[key] = Edge{From: from, To: to, Kind: kind}
		}
	}

	summary := Summary{TotalPaths: len(paths)}
	for _, p := range paths {
		if p.Reachability == "reachable" && p.ProductionExposed {
			summary.ReachableProductionPaths++
		}
		if p.RuntimeLive {
			summary.RuntimeLivePaths++
		}
		if p.KEVExploited {
			summary.KEVPaths++
		}
		projID := "project:" + p.ProjectID
		pkgID := "package:" + p.PackagePURL
		advID := "advisory:" + p.VulnerabilityID
		addNode(Node{ID: projID, Kind: "project", Label: p.ProjectName})
		addNode(Node{ID: pkgID, Kind: "package", Label: p.PackageName + "@" + p.PackageVersion, Metadata: map[string]any{"ecosystem": p.Ecosystem, "purl": p.PackagePURL}})
		addNode(Node{ID: advID, Kind: "advisory", Label: p.VulnerabilityID, Metadata: map[string]any{"severity": p.Severity, "kev": p.KEVExploited, "reachability": p.Reachability, "reachability_tier": p.ReachabilityTier}})
		addEdge(projID, pkgID, "depends_on")
		addEdge(pkgID, advID, "affected_by")

		prev := advID
		if p.ImageDigest != "" {
			imgID := "image:" + p.ImageDigest
			label := p.ImageRef
			if label == "" {
				label = p.ImageDigest
			}
			addNode(Node{ID: imgID, Kind: "image", Label: label, Metadata: map[string]any{"digest": p.ImageDigest, "attestation_status": p.AttestationStatus}})
			addEdge(prev, imgID, "packaged_in")
			prev = imgID
		}
		if p.DeploymentName != "" {
			depID := "deployment:" + p.ProjectID + ":" + p.DeploymentName
			addNode(Node{ID: depID, Kind: "deployment", Label: p.DeploymentName, Metadata: map[string]any{"environment": p.DeploymentEnv}})
			addEdge(prev, depID, "deployed_as")
			prev = depID
		}
		if p.RuntimeWorkload != "" {
			rtID := "runtime:" + p.RuntimeNamespace + "/" + p.RuntimeWorkload
			addNode(Node{ID: rtID, Kind: "runtime_workload", Label: p.RuntimeNamespace + "/" + p.RuntimeWorkload})
			addEdge(prev, rtID, "running_as")
			prev = rtID
		}
		if p.Owner != "" {
			ownID := "owner:" + strings.ToLower(strings.TrimPrefix(p.Owner, "@"))
			addNode(Node{ID: ownID, Kind: "owner", Label: p.Owner})
			addEdge(prev, ownID, "owned_by")
		}
	}

	nodes := make([]Node, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	edges := make([]Edge, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].Kind != edges[j].Kind {
			return edges[i].Kind < edges[j].Kind
		}
		return edges[i].To < edges[j].To
	})

	summary.NodeCount = len(nodes)
	summary.EdgeCount = len(edges)
	if paths == nil {
		paths = []AttackPath{}
	}
	return Graph{
		Schema:      Schema,
		GeneratedAt: now,
		Summary:     summary,
		Nodes:       nodes,
		Edges:       edges,
		AttackPaths: paths,
	}
}

func dotEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "")
	return r.Replace(s)
}

// FormatDOT renders the security graph as escaped Graphviz DOT syntax.
func FormatDOT(g Graph) string {
	var b strings.Builder
	b.WriteString("digraph parcelot_security_graph {\n")
	b.WriteString("  rankdir=LR;\n")
	for _, n := range g.Nodes {
		fmt.Fprintf(&b, "  \"%s\" [label=\"%s (%s)\"];\n", dotEscape(n.ID), dotEscape(n.Label), dotEscape(n.Kind))
	}
	for _, e := range g.Edges {
		fmt.Fprintf(&b, "  \"%s\" -> \"%s\" [label=\"%s\"];\n", dotEscape(e.From), dotEscape(e.To), dotEscape(e.Kind))
	}
	b.WriteString("}\n")
	return b.String()
}
