package shield

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	PolicySchema = "parcelot.shield.policy.v1"
	FeedSchema   = "parcelot.shield.feeds.v1"
	CacheSchema  = "parcelot.shield.cache.v1"
	AuditSchema  = "parcelot.shield.audit.v1"

	DecisionAllow = "allow"
	DecisionWarn  = "warn"
	DecisionBlock = "block"

	DecisionBudgetP95 = 50 * time.Millisecond
)

// Policy is the local install-gate policy. Org policy/overrides build on this
// in P22-06; this struct carries local allow/warn/block lists, signal mapping,
// feed paths and fail-mode behavior.
type Policy struct {
	Schema          string   `json:"schema"`
	BlockSignals    []string `json:"block_signals"`
	WarnSignals     []string `json:"warn_signals"`
	Allow           []string `json:"allow"`
	Block           []string `json:"block"`
	Warn            []string `json:"warn"`
	Feeds           []string `json:"feeds"`
	FailOpen        bool     `json:"fail_open"`
	CacheTTLSeconds int      `json:"cache_ttl_seconds"`
}

// DefaultPolicy enables malicious/dependency-confusion blocks, advisory/risk
// warnings, fail-closed behavior, a 24h cache TTL and registry default lists.
func DefaultPolicy() Policy {
	return Policy{
		Schema: PolicySchema,
		BlockSignals: []string{
			"pkg.malware.feed",
			"pkg.dependency-confusion.indicator",
		},
		WarnSignals: []string{
			"pkg.advisory.match",
			"pkg.install-script.present",
			"pkg.age.version-burst",
			"pkg.maintainer.ownership-change",
			"pkg.typosquat.distance",
			"pkg.provenance.repository",
			"pkg.payload.obfuscated-or-binary",
			"pkg.license.policy",
		},
		Allow:           []string{},
		Block:           []string{},
		Warn:            []string{},
		Feeds:           []string{},
		FailOpen:        false,
		CacheTTLSeconds: 86400,
	}
}

// LoadPolicy reads a JSON policy file merged over DefaultPolicy.
func LoadPolicy(path string) (Policy, error) {
	policy := DefaultPolicy()
	if strings.TrimSpace(path) == "" {
		return policy, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read shield policy %s: %w", path, err)
	}
	var override Policy
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&override); err != nil {
		return Policy{}, fmt.Errorf("parse shield policy %s: %w", path, err)
	}
	if override.Schema != "" && override.Schema != PolicySchema {
		return Policy{}, fmt.Errorf("unsupported shield policy schema %q", override.Schema)
	}
	policy.Schema = PolicySchema
	if override.BlockSignals != nil {
		policy.BlockSignals = override.BlockSignals
	}
	if override.WarnSignals != nil {
		policy.WarnSignals = override.WarnSignals
	}
	if override.Allow != nil {
		policy.Allow = override.Allow
	}
	if override.Block != nil {
		policy.Block = override.Block
	}
	if override.Warn != nil {
		policy.Warn = override.Warn
	}
	if override.Feeds != nil {
		policy.Feeds = override.Feeds
	}
	if override.FailOpen {
		policy.FailOpen = true
	}
	if override.CacheTTLSeconds != 0 {
		if override.CacheTTLSeconds < 1 || override.CacheTTLSeconds > 30*86400 {
			return Policy{}, errors.New("cache_ttl_seconds must be between 1 and 2592000")
		}
		policy.CacheTTLSeconds = override.CacheTTLSeconds
	}
	if len(policy.BlockSignals) > 64 || len(policy.WarnSignals) > 64 || len(policy.Allow) > 512 || len(policy.Block) > 512 || len(policy.Warn) > 512 || len(policy.Feeds) > 32 {
		return Policy{}, errors.New("shield policy list exceeds bounds")
	}
	return policy, nil
}

func policyMatch(patterns []string, pkg Package) bool {
	candidates := []string{
		pkg.PURL, pkg.Spec, pkg.Name, pkg.Name + "@" + pkg.Version,
		pkg.Ecosystem + "/" + pkg.Name, pkg.Ecosystem + "/" + pkg.Name + "@" + pkg.Version,
	}
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		for _, candidate := range candidates {
			if candidate != "" && strings.EqualFold(pattern, candidate) {
				return true
			}
		}
	}
	return false
}

// FeedItem is one local malicious/blocked package entry.
type FeedItem struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	ID        string `json:"id"`
	Source    string `json:"source"`
	License   string `json:"license"`
	Severity  string `json:"severity,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

// Feed is a local offline malicious-package feed document.
type Feed struct {
	Schema string     `json:"schema"`
	Items  []FeedItem `json:"items"`
}

// LoadFeed reads and validates one local feed file.
func LoadFeed(path string) (Feed, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Feed{}, fmt.Errorf("read shield feed %s: %w", path, err)
	}
	var feed Feed
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&feed); err != nil {
		return Feed{}, fmt.Errorf("parse shield feed %s: %w", path, err)
	}
	if feed.Schema != FeedSchema {
		return Feed{}, fmt.Errorf("unsupported shield feed schema %q", feed.Schema)
	}
	if len(feed.Items) == 0 || len(feed.Items) > 100000 {
		return Feed{}, errors.New("shield feed must contain 1-100000 items")
	}
	for i, item := range feed.Items {
		if strings.TrimSpace(item.Name) == "" || len(item.Name) > 214 || strings.TrimSpace(item.ID) == "" ||
			strings.TrimSpace(item.Source) == "" || len(item.Source) > 120 {
			return Feed{}, fmt.Errorf("shield feed item %d is missing name, id or source", i)
		}
		if item.Ecosystem != "" && item.Ecosystem != "npm" && item.Ecosystem != "pypi" && item.Ecosystem != "cargo" &&
			item.Ecosystem != "golang" && item.Ecosystem != "gem" && item.Ecosystem != "composer" &&
			item.Ecosystem != "nuget" && item.Ecosystem != "pub" {
			return Feed{}, fmt.Errorf("shield feed item %d has unsupported ecosystem %q", i, item.Ecosystem)
		}
	}
	return feed, nil
}

// FeedMatch describes one local feed entry that matched a package.
type FeedMatch struct {
	Item FeedItem
	Path string
}

func matchFeeds(feeds []FeedMatch, pkg Package) *FeedMatch {
	for i := range feeds {
		item := feeds[i].Item
		if item.Ecosystem != "" && item.Ecosystem != pkg.Ecosystem {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(item.Name), pkg.Name) {
			continue
		}
		if item.Version != "" && item.Version != "*" && pkg.Version != "" && item.Version != pkg.Version {
			continue
		}
		return &feeds[i]
	}
	return nil
}

// Signal is one package risk signal returned by the control plane.
type Signal struct {
	SignalID    string         `json:"signal_id"`
	Severity    string         `json:"severity"`
	Confidence  string         `json:"confidence"`
	Title       string         `json:"title"`
	Explanation string         `json:"explanation"`
	License     string         `json:"license"`
	Detail      map[string]any `json:"detail"`
}

// Decision is the install-gate verdict for one package.
type Decision struct {
	Decision   string   `json:"decision"`
	Reason     string   `json:"reason"`
	Signals    []string `json:"signals"`
	Source     string   `json:"source"`
	Package    Package  `json:"package"`
	Override   bool     `json:"override,omitempty"`
	PolicyFile string   `json:"policy_file,omitempty"`
}

// CachedDecision is one signed offline cache entry.
type CachedDecision struct {
	Decision   string    `json:"decision"`
	Reason     string    `json:"reason"`
	Signals    []string  `json:"signals"`
	Source     string    `json:"source"`
	ObservedAt time.Time `json:"observed_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type cachePayload struct {
	Schema    string                    `json:"schema"`
	Decisions map[string]CachedDecision `json:"decisions"`
}

type cacheFile struct {
	Schema    string `json:"schema"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// DecisionCache is an Ed25519-signed local decision cache.
type DecisionCache struct {
	Path    string
	KeyPath string
}

func (c DecisionCache) EnsureKey() (ed25519.PrivateKey, error) {
	if strings.TrimSpace(c.KeyPath) == "" {
		return nil, errors.New("shield cache key path is required")
	}
	if raw, err := os.ReadFile(c.KeyPath); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("shield cache key is not valid PEM")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse shield cache key: %w", err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("shield cache key is not Ed25519")
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(c.KeyPath), 0o700); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	tmp := c.KeyPath + ".tmp"
	if err := os.WriteFile(tmp, pemBytes, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, c.KeyPath); err != nil {
		return nil, err
	}
	return priv, nil
}

func (c DecisionCache) Load(now time.Time) (map[string]CachedDecision, error) {
	raw, err := os.ReadFile(c.Path)
	if os.IsNotExist(err) {
		return map[string]CachedDecision{}, nil
	}
	if err != nil {
		return nil, err
	}
	var file cacheFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("parse shield decision cache: %w", err)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(file.Payload)
	if err != nil || len(payloadBytes) == 0 {
		return nil, errors.New("shield decision cache payload is invalid")
	}
	if file.Schema != CacheSchema || len(payloadBytes) == 0 {
		return nil, errors.New("shield decision cache schema or payload is invalid")
	}
	priv, err := c.EnsureKey()
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	signature, err := base64.StdEncoding.DecodeString(file.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(pub, payloadBytes, signature) {
		return nil, errors.New("shield decision cache signature verification failed")
	}
	var payload cachePayload
	decoder = json.NewDecoder(bytes.NewReader(payloadBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode shield decision cache payload: %w", err)
	}
	if payload.Schema != CacheSchema || payload.Decisions == nil {
		return nil, errors.New("shield decision cache payload is invalid")
	}
	out := map[string]CachedDecision{}
	for key, entry := range payload.Decisions {
		if entry.Decision != DecisionAllow && entry.Decision != DecisionWarn && entry.Decision != DecisionBlock {
			continue
		}
		if entry.ExpiresAt.After(now) {
			out[key] = entry
		}
	}
	return out, nil
}

func (c DecisionCache) Save(decisions map[string]CachedDecision) error {
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o700); err != nil {
		return err
	}
	priv, err := c.EnsureKey()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(cachePayload{Schema: CacheSchema, Decisions: decisions})
	if err != nil {
		return err
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	encoded, err := json.MarshalIndent(cacheFile{Schema: CacheSchema, Payload: base64.StdEncoding.EncodeToString(payload), Signature: signature}, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	tmp := c.Path + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.Path)
}

// Options configures one gate run.
type Options struct {
	Policy        Policy
	PolicyFile    string
	Feeds         []Feed
	Cache         DecisionCache
	Offline       bool
	FailOpen      bool
	Allow         []string // explicit one-off overrides (audited)
	BaseURL       string
	Token         string
	HTTPClient    *http.Client
	AuditFile     string
	Now           func() time.Time
	SyncAudit     bool
	ClientVersion string
}

// Event is one auditable shield decision record.
type Event struct {
	Schema         string    `json:"schema"`
	OccurredAt     time.Time `json:"occurred_at"`
	Manager        string    `json:"manager"`
	Ecosystem      string    `json:"ecosystem"`
	PackageName    string    `json:"package_name"`
	PackageVersion string    `json:"package_version"`
	PURL           string    `json:"purl"`
	Decision       string    `json:"decision"`
	Reason         string    `json:"reason"`
	Signals        []string  `json:"signals"`
	Source         string    `json:"source"`
	Offline        bool      `json:"offline"`
	FailOpen       bool      `json:"fail_open"`
	Override       bool      `json:"override,omitempty"`
	PolicyFile     string    `json:"policy_file,omitempty"`
	ClientVersion  string    `json:"client_version,omitempty"`
}

// Gate evaluates package risk decisions and records audit events locally and
// optionally through the control-plane event endpoint.
type Gate struct {
	opts       Options
	feeds      []FeedMatch
	now        time.Time
	cacheReady bool
	cache      map[string]CachedDecision
	cacheErr   error
}

// NewGate prepares policy/feed matching state.
func NewGate(opts Options) (*Gate, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Policy.Schema == "" {
		opts.Policy = DefaultPolicy()
	}
	if opts.Policy.CacheTTLSeconds <= 0 {
		opts.Policy.CacheTTLSeconds = 86400
	}
	if opts.FailOpen {
		opts.Policy.FailOpen = true
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 1500 * time.Millisecond}
	}
	gate := &Gate{opts: opts, now: opts.Now().UTC()}
	// Explicit Feeds passed by caller are already loaded into memory.
	for _, feed := range opts.Feeds {
		for _, item := range feed.Items {
			gate.feeds = append(gate.feeds, FeedMatch{Item: item})
		}
	}
	return gate, nil
}

// Decide evaluates one package using local policy/feed, signed cache, and
// online API risk signals. Warm cache/local decisions stay in-memory cost.
func (g *Gate) Decide(ctx context.Context, pkg Package) (Decision, error) {
	decision := Decision{Package: pkg, Source: "local-policy", PolicyFile: g.opts.PolicyFile}
	if policyMatch(g.opts.Policy.Block, pkg) {
		decision.Decision = DecisionBlock
		decision.Reason = "package is explicitly blocked by local shield policy"
		decision.Source = "policy"
		return decision, nil
	}
	explicitAllow := append([]string{}, g.opts.Policy.Allow...)
	explicitAllow = append(explicitAllow, g.opts.Allow...)
	if policyMatch(explicitAllow, pkg) {
		decision.Decision = DecisionAllow
		decision.Override = true
		decision.Reason = "package is explicitly allowed by local shield policy or command override"
		decision.Source = "policy"
		return decision, nil
	}
	baselineWarn := policyMatch(g.opts.Policy.Warn, pkg)
	if match := matchFeeds(g.feeds, pkg); match != nil {
		decision.Decision = DecisionBlock
		decision.Source = "local-feed"
		decision.Signals = []string{"pkg.malware.feed"}
		decision.Reason = fmt.Sprintf("local malicious feed %s entry %s (%s, license %s): %s",
			match.Item.Source, match.Item.ID, match.Item.Name, match.Item.License, match.Item.Summary)
		return decision, nil
	}
	// Local policy signal lists are evaluated on API signals; cache is next.
	cacheDecision, cacheErr := g.lookupCache(pkg)
	if cacheErr != nil && cacheDecision == nil {
		// Invalid cache signature must not be trusted; degrade to online or
		// fail mode below.
		decision.Reason = ""
	}
	if cacheDecision != nil {
		decision = *cacheDecision
		decision.Package = pkg
		decision.PolicyFile = g.opts.PolicyFile
		decision.Source = "cache"
		if baselineWarn && decision.Decision == DecisionAllow {
			decision.Decision = DecisionWarn
			decision.Reason = "package is on the local shield warn list"
			decision.Source = "policy"
		}
		return decision, nil
	}
	if g.opts.Offline {
		return g.failDecision(pkg, baselineWarn, "offline mode and no valid signed decision cache entry", ""), nil
	}
	signals, apiErr := g.fetchAPISignals(ctx, pkg)
	if apiErr != nil {
		return g.failDecision(pkg, baselineWarn, "control plane lookup failed: "+sanitizeError(apiErr), ""), nil
	}
	verdict, reason, ids := evaluateSignals(g.opts.Policy, pkg, signals)
	if baselineWarn && verdict == DecisionAllow {
		verdict = DecisionWarn
		reason = "package is on the local shield warn list"
	}
	decision = Decision{
		Decision: verdict, Reason: reason, Signals: ids, Source: "api",
		Package: pkg, PolicyFile: g.opts.PolicyFile,
	}
	g.storeCache(pkg, decision)
	return decision, nil
}

func sanitizeError(err error) string {
	message := strings.ReplaceAll(err.Error(), "\n", " ")
	if len(message) > 200 {
		message = message[:200]
	}
	return message
}

func (g *Gate) failDecision(pkg Package, baselineWarn bool, cause, source string) Decision {
	failOpen := g.opts.Policy.FailOpen
	decision := Decision{Package: pkg, PolicyFile: g.opts.PolicyFile, Source: "fail-mode"}
	if failOpen {
		decision.Decision = DecisionAllow
		decision.Reason = cause + "; fail-open allowed continuation"
	} else {
		decision.Decision = DecisionBlock
		decision.Reason = cause + "; fail-closed blocked install"
	}
	if baselineWarn && failOpen {
		decision.Decision = DecisionWarn
		decision.Reason = "package is on the local shield warn list; " + cause + "; fail-open allowed continuation"
		decision.Source = "policy"
	}
	return decision
}

func evaluateSignals(policy Policy, pkg Package, signals []Signal) (string, string, []string) {
	ids := []string{}
	blockReason := ""
	warnReason := ""
	for _, signal := range signals {
		id := strings.TrimSpace(signal.SignalID)
		if id == "" {
			continue
		}
		ids = append(ids, id)
		if stringInList(policy.BlockSignals, id) {
			if blockReason == "" {
				blockReason = fmt.Sprintf("blocked by signal %s (%s): %s", id, signal.Severity, signal.Explanation)
			}
			continue
		}
		if stringInList(policy.WarnSignals, id) {
			if warnReason == "" {
				warnReason = fmt.Sprintf("warning from signal %s (%s): %s", id, signal.Severity, signal.Explanation)
			}
			continue
		}
		switch strings.ToLower(signal.Severity) {
		case "critical":
			if blockReason == "" {
				blockReason = fmt.Sprintf("blocked by critical signal %s: %s", id, signal.Explanation)
			}
		case "high", "medium":
			if warnReason == "" {
				warnReason = fmt.Sprintf("warning from %s signal %s: %s", signal.Severity, id, signal.Explanation)
			}
		}
	}
	sort.Strings(ids)
	if blockReason != "" {
		return DecisionBlock, blockReason, ids
	}
	if warnReason != "" {
		return DecisionWarn, warnReason, ids
	}
	if len(ids) > 0 {
		return DecisionWarn, "package risk signals present: " + strings.Join(ids, ", "), ids
	}
	_ = pkg
	return DecisionAllow, "no blocking or warning signals", ids
}

func stringInList(list []string, value string) bool {
	for _, candidate := range list {
		if strings.EqualFold(strings.TrimSpace(candidate), value) {
			return true
		}
	}
	return false
}

func (g *Gate) fetchAPISignals(ctx context.Context, pkg Package) ([]Signal, error) {
	base := strings.TrimRight(strings.TrimSpace(g.opts.BaseURL), "/")
	if base == "" || strings.TrimSpace(g.opts.Token) == "" {
		return nil, errors.New("no Parcelot API URL/token configured")
	}
	endpoint := base + "/api/v1/packages/risk?subject_key=" + url.QueryEscape(pkg.PURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.opts.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := g.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("package risk API status %d", resp.StatusCode)
	}
	var payload struct {
		Signals []Signal `json:"signals"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode package risk response: %w", err)
	}
	return payload.Signals, nil
}

func (g *Gate) ensureCacheLoaded() (map[string]CachedDecision, error) {
	if g.cacheReady {
		return g.cache, g.cacheErr
	}
	g.cacheReady = true
	if strings.TrimSpace(g.opts.Cache.Path) == "" {
		g.cache = map[string]CachedDecision{}
		return g.cache, nil
	}
	decisions, err := g.opts.Cache.Load(g.now)
	if err != nil {
		g.cache = map[string]CachedDecision{}
		g.cacheErr = err
		return g.cache, g.cacheErr
	}
	g.cache = decisions
	g.cacheErr = nil
	return g.cache, nil
}

func (g *Gate) lookupCache(pkg Package) (*Decision, error) {
	decisions, err := g.ensureCacheLoaded()
	if err != nil {
		return nil, err
	}
	entry, ok := decisions[pkg.PURL]
	if !ok {
		return nil, nil
	}
	return &Decision{
		Decision: entry.Decision, Reason: entry.Reason, Signals: append([]string{}, entry.Signals...),
		Source: "cache", Package: pkg,
	}, nil
}

func (g *Gate) storeCache(pkg Package, decision Decision) {
	if strings.TrimSpace(g.opts.Cache.Path) == "" || decision.Decision == "" {
		return
	}
	decisions, err := g.ensureCacheLoaded()
	if err != nil || decisions == nil {
		decisions = map[string]CachedDecision{}
		g.cache = decisions
		g.cacheErr = nil
	}
	ttl := time.Duration(g.opts.Policy.CacheTTLSeconds) * time.Second
	decisions[pkg.PURL] = CachedDecision{
		Decision: decision.Decision, Reason: decision.Reason, Signals: append([]string{}, decision.Signals...),
		Source: decision.Source, ObservedAt: g.now, ExpiresAt: g.now.Add(ttl),
	}
	_ = g.opts.Cache.Save(decisions)
}

// RecordAudit writes one local JSONL audit event and, when online, posts the
// event to the control-plane shield events endpoint.
func (g *Gate) RecordAudit(ctx context.Context, ev Event) error {
	ev.Schema = AuditSchema
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = g.now
	}
	ev.FailOpen = g.opts.Policy.FailOpen
	ev.Offline = g.opts.Offline
	if ev.ClientVersion == "" {
		ev.ClientVersion = g.opts.ClientVersion
	}
	var localErr error
	if strings.TrimSpace(g.opts.AuditFile) != "" {
		localErr = appendLocalAudit(g.opts.AuditFile, ev)
	}
	var remoteErr error
	if !g.opts.Offline && g.opts.SyncAudit && strings.TrimSpace(g.opts.BaseURL) != "" && strings.TrimSpace(g.opts.Token) != "" {
		remoteErr = postShieldEvent(ctx, g.opts, ev)
	}
	if localErr != nil {
		return localErr
	}
	return remoteErr
}

func appendLocalAudit(path string, ev Event) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	_, err = file.Write(append(raw, '\n'))
	return err
}

func postShieldEvent(ctx context.Context, opts Options, ev Event) error {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/shield/events", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+opts.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("shield event API status %d", resp.StatusCode)
	}
	return nil
}

// WriteProxyShims creates executable PATH shims for every wrapped manager in
// dir. The shim invokes `parcelot shield <manager> "$@"`. Existing non-shield
// files are never overwritten unless force is true.
func WriteProxyShims(dir, parcelotPath string, force bool) ([]string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("shim directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return nil, err
	}
	parcelotPath = strings.TrimSpace(parcelotPath)
	if parcelotPath == "" {
		return nil, errors.New("parcelot executable path is required")
	}
	written := []string{}
	for _, manager := range ManagerNames() {
		target := filepath.Join(absDir, manager)
		marker := "# parcelot-shield-proxy"
		if existing, err := os.ReadFile(target); err == nil {
			if !strings.Contains(string(existing), marker) && !force {
				return nil, fmt.Errorf("refusing to overwrite non-shield file %s", target)
			}
		}
		content := fmt.Sprintf("#!/bin/sh\n%s\nPARCELOT_SHIELD_SHIM_DIR=%q exec %q shield %s \"$@\"\n",
			marker, absDir, parcelotPath, manager)
		if err := os.WriteFile(target, []byte(content), 0o755); err != nil {
			return nil, err
		}
		written = append(written, target)
	}
	return written, nil
}

// ResolveExecutable finds the real package manager executable on PATH,
// skipping the shield shim directory and the shield/parcelot executable itself.
func ResolveExecutable(manager, shimDir string) (string, error) {
	manager = filepath.Base(strings.TrimSpace(manager))
	pathEnv := os.Getenv("PATH")
	self, _ := os.Executable()
	skipDir := ""
	if shimDir == "" {
		shimDir = os.Getenv("PARCELOT_SHIELD_SHIM_DIR")
	}
	if shimDir != "" {
		skipDir, _ = filepath.Abs(shimDir)
	}
	for _, entry := range filepath.SplitList(pathEnv) {
		if entry == "" {
			continue
		}
		dirAbs, _ := filepath.Abs(entry)
		if skipDir != "" && dirAbs == skipDir {
			continue
		}
		candidate := filepath.Join(entry, manager)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if self != "" && candidate == self {
			continue
		}
		// Avoid recursively executing a shim from another shield directory.
		if raw, err := os.ReadFile(candidate); err == nil && bytes.Contains(raw, []byte("# parcelot-shield-proxy")) {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("package manager %q was not found on PATH", manager)
}

// CacheFingerprint returns a short digest for cache diagnostics/tests.
func CacheFingerprint(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}
