import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, apiErrorMessage } from "../../lib/api";
import {
	Button,
	Card,
	Disclosure,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
	type Column,
} from "../ui";
import { confirmDialog, Select, Switch } from "../controls";

type SecurityGraphResponse = {
	paths?: {
		id: string;
		score: number;
		project_name: string;
		package_name: string;
		vulnerability_id: string;
		severity: string;
		reachability: string;
		production_exposed: boolean;
		owner?: string;
	}[];
	summary?: {
		total_paths: number;
		production_paths: number;
		kev_paths: number;
		nodes: number;
		edges: number;
	};
};

type TaxonomyResponse = {
	categories?: string[];
	actions?: string[];
	untrusted_data_notice?: string;
};

type PolicyRule = {
	id: string;
	category: string;
	environment: string;
	min_severity: string;
	action: string;
	enabled: boolean;
};

type MalwareRuleSet = {
	id: string;
	name: string;
	kind: string;
	version: string;
	license: string;
	attribution: string;
	stale: boolean;
	expires_at?: string;
};

type MalwareFinding = {
	id: string;
	project_id: string;
	engine_name: string;
	rule_id: string;
	rule_name: string;
	severity: string;
	file_path: string;
	quarantine_status: string;
	created_at: string;
};

type QuarantineRecord = {
	id: string;
	finding_kind: string;
	finding_ref: string;
	project_id?: string;
	reason: string;
	status: string;
	created_at: string;
};

type ThreatFeed = {
	id: string;
	name: string;
	license: string;
	attribution: string;
	freshness_slo_hours: number;
	last_synced_at?: string;
};

type ThreatMatch = {
	id: string;
	project_id: string;
	indicator_type: string;
	indicator_value: string;
	file_path: string;
	line_number: number;
	severity: string;
	confidence: string;
	stale: boolean;
	feed_name: string;
	matched_at: string;
};

type AttackSurfaceSettings = {
	enabled: boolean;
	kill_switch: boolean;
	user_agent: string;
};

type AttackSurfaceScope = {
	id: string;
	target: string;
	target_type: string;
	verified: boolean;
	expires_at: string;
	rate_limit_rpm: number;
};

type AttackSurfaceScan = {
	id: string;
	scope_id: string;
	target: string;
	modules: string[];
	status: string;
	finding_count: number;
	report_markdown: string;
	finished_at: string;
};

type AttestationRecord = {
	id: string;
	subject_type: string;
	subject_ref: string;
	subject_digest: string;
	attestation_kind: string;
	status: string;
	signer_identity?: string;
	verified_at: string;
};

type AdapterRecord = {
	id: string;
	name: string;
	domain: string;
	license: string;
	redistribution: string;
	pinned_version: string;
	links_to?: string;
};

type FreshnessResponse = {
	checked_at: string;
	yara_rule_sets: { total: number; stale: number };
	clamav_metadata: { total: number; stale: number };
	threat_feeds: { total: number; stale: number; feeds?: (ThreatFeed & { stale: boolean })[] };
	modules: { total: number };
};

export function SecurityOverviewPanel() {
	const graphQ = useQuery({
		queryKey: ["security-graph"],
		queryFn: () => api.get<SecurityGraphResponse>("/security-graph?limit=25"),
	});
	const taxQ = useQuery({
		queryKey: ["security-taxonomy"],
		queryFn: () => api.get<TaxonomyResponse>("/security/taxonomy"),
	});
	const rulesQ = useQuery({
		queryKey: ["security-policy-rules"],
		queryFn: () => api.get<{ rules: PolicyRule[] }>("/security/policy-rules"),
	});

	const paths = graphQ.data?.paths ?? [];
	const summary = graphQ.data?.summary;
	const rules = rulesQ.data?.rules ?? [];

	const pathCols: Column<(typeof paths)[number]>[] = [
		{ key: "score", label: "Score", render: (r) => <span className="mono">{r.score}</span> },
		{ key: "project", label: "Project", render: (r) => r.project_name },
		{
			key: "package",
			label: "Package",
			render: (r) => <span className="mono">{r.package_name}</span>,
		},
		{
			key: "vuln",
			label: "Advisory",
			render: (r) => <span className="mono">{r.vulnerability_id}</span>,
		},
		{ key: "sev", label: "Severity", render: (r) => <StatusTag status={r.severity} /> },
		{
			key: "exposure",
			label: "Exposure",
			render: (r) => (
				<Tag tone={r.production_exposed ? "err" : "outline"}>
					{r.production_exposed ? "Production" : r.reachability}
				</Tag>
			),
		},
		{ key: "owner", label: "Owner", render: (r) => r.owner || "Unassigned" },
	];

	const ruleCols: Column<PolicyRule>[] = [
		{
			key: "category",
			label: "Category",
			render: (r) => <span className="mono">{r.category}</span>,
		},
		{ key: "env", label: "Environment", render: (r) => r.environment },
		{ key: "min_sev", label: "Min severity", render: (r) => <StatusTag status={r.min_severity} /> },
		{ key: "action", label: "Action", render: (r) => <Tag tone="outline">{r.action}</Tag> },
		{
			key: "enabled",
			label: "State",
			render: (r) => (
				<Tag tone={r.enabled ? "ok" : "outline"}>{r.enabled ? "Active" : "Paused"}</Tag>
			),
		},
	];

	return (
		<div className="stack">
			{taxQ.data?.untrusted_data_notice && (
				<Notice tone="warn">{taxQ.data.untrusted_data_notice}</Notice>
			)}
			<Stats label="Security graph summary">
				<Stat label="Attack paths" value={summary?.total_paths ?? 0} />
				<Stat label="Production exposed" value={summary?.production_paths ?? 0} />
				<Stat label="KEV paths" value={summary?.kev_paths ?? 0} />
				<Stat label="Taxonomy categories" value={taxQ.data?.categories?.length ?? 0} />
			</Stats>
			<Card
				title="Ranked attack paths"
				actions={
					<a
						className="btn btn-sm"
						href="/api/v1/security-graph?format=dot"
						download="parcelot-security-graph.dot"
					>
						Download DOT
					</a>
				}
			>
				{graphQ.isError ? (
					<Notice tone="err">{apiErrorMessage(graphQ.error)}</Notice>
				) : paths.length === 0 ? (
					<EmptyState
						title="No attack paths recorded"
						hint="Scan a project with dependencies and runtime evidence to populate the unified graph."
					/>
				) : (
					<Table rows={paths} columns={pathCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Security policy rules">
				{rulesQ.isError ? (
					<Notice tone="err">{apiErrorMessage(rulesQ.error)}</Notice>
				) : rules.length === 0 ? (
					<EmptyState
						title="No custom policy rules"
						hint="All findings default to standard notification severity thresholds."
					/>
				) : (
					<Table rows={rules} columns={ruleCols} rowKey={(r) => r.id} />
				)}
			</Card>
		</div>
	);
}

export function MalwareQuarantinePanel({ canWrite }: { canWrite: boolean }) {
	const qc = useQueryClient();
	const [notice, setNotice] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
	const rulesQ = useQuery({
		queryKey: ["malware-rule-sets"],
		queryFn: () => api.get<{ rule_sets: MalwareRuleSet[] }>("/malware/rule-sets"),
	});
	const findingsQ = useQuery({
		queryKey: ["malware-findings"],
		queryFn: () => api.get<{ findings: MalwareFinding[] }>("/malware/findings"),
	});
	const quarantinesQ = useQuery({
		queryKey: ["security-quarantines"],
		queryFn: () => api.get<{ quarantines: QuarantineRecord[] }>("/security/quarantines"),
	});

	const quarantineMut = useMutation({
		mutationFn: async (f: MalwareFinding) =>
			api.post("/security/quarantines", {
				finding_kind: "malware",
				finding_ref: f.id,
				project_id: f.project_id,
				reason: `Quarantined from /security: ${f.rule_id}`,
			}),
		onSuccess: () => {
			setNotice({
				tone: "ok",
				text: "Finding flagged for quarantine without deleting raw artifacts.",
			});
			void qc.invalidateQueries({ queryKey: ["security-quarantines"] });
			void qc.invalidateQueries({ queryKey: ["malware-findings"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const releaseMut = useMutation({
		mutationFn: async (q: QuarantineRecord) =>
			api.post(`/security/quarantines/${q.id}/release`, {
				note: "Released via /security console",
			}),
		onSuccess: () => {
			setNotice({ tone: "ok", text: "Quarantine flag released." });
			void qc.invalidateQueries({ queryKey: ["security-quarantines"] });
			void qc.invalidateQueries({ queryKey: ["malware-findings"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const ruleCols: Column<MalwareRuleSet>[] = [
		{ key: "name", label: "Rule set", render: (r) => r.name },
		{ key: "kind", label: "Engine", render: (r) => <Tag tone="outline">{r.kind}</Tag> },
		{ key: "version", label: "Version", render: (r) => <span className="mono">{r.version}</span> },
		{ key: "license", label: "License", render: (r) => r.license },
		{
			key: "freshness",
			label: "Freshness",
			render: (r) => <Tag tone={r.stale ? "warn" : "ok"}>{r.stale ? "Stale" : "Current"}</Tag>,
		},
	];

	const findingCols: Column<MalwareFinding>[] = [
		{ key: "sev", label: "Severity", render: (r) => <StatusTag status={r.severity} /> },
		{ key: "rule", label: "Rule", render: (r) => <span className="mono">{r.rule_id}</span> },
		{ key: "file", label: "Path", render: (r) => <span className="mono">{r.file_path}</span> },
		{ key: "engine", label: "Engine", render: (r) => r.engine_name },
		{
			key: "status",
			label: "Quarantine",
			render: (r) => (
				<Tag tone={r.quarantine_status === "quarantined" ? "warn" : "outline"}>
					{r.quarantine_status}
				</Tag>
			),
		},
		{
			key: "actions",
			label: "Action",
			render: (r) =>
				canWrite && r.quarantine_status !== "quarantined" ? (
					<Button
						size="sm"
						variant="danger"
						disabled={quarantineMut.isPending}
						onClick={async () => {
							const ok = await confirmDialog({
								title: "Quarantine malware finding",
								message: `Flag ${r.rule_id} at ${r.file_path} as quarantined? Raw artifacts remain preserved.`,
								confirmLabel: "Quarantine",
								tone: "danger",
							});
							if (ok) quarantineMut.mutate(r);
						}}
					>
						Quarantine
					</Button>
				) : (
					<span className="muted">-</span>
				),
		},
	];

	const qCols: Column<QuarantineRecord>[] = [
		{ key: "kind", label: "Kind", render: (r) => r.finding_kind },
		{
			key: "ref",
			label: "Reference",
			render: (r) => <span className="mono">{r.finding_ref}</span>,
		},
		{ key: "reason", label: "Reason", render: (r) => r.reason },
		{ key: "status", label: "Status", render: (r) => <StatusTag status={r.status} /> },
		{ key: "created", label: "Created", render: (r) => <Time value={r.created_at} /> },
		{
			key: "release",
			label: "Action",
			render: (r) =>
				canWrite && r.status === "quarantined" ? (
					<Button
						size="sm"
						disabled={releaseMut.isPending}
						onClick={async () => {
							const ok = await confirmDialog({
								title: "Release quarantine",
								message: `Release quarantine flag on ${r.finding_ref}?`,
								confirmLabel: "Release",
								tone: "primary",
							});
							if (ok) releaseMut.mutate(r);
						}}
					>
						Release
					</Button>
				) : (
					<span className="muted">-</span>
				),
		},
	];

	const rules = rulesQ.data?.rule_sets ?? [];
	const findings = findingsQ.data?.findings ?? [];
	const quarantines = quarantinesQ.data?.quarantines ?? [];

	return (
		<div className="stack">
			{notice && <Notice tone={notice.tone}>{notice.text}</Notice>}
			<Stats label="Malware and quarantine counts">
				<Stat label="Rule sets" value={rules.length} />
				<Stat label="Stale rule sets" value={rules.filter((r) => r.stale).length} />
				<Stat label="Malware findings" value={findings.length} />
				<Stat
					label="Active quarantines"
					value={quarantines.filter((q) => q.status === "quarantined").length}
				/>
			</Stats>
			<Card title="Malware rule sets">
				{rules.length === 0 ? (
					<EmptyState
						title="No rule sets loaded"
						hint="Upload YARA rules or ClamAV metadata through the API, CLI, or an offline security bundle."
					/>
				) : (
					<Table rows={rules} columns={ruleCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Malware findings">
				{findings.length === 0 ? (
					<EmptyState
						title="No malware findings"
						hint="Run parcelot scan malware or trigger an isolated worker malware scan."
					/>
				) : (
					<Table rows={findings} columns={findingCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Quarantine records">
				{quarantines.length === 0 ? (
					<EmptyState
						title="No quarantined items"
						hint="Quarantine flags are reversible and never delete underlying evidence."
					/>
				) : (
					<Table rows={quarantines} columns={qCols} rowKey={(r) => r.id} />
				)}
			</Card>
		</div>
	);
}

export function ThreatIndicatorsPanel() {
	const feedsQ = useQuery({
		queryKey: ["threat-feeds"],
		queryFn: () => api.get<{ feeds: ThreatFeed[] }>("/threat-indicators/feeds"),
	});
	const matchesQ = useQuery({
		queryKey: ["threat-matches"],
		queryFn: () => api.get<{ matches: ThreatMatch[] }>("/threat-indicators/matches?limit=100"),
	});

	const feeds = feedsQ.data?.feeds ?? [];
	const matches = matchesQ.data?.matches ?? [];

	const feedCols: Column<ThreatFeed>[] = [
		{ key: "name", label: "Feed", render: (r) => r.name },
		{ key: "license", label: "License", render: (r) => r.license },
		{ key: "slo", label: "Freshness SLO", render: (r) => `${r.freshness_slo_hours}h` },
		{ key: "synced", label: "Last synced", render: (r) => <Time value={r.last_synced_at} /> },
	];

	const matchCols: Column<ThreatMatch>[] = [
		{ key: "sev", label: "Severity", render: (r) => <StatusTag status={r.severity} /> },
		{ key: "type", label: "Type", render: (r) => <Tag tone="outline">{r.indicator_type}</Tag> },
		{
			key: "val",
			label: "Value",
			render: (r) => <span className="mono">{r.indicator_value}</span>,
		},
		{
			key: "loc",
			label: "Location",
			render: (r) => (
				<span className="mono">
					{r.file_path}:{r.line_number}
				</span>
			),
		},
		{ key: "feed", label: "Feed", render: (r) => r.feed_name },
		{
			key: "stale",
			label: "Freshness",
			render: (r) => <Tag tone={r.stale ? "warn" : "ok"}>{r.stale ? "Stale" : "Active"}</Tag>,
		},
	];

	return (
		<div className="stack">
			<Stats label="Threat indicator counts">
				<Stat label="Feeds" value={feeds.length} />
				<Stat label="Matches" value={matches.length} />
				<Stat label="Stale matches" value={matches.filter((m) => m.stale).length} />
			</Stats>
			<Card title="Tenant threat indicator feeds">
				{feeds.length === 0 ? (
					<EmptyState
						title="No threat feeds configured"
						hint="Add licensed tenant-local feeds to match exact domains, URLs, IPs, and SHA-256 digests."
					/>
				) : (
					<Table rows={feeds} columns={feedCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Indicator matches">
				{matches.length === 0 ? (
					<EmptyState
						title="No threat indicator matches"
						hint="Exact matching ignores benign domains and marks expired indicators as Stale."
					/>
				) : (
					<Table rows={matches} columns={matchCols} rowKey={(r) => r.id} />
				)}
			</Card>
		</div>
	);
}

export function AttackSurfacePanel({ canAdmin }: { canAdmin: boolean }) {
	const qc = useQueryClient();
	const [notice, setNotice] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
	const [newTarget, setNewTarget] = useState("");
	const [newType, setNewType] = useState("url");
	const [newRPM, setNewRPM] = useState("30");

	const settingsQ = useQuery({
		queryKey: ["attack-surface-settings"],
		queryFn: () =>
			api.get<{ settings: AttackSurfaceSettings; modules: string[] }>("/attack-surface/settings"),
	});
	const scopesQ = useQuery({
		queryKey: ["attack-surface-scopes"],
		queryFn: () => api.get<{ scopes: AttackSurfaceScope[] }>("/attack-surface/scopes"),
	});
	const scansQ = useQuery({
		queryKey: ["attack-surface-scans"],
		queryFn: () => api.get<{ scans: AttackSurfaceScan[] }>("/attack-surface/scans?limit=50"),
	});

	const settingsMut = useMutation({
		mutationFn: async (next: Partial<AttackSurfaceSettings>) =>
			api.put("/attack-surface/settings", {
				enabled: next.enabled ?? settingsQ.data?.settings.enabled ?? false,
				kill_switch: next.kill_switch ?? settingsQ.data?.settings.kill_switch ?? false,
				user_agent: settingsQ.data?.settings.user_agent ?? "",
			}),
		onSuccess: () => {
			setNotice({ tone: "ok", text: "Attack-surface settings updated." });
			void qc.invalidateQueries({ queryKey: ["attack-surface-settings"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const createScopeMut = useMutation({
		mutationFn: async () =>
			api.post("/attack-surface/scopes", {
				target: newTarget.trim(),
				target_type: newType,
				rate_limit_rpm: Number.parseInt(newRPM, 10) || 30,
			}),
		onSuccess: () => {
			setNewTarget("");
			setNotice({ tone: "ok", text: "Scope registered in unverified state." });
			void qc.invalidateQueries({ queryKey: ["attack-surface-scopes"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const verifyScopeMut = useMutation({
		mutationFn: async (id: string) => api.post(`/attack-surface/scopes/${id}/verify`, {}),
		onSuccess: () => {
			setNotice({ tone: "ok", text: "Scope verified." });
			void qc.invalidateQueries({ queryKey: ["attack-surface-scopes"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const deleteScopeMut = useMutation({
		mutationFn: async (id: string) => api.delete(`/attack-surface/scopes/${id}`),
		onSuccess: () => {
			setNotice({ tone: "ok", text: "Scope revoked." });
			void qc.invalidateQueries({ queryKey: ["attack-surface-scopes"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const runScanMut = useMutation({
		mutationFn: async (scopeId: string) => api.post("/attack-surface/scans", { scope_id: scopeId }),
		onSuccess: () => {
			setNotice({ tone: "ok", text: "Attack-surface scan completed." });
			void qc.invalidateQueries({ queryKey: ["attack-surface-scans"] });
		},
		onError: (err) => setNotice({ tone: "err", text: apiErrorMessage(err) }),
	});

	const settings = settingsQ.data?.settings ?? {
		enabled: false,
		kill_switch: false,
		user_agent: "",
	};
	const scopes = scopesQ.data?.scopes ?? [];
	const scans = scansQ.data?.scans ?? [];

	const scopeCols: Column<AttackSurfaceScope>[] = [
		{ key: "target", label: "Target", render: (r) => <span className="mono">{r.target}</span> },
		{ key: "type", label: "Type", render: (r) => <Tag tone="outline">{r.target_type}</Tag> },
		{ key: "rpm", label: "Rate limit", render: (r) => `${r.rate_limit_rpm}/min` },
		{
			key: "verified",
			label: "Status",
			render: (r) => (
				<Tag tone={r.verified ? "ok" : "warn"}>{r.verified ? "Verified" : "Unverified"}</Tag>
			),
		},
		{ key: "expires", label: "Expires", render: (r) => <Time value={r.expires_at} /> },
		{
			key: "actions",
			label: "Actions",
			render: (r) =>
				canAdmin ? (
					<div className="row">
						{!r.verified && (
							<Button size="sm" onClick={() => verifyScopeMut.mutate(r.id)}>
								Verify
							</Button>
						)}
						{r.verified && (
							<Button
								size="sm"
								variant="primary"
								disabled={!settings.enabled || settings.kill_switch || runScanMut.isPending}
								onClick={() => runScanMut.mutate(r.id)}
							>
								Scan
							</Button>
						)}
						<Button
							size="sm"
							variant="danger"
							onClick={async () => {
								const ok = await confirmDialog({
									title: "Revoke scope",
									message: `Remove authorized scope ${r.target}?`,
									confirmLabel: "Revoke",
									tone: "danger",
								});
								if (ok) deleteScopeMut.mutate(r.id);
							}}
						>
							Revoke
						</Button>
					</div>
				) : (
					<span className="muted">-</span>
				),
		},
	];

	const scanCols: Column<AttackSurfaceScan>[] = [
		{ key: "target", label: "Target", render: (r) => <span className="mono">{r.target}</span> },
		{ key: "status", label: "Status", render: (r) => <StatusTag status={r.status} /> },
		{ key: "findings", label: "Findings", render: (r) => r.finding_count },
		{ key: "finished", label: "Finished", render: (r) => <Time value={r.finished_at} /> },
		{
			key: "report",
			label: "Report",
			render: (r) => (
				<Disclosure title="Report" summary="Markdown">
					<pre className="mono" style={{ whiteSpace: "pre-wrap", fontSize: "12px" }}>
						{r.report_markdown}
					</pre>
				</Disclosure>
			),
		},
	];

	return (
		<div className="stack">
			{notice && <Notice tone={notice.tone}>{notice.text}</Notice>}
			<Card title="Module controls">
				<div className="stack">
					<Switch
						id="attack-surface-enabled"
						data-testid="attack-surface-enabled"
						checked={settings.enabled}
						disabled={!canAdmin || settingsMut.isPending}
						label="Enable attack-surface modules"
						description="Disabled by default. Allows only verified, non-expired read-only exposure checks."
						onChange={(enabled) => settingsMut.mutate({ enabled })}
					/>
					<Switch
						id="attack-surface-kill-switch"
						data-testid="attack-surface-kill-switch"
						checked={settings.kill_switch}
						disabled={!canAdmin || settingsMut.isPending}
						label="Global kill switch"
						description="Immediately blocks all attack-surface scans with HTTP 409."
						onChange={(kill_switch) => settingsMut.mutate({ kill_switch })}
					/>
				</div>
			</Card>
			{canAdmin && (
				<Card title="Register scope">
					<FormGrid>
						<Field label="Target">
							<Input
								id="as-target"
								value={newTarget}
								placeholder="https://app.example.org"
								onChange={(e) => setNewTarget(e.target.value)}
							/>
						</Field>
						<Field label="Type">
							<Select id="as-type" value={newType} onChange={(e) => setNewType(e.target.value)}>
								<option value="url">URL</option>
								<option value="domain">Domain</option>
							</Select>
						</Field>
						<Field label="Rate limit (RPM)">
							<Input
								id="as-rpm"
								type="number"
								min={1}
								max={600}
								value={newRPM}
								onChange={(e) => setNewRPM(e.target.value)}
							/>
						</Field>
					</FormGrid>
					<div className="row" style={{ marginTop: "12px" }}>
						<Button
							variant="primary"
							disabled={!newTarget.trim() || createScopeMut.isPending}
							onClick={() => createScopeMut.mutate()}
						>
							Add scope
						</Button>
					</div>
				</Card>
			)}
			<Card title="Authorized scopes">
				{scopes.length === 0 ? (
					<EmptyState
						title="No scopes registered"
						hint="Every target requires explicit verification and expiry before scanning."
					/>
				) : (
					<Table rows={scopes} columns={scopeCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Recent scans">
				{scans.length === 0 ? (
					<EmptyState
						title="No attack-surface scans run"
						hint="Enable the module, verify a scope, and run passive read-only checks."
					/>
				) : (
					<Table rows={scans} columns={scanCols} rowKey={(r) => r.id} />
				)}
			</Card>
		</div>
	);
}

export function ProvenanceFreshnessPanel() {
	const attQ = useQuery({
		queryKey: ["org-attestations"],
		queryFn: () => api.get<{ attestations: AttestationRecord[] }>("/attestations"),
	});
	const adaptersQ = useQuery({
		queryKey: ["module-adapters"],
		queryFn: () => api.get<{ adapters: AdapterRecord[] }>("/modules/adapters"),
	});
	const freshQ = useQuery({
		queryKey: ["security-bundle-freshness"],
		queryFn: () => api.get<FreshnessResponse>("/airgap/security-bundles/freshness"),
	});

	const attestations = attQ.data?.attestations ?? [];
	const adapters = adaptersQ.data?.adapters ?? [];
	const fresh = freshQ.data;

	const attCols: Column<AttestationRecord>[] = [
		{ key: "ref", label: "Subject", render: (r) => <span className="mono">{r.subject_ref}</span> },
		{ key: "kind", label: "Kind", render: (r) => <Tag tone="outline">{r.attestation_kind}</Tag> },
		{ key: "status", label: "Status", render: (r) => <StatusTag status={r.status} /> },
		{ key: "signer", label: "Signer", render: (r) => r.signer_identity || "-" },
		{ key: "verified", label: "Verified", render: (r) => <Time value={r.verified_at} /> },
	];

	const adapterCols: Column<AdapterRecord>[] = [
		{ key: "id", label: "ID", render: (r) => <span className="mono">{r.id}</span> },
		{ key: "name", label: "Engine", render: (r) => r.name },
		{ key: "domain", label: "Domain", render: (r) => <Tag tone="outline">{r.domain}</Tag> },
		{
			key: "version",
			label: "Pinned",
			render: (r) => <span className="mono">{r.pinned_version}</span>,
		},
		{ key: "license", label: "License", render: (r) => r.license },
		{ key: "redist", label: "Redistribution", render: (r) => r.redistribution },
	];

	return (
		<div className="stack">
			<Stats label="Offline bundle freshness">
				<Stat
					label="YARA rule sets"
					value={`${fresh?.yara_rule_sets.total ?? 0} (${fresh?.yara_rule_sets.stale ?? 0} stale)`}
				/>
				<Stat
					label="ClamAV metadata"
					value={`${fresh?.clamav_metadata.total ?? 0} (${fresh?.clamav_metadata.stale ?? 0} stale)`}
				/>
				<Stat
					label="Threat feeds"
					value={`${fresh?.threat_feeds.total ?? 0} (${fresh?.threat_feeds.stale ?? 0} stale)`}
				/>
				<Stat label="Signed modules" value={fresh?.modules.total ?? 0} />
			</Stats>
			<Card title="Artifact attestations">
				{attestations.length === 0 ? (
					<EmptyState
						title="No attestations verified"
						hint="Verify Sigstore Cosign, SLSA, or SBOM attestations on project artifacts."
					/>
				) : (
					<Table rows={attestations} columns={attCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Optional engine adapter catalog">
				<Table rows={adapters} columns={adapterCols} rowKey={(r) => r.id} />
			</Card>
		</div>
	);
}

type CICDFindingRow = {
	id: string;
	rule_id: string;
	severity: string;
	file_path: string;
	line_number: number;
	title: string;
	remediation: string;
};

type RepoPostureAuditRow = {
	id: string;
	repository: string;
	score: number;
	created_at: string;
};

export function RepoPosturePanel() {
	const cicdQ = useQuery({
		queryKey: ["cicd-findings"],
		queryFn: () => api.get<{ findings: CICDFindingRow[] }>("/repo-posture/cicd/findings"),
	});
	const auditsQ = useQuery({
		queryKey: ["repo-posture-audits"],
		queryFn: () => api.get<{ audits: RepoPostureAuditRow[] }>("/repo-posture/audits"),
	});
	const findings = cicdQ.data?.findings ?? [];
	const audits = auditsQ.data?.audits ?? [];

	const findingCols: Column<CICDFindingRow>[] = [
		{ key: "sev", label: "Severity", render: (r) => <StatusTag status={r.severity} /> },
		{ key: "rule", label: "Rule", render: (r) => <span className="mono">{r.rule_id}</span> },
		{
			key: "loc",
			label: "Location",
			render: (r) => (
				<span className="mono">
					{r.file_path}:{r.line_number}
				</span>
			),
		},
		{ key: "title", label: "Finding", render: (r) => r.title },
		{ key: "rem", label: "Remediation", render: (r) => r.remediation },
	];

	const auditCols: Column<RepoPostureAuditRow>[] = [
		{
			key: "repo",
			label: "Repository",
			render: (r) => <span className="mono">{r.repository}</span>,
		},
		{
			key: "score",
			label: "Score",
			render: (r) => (
				<Tag tone={r.score >= 80 ? "ok" : r.score >= 50 ? "warn" : "err"}>{r.score}/100</Tag>
			),
		},
		{ key: "at", label: "Audited", render: (r) => <Time value={r.created_at} /> },
	];

	return (
		<div className="stack">
			<Stats label="Repository and CI/CD posture summary">
				<Stat label="CI/CD findings" value={findings.length} />
				<Stat
					label="High / Critical"
					value={findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length}
				/>
				<Stat label="Repo audits" value={audits.length} />
			</Stats>
			<Card title="GitHub Actions & CI/CD findings">
				{cicdQ.isError ? (
					<Notice tone="err">{apiErrorMessage(cicdQ.error)}</Notice>
				) : findings.length === 0 ? (
					<EmptyState
						title="No CI/CD findings"
						hint="Run parcelot posture cicd-scan or POST /api/v1/repo-posture/cicd/scan to inspect workflow YAML."
					/>
				) : (
					<Table rows={findings} columns={findingCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="Repository posture audits">
				{auditsQ.isError ? (
					<Notice tone="err">{apiErrorMessage(auditsQ.error)}</Notice>
				) : audits.length === 0 ? (
					<EmptyState
						title="No posture audits recorded"
						hint="Run parcelot posture audit or POST /api/v1/repo-posture/audit for read-only branch and token checks."
					/>
				) : (
					<Table rows={audits} columns={auditCols} rowKey={(r) => r.id} />
				)}
			</Card>
		</div>
	);
}

type AIBOMComponentRow = {
	id: string;
	component_type: string;
	name: string;
	file_path: string;
	format: string;
};

type AIBOMFindingRow = {
	id: string;
	rule_id: string;
	severity: string;
	file_path: string;
	line_number: number;
	title: string;
	remediation: string;
};

type AARTSVerdictRow = {
	id: string;
	hook_point: string;
	tool_category: string;
	decision: string;
	severity: string;
	explanation: string;
};

export function AIBOMPanel() {
	const [query, setQuery] = useState("");
	const [queryAnswer, setQueryAnswer] = useState<{ answer: string; citations: number } | null>(
		null,
	);
	const compsQ = useQuery({
		queryKey: ["aibom-components"],
		queryFn: () => api.get<{ components: AIBOMComponentRow[] }>("/aibom/components"),
	});
	const findingsQ = useQuery({
		queryKey: ["aibom-findings"],
		queryFn: () => api.get<{ findings: AIBOMFindingRow[] }>("/aibom/findings"),
	});
	const aartsQ = useQuery({
		queryKey: ["aarts-policy"],
		queryFn: () => api.get<{ policy: { profile: string; fail_mode: string } }>("/aarts/policy"),
	});
	const verdictsQ = useQuery({
		queryKey: ["aarts-verdicts"],
		queryFn: () => api.get<{ verdicts: AARTSVerdictRow[] }>("/aarts/verdicts?limit=20"),
	});
	const askMut = useMutation({
		mutationFn: (q: string) =>
			api.post<{ answer: string; citations: unknown[] }>("/ai/query", { query: q, limit: 5 }),
		onSuccess: (res) => setQueryAnswer({ answer: res.answer, citations: res.citations.length }),
	});
	const verdicts = verdictsQ.data?.verdicts ?? [];
	const comps = compsQ.data?.components ?? [];
	const findings = findingsQ.data?.findings ?? [];

	const compCols: Column<AIBOMComponentRow>[] = [
		{ key: "type", label: "Type", render: (r) => <Tag tone="outline">{r.component_type}</Tag> },
		{ key: "name", label: "Component", render: (r) => <span className="mono">{r.name}</span> },
		{ key: "format", label: "Format", render: (r) => r.format || "-" },
		{ key: "path", label: "Path", render: (r) => <span className="mono">{r.file_path}</span> },
	];

	const findingCols: Column<AIBOMFindingRow>[] = [
		{ key: "sev", label: "Severity", render: (r) => <StatusTag status={r.severity} /> },
		{ key: "rule", label: "Rule", render: (r) => <span className="mono">{r.rule_id}</span> },
		{
			key: "loc",
			label: "Location",
			render: (r) => (
				<span className="mono">
					{r.file_path}:{r.line_number}
				</span>
			),
		},
		{ key: "title", label: "Finding", render: (r) => r.title },
		{ key: "rem", label: "Remediation", render: (r) => r.remediation },
	];

	return (
		<div className="stack">
			<Stats label="AI-BOM and agent risk summary">
				<Stat label="AI components" value={comps.length} />
				<Stat
					label="MCP / skills"
					value={
						comps.filter((c) => c.component_type === "mcp_server" || c.component_type === "skill")
							.length
					}
				/>
				<Stat label="Risk findings" value={findings.length} />
			</Stats>
			<Card title="AI-BOM components">
				{compsQ.isError ? (
					<Notice tone="err">{apiErrorMessage(compsQ.error)}</Notice>
				) : comps.length === 0 ? (
					<EmptyState
						title="No AI-BOM components recorded"
						hint="Run parcelot aibom scan or POST /api/v1/aibom/scan to inventory SDKs, models, MCP servers, and skills."
					/>
				) : (
					<Table rows={comps} columns={compCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="MCP and skill security findings">
				{findingsQ.isError ? (
					<Notice tone="err">{apiErrorMessage(findingsQ.error)}</Notice>
				) : findings.length === 0 ? (
					<EmptyState
						title="No AI security findings"
						hint="PARCELOT-AI-001..007 checks unpinned MCP launchers, hardcoded secrets, prompt injection, plaintext HTTP, and unsafe pickle weights."
					/>
				) : (
					<Table rows={findings} columns={findingCols} rowKey={(r) => r.id} />
				)}
			</Card>
			<Card title="AARTS v0.1 runtime guardrails">
				<div className="stack">
					<div className="row" style={{ gap: "8px", alignItems: "center" }}>
						<span>Profile:</span>
						<Tag tone="outline">{aartsQ.data?.policy.profile ?? "dev"}</Tag>
						<span>Fail mode:</span>
						<Tag tone={aartsQ.data?.policy.fail_mode === "fail_closed" ? "warn" : "ok"}>
							{aartsQ.data?.policy.fail_mode ?? "fail_open"}
						</Tag>
					</div>
					{verdicts.length === 0 ? (
						<EmptyState
							title="No runtime verdicts yet"
							hint="Use parcelot agent-guard evaluate or POST /api/v1/aarts/evaluate to record hook verdicts."
						/>
					) : (
						<Table
							rows={verdicts}
							rowKey={(v) => v.id}
							columns={[
								{
									key: "hook",
									label: "Hook",
									render: (v) => <span className="mono">{v.hook_point}</span>,
								},
								{ key: "tool", label: "Tool", render: (v) => v.tool_category || "-" },
								{
									key: "dec",
									label: "Decision",
									render: (v) => (
										<Tag
											tone={v.decision === "deny" ? "err" : v.decision === "ask" ? "warn" : "ok"}
										>
											{v.decision}
										</Tag>
									),
								},
								{ key: "exp", label: "Explanation", render: (v) => v.explanation },
							]}
						/>
					)}
				</div>
			</Card>
			<Card title="Grounded read-only query">
				<div className="stack">
					<div className="row" style={{ gap: "8px", alignItems: "center" }}>
						<Input
							aria-label="Grounded query"
							value={query}
							onChange={(e) => setQuery(e.target.value)}
							placeholder="Ask about critical findings, projects, reachable paths, or CBOM"
						/>
						<Button
							onClick={() => askMut.mutate(query.trim())}
							disabled={!query.trim() || askMut.isPending}
						>
							Query
						</Button>
					</div>
					{askMut.isError && <Notice tone="err">{apiErrorMessage(askMut.error)}</Notice>}
					{queryAnswer && (
						<Notice tone="live">
							{queryAnswer.answer} ({queryAnswer.citations} citations, zero external calls)
						</Notice>
					)}
				</div>
			</Card>
		</div>
	);
}

type LiveAssetRow = {
	id: string;
	kind: string;
	value: string;
	verified: boolean;
	verification_method: string;
};

type LiveAlertRow = {
	id: string;
	severity: string;
	title: string;
	confidence: string;
	status: string;
	created_at: string;
};

type SensorRow = {
	id: string;
	name: string;
	status: string;
	passive_only: boolean;
	last_seen_at?: string;
};

export function LiveMonitoringPanel() {
	const assetsQ = useQuery({
		queryKey: ["live-assets"],
		queryFn: () => api.get<{ assets: LiveAssetRow[] }>("/live/assets"),
	});
	const alertsQ = useQuery({
		queryKey: ["live-alerts"],
		queryFn: () => api.get<{ alerts: LiveAlertRow[] }>("/live/alerts"),
	});
	const sensorsQ = useQuery({
		queryKey: ["live-sensors"],
		queryFn: () => api.get<{ sensors: SensorRow[] }>("/live/sensors"),
	});
	const assets = assetsQ.data?.assets ?? [];
	const alerts = alertsQ.data?.alerts ?? [];
	const sensors = sensorsQ.data?.sensors ?? [];

	return (
		<div className="stack">
			<Stats label="Live monitoring summary">
				<Stat label="Verified assets" value={assets.filter((a) => a.verified).length} />
				<Stat label="Passive sensors" value={sensors.length} />
				<Stat label="Live alerts" value={alerts.length} />
			</Stats>
			<Card title="Monitored assets">
				{assets.length === 0 ? (
					<EmptyState
						title="No monitored assets"
						hint="Register domains, mail domains, or HTTPS endpoints with parcelot live asset-create. Unverified targets fail closed before checks run."
					/>
				) : (
					<Table
						rows={assets}
						rowKey={(a) => a.id}
						columns={[
							{ key: "kind", label: "Kind", render: (a) => <Tag tone="outline">{a.kind}</Tag> },
							{
								key: "val",
								label: "Asset",
								render: (a) => <span className="mono">{a.value}</span>,
							},
							{
								key: "ver",
								label: "Ownership",
								render: (a) => (
									<Tag tone={a.verified ? "ok" : "warn"}>
										{a.verified ? `verified (${a.verification_method})` : "unverified"}
									</Tag>
								),
							},
						]}
					/>
				)}
			</Card>
			<Card title="Correlated live alerts">
				{alerts.length === 0 ? (
					<EmptyState
						title="No live alerts"
						hint="Exposed-asset correlation and passive parcelot-sensor anomaly events appear here."
					/>
				) : (
					<Table
						rows={alerts}
						rowKey={(a) => a.id}
						columns={[
							{ key: "sev", label: "Severity", render: (a) => <StatusTag status={a.severity} /> },
							{ key: "title", label: "Alert", render: (a) => a.title },
							{ key: "conf", label: "Confidence", render: (a) => a.confidence },
							{ key: "at", label: "Observed", render: (a) => <Time value={a.created_at} /> },
						]}
					/>
				)}
			</Card>
			<Card title="Passive network sensors">
				{sensors.length === 0 ? (
					<EmptyState
						title="No sensors registered"
						hint="Deploy the optional parcelot-sensor binary with a scoped token for passive ARP/DHCP/DNS/IPv6-RA metadata alerts."
					/>
				) : (
					<Table
						rows={sensors}
						rowKey={(s) => s.id}
						columns={[
							{
								key: "name",
								label: "Sensor",
								render: (s) => <span className="mono">{s.name}</span>,
							},
							{
								key: "mode",
								label: "Mode",
								render: (s) => <Tag tone="ok">{s.passive_only ? "passive-only" : "custom"}</Tag>,
							},
							{ key: "status", label: "Status", render: (s) => <StatusTag status={s.status} /> },
						]}
					/>
				)}
			</Card>
		</div>
	);
}

type SecurityCaseItem = {
	id: string;
	title: string;
	description: string;
	severity: string;
	status: string;
	sla_overdue: boolean;
	external_tracker: string;
	external_ref: string;
	updated_at: string;
};

type PolicyBundleItem = {
	id: string;
	name: string;
	version: string;
	format: string;
	fail_mode: string;
	enabled: boolean;
	updated_at: string;
};

export function CasesPanel({ canWrite }: { canWrite: boolean }) {
	const qc = useQueryClient();
	const casesQ = useQuery({
		queryKey: ["security-cases"],
		queryFn: () => api.get<{ cases: SecurityCaseItem[] }>("/cases?limit=100"),
	});
	const bundlesQ = useQuery({
		queryKey: ["pac-bundles"],
		queryFn: () => api.get<{ bundles: PolicyBundleItem[] }>("/policy-as-code/bundles"),
	});
	const [title, setTitle] = useState("");
	const [severity, setSeverity] = useState("HIGH");
	const [slaHours, setSlaHours] = useState("48");
	const [msg, setMsg] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
	const createCase = useMutation({
		mutationFn: () =>
			api.post("/cases", {
				title: title.trim(),
				severity,
				sla_hours: Number.parseInt(slaHours, 10) || 48,
			}),
		onSuccess: () => {
			setTitle("");
			setMsg({ tone: "ok", text: "Case created." });
			void qc.invalidateQueries({ queryKey: ["security-cases"] });
		},
		onError: (err) => setMsg({ tone: "err", text: apiErrorMessage(err) }),
	});
	const cases = casesQ.data?.cases ?? [];
	const bundles = bundlesQ.data?.bundles ?? [];

	return (
		<div className="stack" data-testid="cases-panel">
			<Card title="Security cases" sub="Investigation tracking, SLAs, and ticket export payloads">
				{canWrite && (
					<form
						className="pad stack-sm"
						onSubmit={(e) => {
							e.preventDefault();
							if (title.trim()) createCase.mutate();
						}}
					>
						<FormGrid>
							<Field label="Case title">
								<Input
									value={title}
									onChange={(e) => setTitle(e.target.value)}
									placeholder="Investigate critical OpenSSL finding"
									required
								/>
							</Field>
							<Field label="Severity">
								<Select
									className="input"
									value={severity}
									onChange={(e) => setSeverity(e.target.value)}
								>
									<option value="CRITICAL">CRITICAL</option>
									<option value="HIGH">HIGH</option>
									<option value="MEDIUM">MEDIUM</option>
									<option value="LOW">LOW</option>
								</Select>
							</Field>
							<Field label="SLA (hours)">
								<Input
									type="number"
									min={1}
									max={8760}
									value={slaHours}
									onChange={(e) => setSlaHours(e.target.value)}
								/>
							</Field>
						</FormGrid>
						<div>
							<Button type="submit" variant="primary" disabled={createCase.isPending}>
								{createCase.isPending ? "Creating..." : "Create case"}
							</Button>
						</div>
					</form>
				)}
				{msg && (
					<div className="pad">
						<Notice tone={msg.tone}>{msg.text}</Notice>
					</div>
				)}
				{cases.length === 0 ? (
					<EmptyState
						title="No security cases"
						hint="Open a case to track remediation ownership, SLAs, comments, and ticket payloads."
					/>
				) : (
					<Table
						rows={cases}
						rowKey={(c) => c.id}
						columns={[
							{ key: "title", label: "Case", primary: true, render: (c) => c.title },
							{ key: "sev", label: "Severity", render: (c) => <StatusTag status={c.severity} /> },
							{
								key: "status",
								label: "Status",
								render: (c) => (
									<Tag tone={c.sla_overdue ? "err" : c.status === "resolved" ? "ok" : "outline"}>
										{c.status}
										{c.sla_overdue ? " (SLA overdue)" : ""}
									</Tag>
								),
							},
							{
								key: "ref",
								label: "Tracker",
								render: (c) => (
									<span className="mono">
										{c.external_tracker && c.external_ref
											? `${c.external_tracker}:${c.external_ref}`
											: "-"}
									</span>
								),
							},
							{ key: "updated", label: "Updated", render: (c) => <Time value={c.updated_at} /> },
						]}
					/>
				)}
			</Card>
			<Card
				title="Policy-as-code bundles"
				sub="Declarative admission and release gate policies (fail-closed default)"
			>
				{bundles.length === 0 ? (
					<EmptyState
						title="No policy bundles"
						hint="Upload YAML or JSON policy bundles via parcelot pac bundle-upsert or POST /api/v1/policy-as-code/bundles."
					/>
				) : (
					<Table
						rows={bundles}
						rowKey={(b) => b.id}
						columns={[
							{
								key: "name",
								label: "Bundle",
								primary: true,
								render: (b) => <span className="mono">{b.name}</span>,
							},
							{ key: "fmt", label: "Format", render: (b) => b.format },
							{
								key: "mode",
								label: "Fail mode",
								render: (b) => (
									<Tag tone={b.fail_mode === "fail_closed" ? "ok" : "warn"}>{b.fail_mode}</Tag>
								),
							},
							{ key: "updated", label: "Updated", render: (b) => <Time value={b.updated_at} /> },
						]}
					/>
				)}
			</Card>
		</div>
	);
}
