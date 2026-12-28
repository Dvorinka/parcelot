import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, GitPullRequest, Play, RefreshCw, ShieldAlert } from "lucide-react";
import { Link } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { Severity } from "./findings";
import { Select, Switch } from "./controls";
import {
	Button,
	Card,
	EmptyState,
	Notice,
	PageLoading,
	Segmented,
	Table,
	Tag,
	Time,
	type Tone,
} from "./ui";

type AutomationItemsResponse = ResponseOf<"/automation/items", "get">;
type AutomationItem = AutomationItemsResponse["items"][number];
type AutomationPolicyResponse = ResponseOf<"/projects/{id}/automation/policy", "get">;
type OpenIssueResponse = ResponseOf<"/projects/{id}/automation/open-issue", "post">;
type SyncAutomationResponse = ResponseOf<"/automation/sync", "post">;
type ReconcileAutomationResponse = ResponseOf<"/projects/{id}/automation/reconcile", "post">;
type AutomationPoliciesResponse = ResponseOf<"/automation/policies", "get">;
type ApplyAllAutomationPolicyResponse = ResponseOf<"/automation/policies/apply-all", "put">;
type ReconcileAllAutomationResponse = ResponseOf<"/automation/reconcile-all", "post">;
type Disclosure = AutomationPolicyResponse["policy"]["disclosure"];
type SeverityThreshold = "critical" | "high" | "medium" | "low";

const disclosureOptions: { value: Disclosure; label: string }[] = [
	{ value: "auto", label: "Auto (confidential when public)" },
	{ value: "confidential", label: "Confidential" },
	{ value: "public", label: "Full detail on GitHub" },
];

const severityOptions: { value: SeverityThreshold; label: string }[] = [
	{ value: "critical", label: "Critical" },
	{ value: "high", label: "High" },
	{ value: "medium", label: "Medium" },
	{ value: "low", label: "Low - every reported finding" },
];

function asSeverity(raw: string | undefined): SeverityThreshold {
	return raw === "critical" || raw === "high" || raw === "medium" || raw === "low" ? raw : "high";
}

function asGrouping(raw: string | null | undefined): "package" | "ecosystem" | "all" {
	return raw === "ecosystem" || raw === "all" ? raw : "package";
}

function automationStatusTone(status: AutomationItem["status"]): Tone {
	switch (status) {
		case "open":
			return "live";
		case "merged":
			return "ok";
		case "failed":
			return "err";
		default:
			return "outline";
	}
}

function errMsg(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

function PolicyFields({
	autoPR,
	onAutoPR,
	autoIssue,
	onAutoIssue,
	prMinSeverity,
	onPRMinSeverity,
	issueMinSeverity,
	onIssueMinSeverity,
	grouping,
	onGrouping,
	maxOpenPRs,
	onMaxOpenPRs,
	labelsText,
	onLabelsText,
	disclosure,
	onDisclosure,
	kevOnly,
	onKevOnly,
	fixSuggestions,
	onFixSuggestions,
	confidential,
	idPrefix,
}: {
	autoPR: boolean;
	onAutoPR: (v: boolean) => void;
	autoIssue: boolean;
	onAutoIssue: (v: boolean) => void;
	prMinSeverity: SeverityThreshold;
	onPRMinSeverity: (v: SeverityThreshold) => void;
	issueMinSeverity: SeverityThreshold;
	onIssueMinSeverity: (v: SeverityThreshold) => void;
	grouping: "package" | "ecosystem" | "all";
	onGrouping: (v: "package" | "ecosystem" | "all") => void;
	maxOpenPRs: number;
	onMaxOpenPRs: (v: number) => void;
	labelsText: string;
	onLabelsText: (v: string) => void;
	disclosure: Disclosure;
	onDisclosure: (v: Disclosure) => void;
	kevOnly: boolean;
	onKevOnly: (v: boolean) => void;
	fixSuggestions: boolean;
	onFixSuggestions: (v: boolean) => void;
	confidential: boolean;
	idPrefix: string;
}) {
	return (
		<>
			<div className="automation-policy-channels">
				<div className="automation-channel">
					<Switch
						checked={autoPR}
						onChange={onAutoPR}
						label="Auto-open fix PRs"
						description="Open deterministic manifest bumps after each scan for findings that meet the PR threshold."
						data-testid={`${idPrefix}-auto-pr`}
					/>
					<label className="field">
						<span>Minimum severity for PRs</span>
						<Select
							aria-label="Minimum severity for automatic pull requests"
							value={prMinSeverity}
							onChange={(e) => onPRMinSeverity(e.target.value as SeverityThreshold)}
						>
							{severityOptions.map((o) => (
								<option key={o.value} value={o.value}>
									{o.label}
								</option>
							))}
						</Select>
					</label>
				</div>
				<div className="automation-channel">
					<Switch
						checked={autoIssue}
						onChange={onAutoIssue}
						label="Auto-open tracking issues"
						description={
							confidential
								? "Confidential disclosure keeps issues out of GitHub for this repository."
								: "Maintain one deduplicated digest issue with remediation guidance and verification auto-close."
						}
						disabled={confidential}
						data-testid={`${idPrefix}-auto-issue`}
					/>
					<label className="field">
						<span>Minimum severity for issues</span>
						<Select
							aria-label="Minimum severity for automatic tracking issues"
							value={issueMinSeverity}
							onChange={(e) => onIssueMinSeverity(e.target.value as SeverityThreshold)}
							disabled={confidential}
						>
							{severityOptions.map((o) => (
								<option key={o.value} value={o.value}>
									{o.label}
								</option>
							))}
						</Select>
					</label>
				</div>
			</div>
			<div className="automation-policy-grid">
				<label className="field">
					<span>PR grouping</span>
					<Select
						aria-label="PR grouping mode"
						value={grouping}
						onChange={(e) => onGrouping(e.target.value as "package" | "ecosystem" | "all")}
					>
						<option value="package">One PR per package</option>
						<option value="ecosystem">Grouped per ecosystem</option>
						<option value="all">Single PR (all ecosystems)</option>
					</Select>
				</label>
				<label className="field">
					<span>Max open PRs</span>
					<input
						className="input"
						type="number"
						min={1}
						max={25}
						value={maxOpenPRs}
						onChange={(e) => onMaxOpenPRs(Math.min(25, Math.max(1, Number(e.target.value) || 5)))}
					/>
				</label>
				<label className="field">
					<span>Disclosure on GitHub</span>
					<Select
						aria-label="How much vulnerability detail Parcelot writes to GitHub"
						value={disclosure}
						onChange={(e) => onDisclosure(e.target.value as Disclosure)}
					>
						{disclosureOptions.map((o) => (
							<option key={o.value} value={o.value}>
								{o.label}
							</option>
						))}
					</Select>
				</label>
				<label className="field">
					<span>Labels</span>
					<input
						className="input"
						value={labelsText}
						onChange={(e) => onLabelsText(e.target.value)}
						placeholder="parcelot, security, dependencies"
					/>
				</label>
			</div>
			<div className="automation-policy-channels">
				<Switch
					checked={kevOnly}
					onChange={onKevOnly}
					label="CISA KEV only"
					description="Restrict PRs and issues to findings listed in CISA Known Exploited Vulnerabilities."
					data-testid={`${idPrefix}-kev-only`}
				/>
				<Switch
					checked={fixSuggestions}
					onChange={onFixSuggestions}
					label="Include fix suggestions"
					description="Add the safe upgrade version, deterministic lockfile commands, and verification steps to opened PRs and issues."
					data-testid={`${idPrefix}-fix-suggestions`}
				/>
			</div>
		</>
	);
}

export function ProjectAutomationPanel({
	projectId,
	repoFullName,
	archived,
}: {
	projectId: string;
	repoFullName: string;
	archived: boolean;
}) {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const encoded = encodeURIComponent(projectId);

	const itemsQuery = useQuery({
		queryKey: ["automation-items", projectId],
		queryFn: () =>
			api.get<AutomationItemsResponse>(`/automation/items?project_id=${encoded}&limit=50`),
		enabled: projectId !== "",
	});

	const policyQuery = useQuery({
		queryKey: ["automation-policy", projectId],
		queryFn: () => api.get<AutomationPolicyResponse>(`/projects/${encoded}/automation/policy`),
		enabled: projectId !== "",
	});

	const [autoPRDraft, setAutoPRDraft] = useState<boolean | null>(null);
	const [autoIssueDraft, setAutoIssueDraft] = useState<boolean | null>(null);
	const [kevOnlyDraft, setKevOnlyDraft] = useState<boolean | null>(null);
	const [fixSuggestionsDraft, setFixSuggestionsDraft] = useState<boolean | null>(null);
	const [prMinDraft, setPRMinDraft] = useState<SeverityThreshold | null>(null);
	const [issueMinDraft, setIssueMinDraft] = useState<SeverityThreshold | null>(null);
	const [groupingDraft, setGroupingDraft] = useState<string | null>(null);
	const [maxPRsDraft, setMaxPRsDraft] = useState<number | null>(null);
	const [labelsDraft, setLabelsDraft] = useState<string | null>(null);
	const [disclosureDraft, setDisclosureDraft] = useState<Disclosure | null>(null);
	const [feedback, setFeedback] = useState<{ tone: "ok" | "warn" | "err"; message: string } | null>(
		null,
	);

	const policy = policyQuery.data?.policy;
	const disclosure = disclosureDraft ?? policy?.disclosure ?? "auto";
	const confidential = policyQuery.data?.effective_disclosure === "confidential";
	const autoPR = autoPRDraft ?? policy?.auto_pr_enabled ?? false;
	const autoIssue = autoIssueDraft ?? policy?.auto_issue_enabled ?? false;
	const kevOnly = kevOnlyDraft ?? policy?.kev_only ?? false;
	const fixSuggestions = fixSuggestionsDraft ?? policy?.fix_suggestions_enabled ?? true;
	const prMinSeverity = asSeverity(prMinDraft ?? policy?.pr_min_severity ?? policy?.min_severity);
	const issueMinSeverity = asSeverity(
		issueMinDraft ?? policy?.issue_min_severity ?? policy?.min_severity,
	);
	const grouping = asGrouping(groupingDraft ?? policy?.grouping);
	const maxOpenPRs = maxPRsDraft ?? policy?.max_open_prs ?? 5;
	const labelsText =
		labelsDraft ?? (policy?.labels ?? ["parcelot", "security", "dependencies"]).join(", ");

	const invalidate = () => {
		void qc.invalidateQueries({ queryKey: ["automation-items"] });
		void qc.invalidateQueries({ queryKey: ["automation-policy", projectId] });
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
	};

	const savePolicy = useMutation({
		mutationFn: () => {
			const labels = labelsText
				.split(",")
				.map((s) => s.trim())
				.filter(Boolean);
			return api.put<AutomationPolicyResponse>(`/projects/${encoded}/automation/policy`, {
				auto_pr_enabled: autoPR,
				auto_issue_enabled: confidential ? false : autoIssue,
				pr_min_severity: prMinSeverity,
				issue_min_severity: issueMinSeverity,
				fix_suggestions_enabled: fixSuggestions,
				kev_only: kevOnly,
				grouping,
				max_open_prs: maxOpenPRs,
				labels,
				disclosure,
			});
		},
		onSuccess: () => {
			setAutoPRDraft(null);
			setAutoIssueDraft(null);
			setKevOnlyDraft(null);
			setFixSuggestionsDraft(null);
			setPRMinDraft(null);
			setIssueMinDraft(null);
			setGroupingDraft(null);
			setMaxPRsDraft(null);
			setLabelsDraft(null);
			setDisclosureDraft(null);
			setFeedback({
				tone: "ok",
				message: `Saved GitHub security automation policy for ${repoFullName}.`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not save automation policy.") }),
	});

	const openDigestIssue = useMutation({
		mutationFn: () =>
			api.post<OpenIssueResponse>(`/projects/${encoded}/automation/open-issue`, {
				mode: "digest",
				min_severity: issueMinSeverity,
			}),
		onSuccess: (res) => {
			setFeedback({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} GitHub issue #${res.item.external_number}: ${res.item.external_url}`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not open digest issue.") }),
	});

	const syncItems = useMutation({
		mutationFn: () =>
			api.post<SyncAutomationResponse>("/automation/sync", { project_id: projectId }),
		onSuccess: (res) => {
			setFeedback({
				tone: (res.errors ?? []).length > 0 ? "warn" : "ok",
				message: `Synced ${res.synced} open items (${res.merged} merged PRs, ${res.closed} auto-closed issues).`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not synchronize GitHub items.") }),
	});

	const reconcilePolicy = useMutation({
		mutationFn: () =>
			api.post<ReconcileAutomationResponse>(`/projects/${encoded}/automation/reconcile`, {}),
		onSuccess: (res) => {
			setFeedback({
				tone: (res.errors ?? []).length > 0 ? "warn" : "ok",
				message: `Policy reconcile complete: synced ${res.synced}, opened ${res.opened_prs} PR(s), updated ${res.updated_prs} PR(s), opened ${res.opened_issues} issue(s), redacted ${res.redacted}, skipped ${res.skipped}.`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not run automation policy.") }),
	});

	const items = itemsQuery.data?.items ?? [];

	return (
		<Card
			title="GitHub security automation"
			sub="Deterministic security fix PRs, deduplicated advisory tracking issues, and verification auto-close"
			testId="project-automation-panel"
			actions={
				canAdmin ? (
					<>
						<Button size="sm" disabled={syncItems.isPending} onClick={() => syncItems.mutate()}>
							<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
							{syncItems.isPending ? "Syncing…" : "Sync PRs & issues"}
						</Button>
						<Button
							size="sm"
							disabled={archived || (!autoPR && !autoIssue) || reconcilePolicy.isPending}
							onClick={() => reconcilePolicy.mutate()}
						>
							<Play size={13} strokeWidth={1.8} aria-hidden="true" />
							{reconcilePolicy.isPending ? "Running…" : "Run policy now"}
						</Button>
						<Button
							size="sm"
							variant="primary"
							disabled={archived || confidential || openDigestIssue.isPending}
							title={
								confidential
									? "Confidential disclosure: Parcelot opens no GitHub issues for this repository"
									: undefined
							}
							onClick={() => openDigestIssue.mutate()}
						>
							<ShieldAlert size={13} strokeWidth={1.8} aria-hidden="true" />
							{openDigestIssue.isPending ? "Opening…" : "Open digest issue"}
						</Button>
					</>
				) : undefined
			}
		>
			<div className="pad stack-sm">
				{feedback && <Notice tone={feedback.tone}>{feedback.message}</Notice>}
				{confidential && (
					<Notice>
						Confidential disclosure: fix PRs on {repoFullName} read as dependency bumps, with no
						advisory IDs, severities, or security labels. Parcelot opens no GitHub issues here and
						keeps the details in this control plane.
					</Notice>
				)}
				{canAdmin && (
					<div className="automation-policy" data-testid="automation-policy-form">
						<div className="automation-policy-head">
							<div className="section-label">Automation policy</div>
							<span className="hint">
								Findings at or above each channel's effective severity open automatically; KEV
								findings bypass the threshold unless KEV-only is on.
							</span>
						</div>
						<PolicyFields
							autoPR={autoPR}
							onAutoPR={setAutoPRDraft}
							autoIssue={autoIssue}
							onAutoIssue={setAutoIssueDraft}
							prMinSeverity={prMinSeverity}
							onPRMinSeverity={setPRMinDraft}
							issueMinSeverity={issueMinSeverity}
							onIssueMinSeverity={setIssueMinDraft}
							grouping={grouping}
							onGrouping={(v) => setGroupingDraft(v)}
							maxOpenPRs={maxOpenPRs}
							onMaxOpenPRs={setMaxPRsDraft}
							labelsText={labelsText}
							onLabelsText={setLabelsDraft}
							disclosure={disclosure}
							onDisclosure={setDisclosureDraft}
							kevOnly={kevOnly}
							onKevOnly={setKevOnlyDraft}
							fixSuggestions={fixSuggestions}
							onFixSuggestions={setFixSuggestionsDraft}
							confidential={confidential}
							idPrefix="project-automation"
						/>
						<div className="automation-policy-footer">
							<span className="hint">
								Low includes every reported finding. Disabled channels stay off regardless of
								threshold.
							</span>
							<Button
								size="sm"
								variant="primary"
								disabled={savePolicy.isPending}
								onClick={() => savePolicy.mutate()}
							>
								{savePolicy.isPending ? "Saving…" : "Save policy"}
							</Button>
						</div>
					</div>
				)}
			</div>

			{itemsQuery.isLoading ? (
				<PageLoading />
			) : items.length === 0 ? (
				<EmptyState
					icon={<GitPullRequest size={18} strokeWidth={1.6} />}
					title="No GitHub PRs or tracking issues yet"
					hint="Open fix PRs directly from Vulnerable Packages, or click Open digest issue above to track unresolved advisories on GitHub."
				/>
			) : (
				<AutomationItemsTable items={items} />
			)}
		</Card>
	);
}

export function PortfolioAutomationCard() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [kindFilter, setKindFilter] = useState<"" | "pull_request" | "issue">("");
	const [statusFilter, setStatusFilter] = useState<"" | "open" | "merged" | "closed">("open");
	const [showDefaults, setShowDefaults] = useState(false);
	const [autoPR, setAutoPR] = useState(false);
	const [autoIssue, setAutoIssue] = useState(false);
	const [prMinSeverity, setPRMinSeverity] = useState<SeverityThreshold>("high");
	const [issueMinSeverity, setIssueMinSeverity] = useState<SeverityThreshold>("high");
	const [fixSuggestions, setFixSuggestions] = useState(true);
	const [kevOnly, setKevOnly] = useState(false);
	const [grouping, setGrouping] = useState<"package" | "ecosystem" | "all">("package");
	const [maxOpenPRs, setMaxOpenPRs] = useState(5);
	const [labelsText, setLabelsText] = useState("security,parcelot");
	const [defaultDisclosure, setDefaultDisclosure] = useState<Disclosure>("auto");
	const [feedback, setFeedback] = useState<{ tone: "ok" | "warn" | "err"; message: string } | null>(
		null,
	);

	const query = useQuery({
		queryKey: ["automation-items", "portfolio", kindFilter, statusFilter],
		queryFn: () => {
			const params = new URLSearchParams({ limit: "100" });
			if (kindFilter) params.set("kind", kindFilter);
			if (statusFilter) params.set("status", statusFilter);
			return api.get<AutomationItemsResponse>(`/automation/items?${params.toString()}`);
		},
		refetchInterval: 20000,
	});

	const policiesQuery = useQuery({
		queryKey: ["automation-policies", "portfolio"],
		queryFn: () => api.get<AutomationPoliciesResponse>("/automation/policies"),
		refetchInterval: 30000,
	});

	const syncMutation = useMutation({
		mutationFn: () => api.post<SyncAutomationResponse>("/automation/sync", {}),
		onSuccess: (res) => {
			setFeedback({
				tone: (res.errors ?? []).length > 0 ? "warn" : "ok",
				message: `Synchronized ${res.synced} items across repositories (${res.merged} merged PRs, ${res.closed} closed issues).`,
			});
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		},
		onError: (err) => setFeedback({ tone: "err", message: errMsg(err, "Sync failed.") }),
	});

	const reconcileAllMutation = useMutation({
		mutationFn: () => api.post<ReconcileAllAutomationResponse>("/automation/reconcile-all", {}),
		onSuccess: (res) => {
			setFeedback({
				tone: res.queued > 0 ? "ok" : "warn",
				message: `Queued ${res.queued} automation reconciliation job(s) (${res.skipped} skipped).`,
			});
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
			void qc.invalidateQueries({ queryKey: ["automation-policies"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
		onError: (err) => setFeedback({ tone: "err", message: errMsg(err, "Reconcile all failed.") }),
	});

	const applyAllMutation = useMutation({
		mutationFn: () => {
			const labels = labelsText
				.split(",")
				.map((s) => s.trim())
				.filter(Boolean);
			return api.put<ApplyAllAutomationPolicyResponse>("/automation/policies/apply-all", {
				auto_pr_enabled: autoPR,
				auto_issue_enabled: defaultDisclosure === "confidential" ? false : autoIssue,
				pr_min_severity: prMinSeverity,
				issue_min_severity: issueMinSeverity,
				fix_suggestions_enabled: fixSuggestions,
				kev_only: kevOnly,
				grouping,
				max_open_prs: Number.isFinite(maxOpenPRs) ? Math.min(25, Math.max(1, maxOpenPRs)) : 5,
				labels,
				disclosure: defaultDisclosure,
			});
		},
		onSuccess: (res) => {
			setFeedback({
				tone: "ok",
				message: `Applied automation defaults to ${res.updated} active GitHub repositories (${res.skipped} skipped).`,
			});
			setShowDefaults(false);
			void qc.invalidateQueries({ queryKey: ["automation-policies"] });
			void qc.invalidateQueries({ queryKey: ["automation-policy"] });
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Failed to update portfolio defaults.") }),
	});

	const items = query.data?.items ?? [];
	const policySummary = policiesQuery.data;

	return (
		<Card
			title="GitHub security PRs & tracking issues"
			sub="Direct manifest patch pull requests and idempotent advisory issues with post-scan auto-close"
			testId="portfolio-automation-card"
			actions={
				<div className="projects-toolbar">
					<Segmented<"" | "pull_request" | "issue">
						label="Filter automation items by kind"
						value={kindFilter}
						onChange={setKindFilter}
						options={[
							{ id: "", label: "All" },
							{ id: "pull_request", label: "Pull requests" },
							{ id: "issue", label: "Issues" },
						]}
					/>
					<Select
						className="input w-auto max-w-full"
						aria-label="Filter automation items by status"
						value={statusFilter}
						onChange={(e) => setStatusFilter(e.target.value as "" | "open" | "merged" | "closed")}
					>
						<option value="">All states</option>
						<option value="open">Open</option>
						<option value="merged">Merged</option>
						<option value="closed">Closed</option>
					</Select>
					{canAdmin && (
						<>
							<Button
								size="sm"
								disabled={reconcileAllMutation.isPending}
								onClick={() => reconcileAllMutation.mutate()}
							>
								<Play size={13} strokeWidth={1.8} aria-hidden="true" />
								{reconcileAllMutation.isPending ? "Reconciling…" : "Reconcile all"}
							</Button>
							<Button
								size="sm"
								disabled={syncMutation.isPending}
								onClick={() => syncMutation.mutate()}
							>
								<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
								{syncMutation.isPending ? "Syncing…" : "Sync PRs & issues"}
							</Button>
							<Button
								size="sm"
								onClick={() => {
									if (!showDefaults) {
										const policies = policiesQuery.data?.policies ?? [];
										const seed =
											policies.find((p) => p.auto_pr_enabled || p.auto_issue_enabled) ??
											policies[0];
										if (seed) {
											setAutoPR(seed.auto_pr_enabled);
											setAutoIssue(seed.auto_issue_enabled);
											setPRMinSeverity(asSeverity(seed.pr_min_severity || seed.min_severity));
											setIssueMinSeverity(asSeverity(seed.issue_min_severity || seed.min_severity));
											setFixSuggestions(seed.fix_suggestions_enabled ?? true);
											setKevOnly(seed.kev_only);
											if (
												seed.grouping === "package" ||
												seed.grouping === "ecosystem" ||
												seed.grouping === "all"
											) {
												setGrouping(seed.grouping);
											}
											setMaxOpenPRs(seed.max_open_prs);
											setLabelsText(seed.labels.join(", "));
											setDefaultDisclosure(seed.disclosure);
										}
									}
									setShowDefaults((v) => !v);
								}}
							>
								{showDefaults ? "Hide defaults" : "Configure portfolio defaults"}
							</Button>
						</>
					)}
				</div>
			}
		>
			{policySummary && (
				<div className="automation-summary-strip">
					<span>
						<strong>{policySummary.total_github_projects}</strong> active GitHub repositories ·
						Auto-PR enabled on <strong>{policySummary.auto_pr_enabled}</strong> · Auto-Issue enabled
						on <strong>{policySummary.auto_issue_enabled}</strong>
					</span>
					<span className="muted">
						PRs open under your connected GitHub App bot identity (`@parcelot rebase`, `close`,
						`ignore`)
					</span>
				</div>
			)}
			{canAdmin && showDefaults && (
				<form
					className="automation-policy-defaults"
					onSubmit={(e) => {
						e.preventDefault();
						applyAllMutation.mutate();
					}}
				>
					<div className="automation-policy-head">
						<div className="section-label">Portfolio defaults</div>
						<span className="hint">
							Applies to every active GitHub repository. Per-project overrides stay available in
							each project's Automation tab.
						</span>
					</div>
					<div className="automation-policy">
						<PolicyFields
							autoPR={autoPR}
							onAutoPR={setAutoPR}
							autoIssue={autoIssue}
							onAutoIssue={setAutoIssue}
							prMinSeverity={prMinSeverity}
							onPRMinSeverity={setPRMinSeverity}
							issueMinSeverity={issueMinSeverity}
							onIssueMinSeverity={setIssueMinSeverity}
							grouping={grouping}
							onGrouping={setGrouping}
							maxOpenPRs={maxOpenPRs}
							onMaxOpenPRs={setMaxOpenPRs}
							labelsText={labelsText}
							onLabelsText={setLabelsText}
							disclosure={defaultDisclosure}
							onDisclosure={setDefaultDisclosure}
							kevOnly={kevOnly}
							onKevOnly={setKevOnly}
							fixSuggestions={fixSuggestions}
							onFixSuggestions={setFixSuggestions}
							confidential={defaultDisclosure === "confidential"}
							idPrefix="portfolio-automation"
						/>
						<div className="automation-policy-footer">
							<span className="hint">
								Confidential disclosure keeps issues off GitHub and redacts security detail from
								PRs.
							</span>
							<Button size="sm" type="submit" disabled={applyAllMutation.isPending}>
								{applyAllMutation.isPending ? "Applying…" : "Apply to all GitHub repos"}
							</Button>
						</div>
					</div>
					<div className="row-actions">
						<Button size="sm" onClick={() => setShowDefaults(false)}>
							Cancel
						</Button>
					</div>
				</form>
			)}
			{feedback && (
				<div className="pad">
					<Notice tone={feedback.tone}>{feedback.message}</Notice>
				</div>
			)}
			{query.isLoading ? (
				<PageLoading />
			) : items.length === 0 ? (
				<EmptyState
					icon={<GitPullRequest size={18} strokeWidth={1.6} />}
					title="No tracked security PRs or issues"
					hint="Use Vulnerabilities to open 1-click fix PRs or advisory tracking issues directly against GitHub repositories."
				/>
			) : (
				<AutomationItemsTable items={items} showProject />
			)}
		</Card>
	);
}

function AutomationItemsTable({
	items,
	showProject = false,
}: {
	items: AutomationItem[];
	showProject?: boolean;
}) {
	return (
		<Table<AutomationItem>
			rows={items}
			rowKey={(it) => it.id}
			minWidth={0}
			columns={[
				{
					key: "item",
					label: "PR / Issue",
					primary: true,
					render: (it) => (
						<>
							<div className="cell-main row-actions">
								<span className="muted text-[12px] font-medium">
									{it.kind === "pull_request" ? "PR" : "Issue"}
								</span>
								{it.external_url ? (
									<a
										className="link inline-flex items-center gap-1"
										href={it.external_url}
										target="_blank"
										rel="noreferrer"
									>
										#{it.external_number} {it.title}
										<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
									</a>
								) : (
									<span>{it.title}</span>
								)}
							</div>
							<div className="cell-sub mono">
								{showProject && (
									<>
										<Link className="link" to={`/projects/${it.project_id}`}>
											{it.project_name || shortSHA(it.project_id, 8)}
										</Link>{" "}
										·{" "}
									</>
								)}
								{it.package_name}
								{it.target_version ? ` → ${it.target_version}` : ""}
								{it.source_path ? ` · ${it.source_path}` : ""}
							</div>
						</>
					),
				},
				{
					key: "sev",
					label: "Max severity",
					nowrap: true,
					render: (it) => <Severity value={it.max_severity} />,
				},
				{
					key: "advisories",
					label: "Advisories",
					nowrap: true,
					render: (it) => (
						<span className="muted num text-[13px]">
							{it.finding_count} {it.finding_count === 1 ? "finding" : "findings"}
						</span>
					),
				},
				{
					key: "status",
					label: "Status",
					nowrap: true,
					render: (it) => (
						<Tag tone={automationStatusTone(it.status)} dot>
							{it.status}
						</Tag>
					),
				},
				{
					key: "updated",
					label: "Updated",
					nowrap: true,
					render: (it) => <Time value={it.updated_at} />,
				},
			]}
		/>
	);
}
