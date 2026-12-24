import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { ExternalLink, RefreshCw, ShieldCheck } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, fileSize, scanTypeLabel, shortSHA, targetRef } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { ecosystemLabel } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	Disclosure,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";
import { DependencyDiffPanel } from "../components/dependency-diff";
import { IncompleteScanNotice, Severity } from "../components/findings";
import { DependencyGraphPanel } from "../components/dependency-graph";
import { ProjectScanPanel } from "../components/project-scan";
import { ProjectAutomationPanel } from "../components/automation-panel";
import { Knight } from "../components/brand";
import { MiniMap, Tabs as ParcelTabs } from "../components/parcel";
import type { PackageGroup } from "../components/board";

type Projects = ResponseOf<"/projects", "get">;
type PolicyEvaluations = ResponseOf<"/projects/{id}/policy/evaluations", "get">;
type PublishGateResult = ResponseOf<"/projects/{id}/policy/publish-gate", "post">;
type SupplyChainResponse = ResponseOf<"/projects/{id}/supply-chain-signals", "get">;
type SupplyChainSignal = SupplyChainResponse["signals"][number];
type Inventory = ResponseOf<"/projects/{id}/inventory", "get">;
type Dependency = Inventory["dependencies"][number];
type Entry = Inventory["entries"][number];
type PackagesResponse = ResponseOf<"/findings/packages", "get">;
type ScansResponse = ResponseOf<"/scan-requests", "get">;
type ProjectFindingsResponse = ResponseOf<"/projects/{id}/findings", "get">;
type ProjectTab = "fixes" | "packages" | "scans" | "automation" | "settings";

const DEP_PAGE_OPTIONS = [25, 50, 100];

function kindLabel(kind: "manifest" | "lockfile" | "both" | "config" | "config-candidate") {
	return kind === "both" ? "manifest + lockfile" : kind;
}

function parserLabel(status?: string) {
	if (!status || status === "not_requested") return "not requested";
	return status;
}

export function ProjectDetailPage() {
	const projectID = useParams().id ?? "";
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [searchParams, setSearchParams] = useSearchParams();
	const rawTab = searchParams.get("tab");
	const activeTab: ProjectTab =
		rawTab === "packages" || rawTab === "scans" || rawTab === "automation" || rawTab === "settings"
			? rawTab
			: "fixes";
	const setActiveTab = (tab: ProjectTab) => {
		const next = new URLSearchParams(searchParams);
		if (tab === "fixes") next.delete("tab");
		else next.set("tab", tab);
		setSearchParams(next, { replace: true });
	};
	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const packagesQuery = useQuery({
		queryKey: ["project-packages", projectID],
		queryFn: () =>
			api.get<PackagesResponse>(
				`/findings/packages?project_id=${encodeURIComponent(projectID)}&sort=impact&limit=200`,
			),
		enabled: projectID.length > 0,
		refetchInterval: 30000,
	});
	const scansQuery = useQuery({
		queryKey: ["project-scans", projectID],
		queryFn: () =>
			api.get<ScansResponse>(`/scan-requests?project_id=${encodeURIComponent(projectID)}&limit=25`),
		enabled: projectID.length > 0,
		refetchInterval: 30000,
	});
	const projectFindingsQuery = useQuery({
		queryKey: ["project-findings", projectID, 0, "summary"],
		queryFn: () =>
			api.get<ProjectFindingsResponse>(
				`/projects/${encodeURIComponent(projectID)}/findings?limit=1`,
			),
		enabled: projectID.length > 0,
	});
	const [depView, setDepView] = useState<"list" | "graph">("list");
	const policyQuery = useQuery({
		queryKey: ["project-policy-evaluations", projectID],
		queryFn: () =>
			api.get<PolicyEvaluations>(
				`/projects/${encodeURIComponent(projectID)}/policy/evaluations?limit=5`,
			),
		enabled: projectID.length > 0,
	});
	const signalsQuery = useQuery({
		queryKey: ["project-supply-chain", projectID],
		queryFn: () =>
			api.get<SupplyChainResponse>(
				`/projects/${encodeURIComponent(projectID)}/supply-chain-signals`,
			),
		enabled: projectID.length > 0 && activeTab === "fixes",
	});
	const [includeScorecard, setIncludeScorecard] = useState(false);
	const [signalFeedback, setSignalFeedback] = useState<string | null>(null);
	const [gatePrNumber, setGatePrNumber] = useState("");
	const [gateResult, setGateResult] = useState<PublishGateResult | null>(null);
	const [gateError, setGateError] = useState<string | null>(null);
	const publishGate = useMutation({
		mutationFn: () => {
			const body: { pr_number?: number } = {};
			const pr = Number(gatePrNumber.trim());
			if (gatePrNumber.trim() !== "" && Number.isFinite(pr) && pr > 0) {
				body.pr_number = pr;
			}
			return api.post<PublishGateResult>(
				`/projects/${encodeURIComponent(projectID)}/policy/publish-gate`,
				body,
			);
		},
		onSuccess: (res) => {
			setGateError(null);
			setGateResult(res);
		},
		onError: (err) => {
			setGateResult(null);
			setGateError(err instanceof APIError ? err.message : "Could not publish the policy gate.");
		},
	});
	const refreshSignals = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/projects/{id}/supply-chain-signals/refresh", "post">>(
				`/projects/${encodeURIComponent(projectID)}/supply-chain-signals/refresh`,
				{ include_scorecard: includeScorecard },
			),
		onSuccess: (res) => {
			setSignalFeedback(`Refreshed ${res.summary.total.toLocaleString()} supply-chain signals.`);
			void qc.invalidateQueries({ queryKey: ["project-supply-chain", projectID] });
			void qc.invalidateQueries({ queryKey: ["project-policy-evaluations", projectID] });
			void qc.invalidateQueries({ queryKey: ["project-policy", projectID] });
		},
	});
	const [dependencyOffset, setDependencyOffset] = useState(0);
	const [depPageSize, setDepPageSize] = useState(50);
	const [depSearch, setDepSearch] = useState("");
	const debouncedDepSearch = useDebouncedValue(depSearch.trim(), 220);
	const [depEcosystem, setDepEcosystem] = useState("");
	const [depRelationship, setDepRelationship] = useState<"" | "direct" | "transitive" | "unknown">(
		"",
	);
	const [depFileEntryId, setDepFileEntryId] = useState("");
	const [fileSearch, setFileSearch] = useState("");
	useEffect(() => {
		setDependencyOffset(0);
		setDepSearch("");
		setDepEcosystem("");
		setDepRelationship("");
		setDepFileEntryId("");
		setFileSearch("");
		setSignalFeedback(null);
		setGatePrNumber("");
		setGateResult(null);
		setGateError(null);
	}, [projectID]);
	useEffect(() => {
		setDependencyOffset(0);
	}, [debouncedDepSearch, depEcosystem, depRelationship, depFileEntryId, depPageSize]);
	const inventoryQuery = useQuery({
		queryKey: [
			"project-inventory",
			projectID,
			debouncedDepSearch,
			depEcosystem,
			depRelationship,
			depFileEntryId,
			depPageSize,
			dependencyOffset,
		],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(depPageSize),
				offset: String(dependencyOffset),
			});
			if (debouncedDepSearch) q.set("q", debouncedDepSearch);
			if (depEcosystem) q.set("ecosystem", depEcosystem);
			if (depRelationship) q.set("relationship", depRelationship);
			if (depFileEntryId) q.set("file_entry_id", depFileEntryId);
			return api.get<Inventory>(
				`/projects/${encodeURIComponent(projectID)}/inventory?${q.toString()}`,
			);
		},
		enabled: projectID.length > 0,
		refetchInterval: 20000,
		placeholderData: (prev) => prev,
	});
	if (
		(projectsQuery.isLoading && !projectsQuery.data) ||
		(inventoryQuery.isLoading && !inventoryQuery.data)
	) {
		return <PageLoading />;
	}
	const project = projectsQuery.data?.projects.find((p) => p.id === projectID);
	if (!project) {
		return (
			<>
				<PageHeader title="Project not found" crumbs={[{ to: "/projects", label: "Projects" }]} />
				<Card>
					<EmptyState
						title="Project not found"
						hint="The repository is not imported in this organization, or the provider removed it."
						action={
							<ButtonLink to="/projects" variant="primary">
								Back to projects
							</ButtonLink>
						}
					/>
				</Card>
			</>
		);
	}
	const inventory = inventoryQuery.data;
	const snapshot = inventory?.snapshot ?? null;
	const entries = inventory?.entries ?? [];
	const ingestionByEntry = new Map((inventory?.ingestions ?? []).map((i) => [i.file_entry_id, i]));
	const entryByID = new Map(entries.map((e) => [e.id, e]));
	const ingestionCounts = inventory?.ingestion_counts;
	const dependencies = inventory?.dependencies ?? [];
	const dependencyCounts = inventory?.dependency_counts;
	const dependencyFileCounts = inventory?.dependency_file_counts ?? {};
	const dependencyTotal = inventory?.dependency_page?.total ?? 0;
	const inventoryError = inventoryQuery.error instanceof Error ? inventoryQuery.error.message : "";
	const faults = ingestionCounts ? ingestionCounts.skipped + ingestionCounts.errors : 0;
	const depEcosystems = Array.from(
		new Set(entries.map((e) => e.ecosystem).filter((eco): eco is string => Boolean(eco))),
	).sort();
	const depFiltersActive =
		depSearch.trim() !== "" ||
		depEcosystem !== "" ||
		depRelationship !== "" ||
		depFileEntryId !== "";
	const fileNeedle = fileSearch.trim().toLowerCase();
	const visibleEntries = entries.filter((e) => {
		if (!fileNeedle) return true;
		return (
			e.path.toLowerCase().includes(fileNeedle) ||
			(e.ecosystem ?? "").toLowerCase().includes(fileNeedle) ||
			(e.config_type ?? "").toLowerCase().includes(fileNeedle) ||
			e.file_kind.toLowerCase().includes(fileNeedle)
		);
	});
	const na = <span className="muted">—</span>;
	const projectGroups: PackageGroup[] = packagesQuery.data?.packages ?? [];
	const pkgSummary = packagesQuery.data?.summary;
	const latestEvidence = projectFindingsQuery.data?.evidence ?? null;
	const incompleteFiles = latestEvidence?.incomplete_file_count ?? 0;
	const posture = projectFindingsQuery.data?.posture ?? null;
	const postureOffBranch = Boolean(posture && !posture.counts_toward_posture);
	const latestScan =
		(scansQuery.data?.scan_requests ?? []).find((x) => x.status === "succeeded") ??
		scansQuery.data?.scan_requests?.[0];
	const scanHistory = scansQuery.data?.scan_requests ?? [];
	const nextGroup = [...projectGroups].sort(
		(a, b) =>
			Number(b.kev_exploited) - Number(a.kev_exploited) || b.fixable_count - a.fixable_count,
	)[0];
	const policyEval = policyQuery.data?.evaluations[0];
	const headerTitle = (() => {
		const sum = packagesQuery.data?.summary;
		const pkgs = packagesQuery.data?.packages ?? [];
		if (sum && sum.total > 0) {
			return `${sum.total.toLocaleString()} advisories across ${pkgs.length.toLocaleString()} packages. ${(sum.fixable ?? 0).toLocaleString()} have a fixed version.`;
		}
		if (snapshot)
			return `${project.repo_full_name}: ${(snapshot.lockfile_count + snapshot.manifest_count).toLocaleString()} dependency files read, no known advisories.`;
		return project.repo_full_name;
	})();

	return (
		<>
			<PageHeader
				crumbs={[{ to: "/projects", label: "Projects" }]}
				title={headerTitle}
				desc={
					<>
						{project.repo_full_name} · {project.provider} · <code>{project.default_branch}</code>
						{project.archived && " · archived"}
					</>
				}
				actions={
					<a className="btn btn-sm" href={project.repo_url} target="_blank" rel="noreferrer">
						<ExternalLink size={14} strokeWidth={1.8} />
						Repository
					</a>
				}
			/>
			{postureOffBranch && posture?.notice && (
				<Notice tone="warn">
					<b>{posture.notice}</b>
				</Notice>
			)}
			{incompleteFiles > 0 && (
				<IncompleteScanNotice coverage={latestEvidence?.coverage} count={incompleteFiles} />
			)}

			{/* The project's own board, zoomed, beside the latest scan verdict. */}
			<div className="pn-grid pn-split">
				{projectGroups.length > 0 ? (
					<Link
						to={`/vulnerabilities?project=${encodeURIComponent(projectID)}`}
						className="pn-parcel"
						style={{ display: "flex", flexDirection: "column", gap: 12, padding: 12 }}
					>
						<div style={{ height: 360, position: "relative" }}>
							<MiniMap groups={projectGroups} hot={nextGroup?.package_name} />
						</div>
						<div
							style={{
								padding: "0 8px 6px",
								display: "flex",
								justifyContent: "space-between",
								gap: 12,
								flexWrap: "wrap",
							}}
						>
							<span>
								<b style={{ fontSize: 18 }}>
									{nextGroup ? nextGroup.package_name : "All packages"}
								</b>
								{nextGroup && (
									<span className="pn-muted">
										{" "}
										clears {nextGroup.fixable_count} of {nextGroup.finding_count} advisories
									</span>
								)}
							</span>
							<span className="pn-link">
								{pkgSummary?.total ?? projectGroups.length} advisories · open in Vulnerabilities
							</span>
						</div>
					</Link>
				) : (
					<div
						className="pn-parcel"
						style={{ display: "grid", placeItems: "center", minHeight: 320 }}
					>
						<div style={{ textAlign: "center" }}>
							<Knight size={140} calm />
							<p className="pn-muted" style={{ marginTop: 8 }}>
								{packagesQuery.isLoading
									? "Loading this repository's map…"
									: "No vulnerable packages found in this repository."}
							</p>
						</div>
					</div>
				)}
				<section className="pn-parcel">
					<h2>Latest scan</h2>
					<dl className="pn-dl" style={{ marginTop: 8 }}>
						<div>
							<dt>Last scan</dt>
							<dd>
								{latestScan ? (
									<>
										{scanTypeLabel(latestScan.scan_type)} · <StatusTag status={latestScan.status} />
									</>
								) : (
									"No scan recorded"
								)}
							</dd>
						</div>
						<div>
							<dt>Branch</dt>
							<dd className="pn-mono">
								{snapshot?.commit_sha
									? shortSHA(snapshot.commit_sha, 8)
									: latestScan
										? targetRef(latestScan.target)
										: project.default_branch}
							</dd>
						</div>
						<div>
							<dt>Coverage</dt>
							<dd>
								{incompleteFiles > 0
									? `Incomplete · ${incompleteFiles} file${incompleteFiles === 1 ? "" : "s"} could not be read`
									: postureOffBranch && posture
										? `Not counted · posture follows ${posture.default_branch}`
										: faults > 0
											? `Partial · ${faults} file${faults === 1 ? "" : "s"} failed`
											: snapshot
												? "Full inventory read"
												: latestScan?.status === "succeeded"
													? "Read from the latest upload"
													: "Not read yet"}
							</dd>
						</div>
						<div>
							<dt>Critical / High</dt>
							<dd className="pn-num">
								{pkgSummary
									? `${pkgSummary.critical.toLocaleString()} / ${pkgSummary.high.toLocaleString()}`
									: na}
							</dd>
						</div>
						<div>
							<dt>Policy</dt>
							<dd>
								{policyEval ? (
									<StatusTag status={policyEval.verdict} label={policyEval.verdict} />
								) : (
									"Not evaluated"
								)}
							</dd>
						</div>
					</dl>
					<div className="pn-actions" style={{ marginTop: 14 }}>
						{nextGroup && (
							<ButtonLink
								to={`/vulnerabilities?project=${encodeURIComponent(projectID)}&q=${encodeURIComponent(nextGroup.package_name)}`}
								variant="primary"
								size="sm"
							>
								Fix {nextGroup.package_name}
							</ButtonLink>
						)}
						<ButtonLink to={`/updates?project=${encodeURIComponent(projectID)}`} size="sm">
							Updates
						</ButtonLink>
					</div>
				</section>
			</div>

			<div style={{ marginTop: 10 }}>
				<ParcelTabs<ProjectTab>
					label="Project sections"
					value={activeTab}
					onChange={setActiveTab}
					options={[
						{ id: "fixes", label: "Fixes", count: projectGroups.length },
						{ id: "packages", label: "Packages", count: dependencyCounts?.total },
						{ id: "scans", label: "Scans", count: scanHistory.length },
						{ id: "automation", label: "Automation" },
						{ id: "settings", label: "Settings" },
					]}
				/>
			</div>

			{activeTab === "fixes" && (
				<>
					{projectGroups.length > 0 ? (
						<section className="pn-parcel pn-flush" style={{ marginTop: 10 }}>
							<Table<PackageGroup>
								testId="project-fixes"
								rows={projectGroups}
								rowKey={(g) => g.key}
								minWidth={0}
								columns={[
									{
										key: "pkg",
										label: "Package",
										primary: true,
										render: (g) => (
											<>
												<div className="cell-main">
													<Link
														className="link"
														to={`/vulnerabilities?project=${encodeURIComponent(projectID)}&q=${encodeURIComponent(g.package_name)}`}
													>
														{g.package_name}
													</Link>
												</div>
												<div className="cell-sub mono">
													{ecosystemLabel(g.ecosystem)} · {g.source_path}
												</div>
											</>
										),
									},
									{
										key: "version",
										label: "Version",
										nowrap: true,
										render: (g) => (
											<>
												<code>{compactVersion(g.package_version)}</code>
												{g.suggested_version && (
													<div className="cell-sub mono">
														→ {compactVersion(g.suggested_version)}
													</div>
												)}
											</>
										),
									},
									{
										key: "worst",
										label: "Worst",
										nowrap: true,
										render: (g) => (
											<Severity
												value={g.effective_severity || g.max_severity}
												baseSeverity={g.max_severity}
											/>
										),
									},
									{
										key: "advisories",
										label: "Advisories",
										nowrap: true,
										render: (g) => (
											<span className="pn-num">
												{g.finding_count}
												<span className="pn-muted"> · {g.fixable_count} fixable</span>
											</span>
										),
									},
									{
										key: "action",
										label: "Action",
										hideLabel: true,
										nowrap: true,
										render: (g) =>
											g.suggested_version ? (
												<Link
													className="pn-link"
													to={`/vulnerabilities?project=${encodeURIComponent(projectID)}&q=${encodeURIComponent(g.package_name)}`}
												>
													Review fix
												</Link>
											) : (
												<span className="pn-muted">No fix yet</span>
											),
									},
								]}
							/>
						</section>
					) : (
						<section className="pn-parcel" style={{ marginTop: 10 }}>
							<EmptyState
								icon={<Knight size={110} calm />}
								title="Nothing to fix"
								hint={
									snapshot
										? `All ${(snapshot.lockfile_count + snapshot.manifest_count).toLocaleString()} dependency files were checked and none has a known advisory.`
										: "No packages with known advisories were found in this repository."
								}
							/>
						</section>
					)}

					{policyEval && (
						<Card
							title="Org Policy verdict"
							sub={`Policy revision ${policyEval.policy_revision} · evaluated ${new Date(policyEval.evaluated_at).toLocaleString()}`}
							actions={<StatusTag status={policyEval.verdict} label={policyEval.verdict} />}
							className="mt-4"
						>
							<div className="pad stack-sm">
								<div className="figures">
									<div
										className="figure"
										data-tone={
											policyEval.verdict === "fail"
												? "err"
												: policyEval.verdict === "pass"
													? "ok"
													: undefined
										}
									>
										<span>Verdict</span>
										<strong className="figure-text">{policyEval.verdict}</strong>
									</div>
									<div className="figure">
										<span>Violations</span>
										<strong>{policyEval.violation_count}</strong>
									</div>
									<div className="figure">
										<span>Warnings</span>
										<strong>{policyEval.warning_count}</strong>
									</div>
									<div className="figure">
										<span>Revision</span>
										<strong>{policyEval.policy_revision}</strong>
									</div>
								</div>
								{policyEval.commit_sha && (
									<p className="note">
										Commit <code>{shortSHA(policyEval.commit_sha)}</code>
									</p>
								)}
								{canAdmin && (
									<div className="schedule-box" data-testid="publish-gate-control">
										<div className="section-label">Publish gate</div>
										<div className="schedule-actions">
											<Input
												type="number"
												min={1}
												className="input w-36"
												aria-label="Pull request number (optional)"
												placeholder="PR # (optional)"
												value={gatePrNumber}
												disabled={publishGate.isPending}
												onChange={(e) => setGatePrNumber(e.target.value)}
											/>
											<Button
												size="sm"
												data-testid="publish-gate-button"
												disabled={publishGate.isPending}
												onClick={() => {
													if (
														!window.confirm(
															`Publish the policy verdict for ${project.repo_full_name} as a check on the forge?`,
														)
													)
														return;
													setGateResult(null);
													setGateError(null);
													publishGate.mutate();
												}}
											>
												{publishGate.isPending ? "Publishing…" : "Publish gate"}
											</Button>
										</div>
										{gateError && <Notice tone="err">{gateError}</Notice>}
										{gateResult && (
											<Notice tone="ok">
												Gate published: verdict <b>{gateResult.verdict}</b> ({gateResult.conclusion}
												)
												{gateResult.check_run_url && (
													<>
														{" · "}
														<a
															className="link"
															href={gateResult.check_run_url}
															target="_blank"
															rel="noreferrer"
														>
															open check run
														</a>
													</>
												)}
												{gateResult.comment_error &&
													` · PR comment failed: ${gateResult.comment_error}`}
											</Notice>
										)}
									</div>
								)}
								{policyEval.violations.length > 0 && (
									<details className="surface-well disclosure">
										<summary className="disclosure-summary disclosure-head">
											<span className="disclosure-title">
												Violations &amp; warnings ({policyEval.violations.length})
											</span>
											<span className="disclosure-chev" aria-hidden="true">
												▾
											</span>
										</summary>
										<div className="disclosure-body">
											{policyEval.violations.map((v, i) => {
												const rec = v as Record<string, unknown>;
												const text =
													(rec.message as string) ||
													(rec.detail as string) ||
													(rec.rule as string) ||
													(rec.code as string) ||
													JSON.stringify(v);
												return (
													<div className="policy-violation" key={i}>
														<span className="mono">
															{String(rec.kind ?? rec.type ?? rec.severity ?? "violation")}
														</span>{" "}
														{text.length > 300 ? `${text.slice(0, 297)}…` : text}
													</div>
												);
											})}
										</div>
									</details>
								)}
							</div>
						</Card>
					)}

					<DependencyDiffPanel projectId={projectID} />

					<Card
						title="Supply-chain signals"
						sub={
							signalsQuery.data?.summary.latest_observed_at
								? `Observed ${new Date(signalsQuery.data.summary.latest_observed_at).toLocaleString()}`
								: "Runtime EOL, lifecycle install scripts, typosquat suspects, and opt-in OpenSSF Scorecard"
						}
						actions={
							canAdmin && (
								<div className="row-actions">
									<label className="check">
										<input
											type="checkbox"
											checked={includeScorecard}
											onChange={(e) => setIncludeScorecard(e.target.checked)}
										/>
										Include OpenSSF Scorecard
									</label>
									<Button
										size="sm"
										disabled={refreshSignals.isPending}
										onClick={() => {
											setSignalFeedback(null);
											refreshSignals.mutate();
										}}
									>
										<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
										{refreshSignals.isPending ? "Refreshing…" : "Refresh signals"}
									</Button>
								</div>
							)
						}
						className="mt-4"
					>
						<div className="pad stack-sm">
							{refreshSignals.isError && (
								<Notice tone="err">
									{refreshSignals.error instanceof APIError
										? refreshSignals.error.message
										: "Could not refresh supply-chain signals."}
								</Notice>
							)}
							{signalFeedback && <Notice tone="ok">{signalFeedback}</Notice>}
							{signalsQuery.isError ? (
								<Notice tone="err">Could not load supply-chain signals.</Notice>
							) : signalsQuery.isLoading && !signalsQuery.data ? (
								<PageLoading />
							) : (
								(() => {
									const summary = signalsQuery.data?.summary;
									const signals = signalsQuery.data?.signals ?? [];
									const scorecardVal =
										summary?.scorecard_score !== undefined
											? summary.scorecard_score.toFixed(1)
											: (summary?.scorecard ?? 0);
									return (
										<>
											<div className="figures">
												<div
													className="figure"
													data-tone={(summary?.eol_runtime ?? 0) > 0 ? "warn" : undefined}
												>
													<span>EOL runtimes</span>
													<strong>{(summary?.eol_runtime ?? 0).toLocaleString()}</strong>
												</div>
												<div
													className="figure"
													data-tone={(summary?.install_script ?? 0) > 0 ? "warn" : undefined}
												>
													<span>Install scripts</span>
													<strong>{(summary?.install_script ?? 0).toLocaleString()}</strong>
												</div>
												<div
													className="figure"
													data-tone={(summary?.typosquat_suspect ?? 0) > 0 ? "err" : undefined}
												>
													<span>Typosquat suspects</span>
													<strong>{(summary?.typosquat_suspect ?? 0).toLocaleString()}</strong>
												</div>
												<div className="figure">
													<span>OpenSSF Scorecard</span>
													<strong>{scorecardVal}</strong>
												</div>
											</div>
											{signals.length === 0 ? (
												<EmptyState
													icon={<ShieldCheck size={18} strokeWidth={1.6} />}
													title="No supply-chain signals recorded yet"
													hint="Run Refresh signals to check runtime EOL status, npm/PyPI lifecycle scripts, typosquat suspects, or opt-in OpenSSF Scorecard."
												/>
											) : (
												<Table<SupplyChainSignal>
													rows={signals}
													rowKey={(s) => s.id}
													columns={[
														{
															key: "kind",
															label: "Signal",
															render: (s) => (
																<div className="row-actions">
																	<Tag tone="outline">{s.signal_kind.replaceAll("_", " ")}</Tag>
																	<Tag
																		tone={
																			s.severity === "critical" || s.severity === "high"
																				? "err"
																				: s.severity === "medium" || s.severity === "low"
																					? "warn"
																					: "outline"
																		}
																	>
																		{s.severity}
																	</Tag>
																</div>
															),
														},
														{
															key: "title",
															label: "Detail",
															primary: true,
															render: (s) => (
																<>
																	<div className="cell-main">{s.title}</div>
																	{(s.package_name || s.ecosystem) && (
																		<div className="cell-sub mono">
																			{s.package_name}
																			{s.ecosystem ? ` · ${ecosystemLabel(s.ecosystem)}` : ""}
																		</div>
																	)}
																	{Object.keys(s.detail ?? {}).length > 0 && (
																		<Disclosure title="Metadata" className="mt-1">
																			<pre className="pre">{JSON.stringify(s.detail, null, 2)}</pre>
																		</Disclosure>
																	)}
																</>
															),
														},
														{
															key: "source",
															label: "Source",
															render: (s) => (s.source ? <code>{s.source}</code> : na),
														},
														{
															key: "observed",
															label: "Observed",
															render: (s) => <Time value={s.observed_at} />,
														},
													]}
												/>
											)}
										</>
									);
								})()
							)}
						</div>
					</Card>
				</>
			)}

			{activeTab === "packages" && (
				<>
					<div className="row-actions" style={{ marginTop: 10 }}>
						<Segmented<"list" | "graph">
							label="Dependency view"
							value={depView}
							onChange={setDepView}
							options={[
								{ id: "list", label: "List" },
								{ id: "graph", label: "Graph" },
							]}
						/>
					</div>
					{depView === "graph" ? (
						<DependencyGraphPanel projectId={projectID} />
					) : (
						<Card
							title="Normalized dependencies"
							sub={
								inventory?.dependency_page
									? depFiltersActive && dependencyCounts
										? `${dependencyTotal.toLocaleString()} matching of ${dependencyCounts.total.toLocaleString()} rows`
										: `${dependencyTotal.toLocaleString()} rows in the latest snapshot`
									: "Waiting for parser evidence"
							}
							actions={
								<Pager
									offset={dependencyOffset}
									total={dependencyTotal}
									page={depPageSize}
									onChange={setDependencyOffset}
									pageSizeOptions={DEP_PAGE_OPTIONS}
									onPageSizeChange={(n) => {
										setDependencyOffset(0);
										setDepPageSize(n);
									}}
								/>
							}
							className="mt-4"
						>
							{!inventoryError && (snapshot || dependencies.length > 0 || depFiltersActive) && (
								<div className="card-toolbar">
									<div className="toolbar-row">
										<Input
											type="search"
											className="toolbar-search"
											aria-label="Search repository dependencies"
											placeholder="Search package, namespace, PURL, or version…"
											spellCheck={false}
											value={depSearch}
											onChange={(e) => setDepSearch(e.target.value)}
										/>
										{depEcosystems.length > 0 && (
											<select
												className="input"
												aria-label="Filter dependencies by ecosystem"
												value={depEcosystem}
												onChange={(e) => setDepEcosystem(e.target.value)}
											>
												<option value="">All ecosystems</option>
												{depEcosystems.map((eco) => (
													<option key={eco} value={eco}>
														{ecosystemLabel(eco)}
													</option>
												))}
											</select>
										)}
										<select
											className="input"
											aria-label="Filter dependencies by relationship"
											value={depRelationship}
											onChange={(e) =>
												setDepRelationship(
													e.target.value as "" | "direct" | "transitive" | "unknown",
												)
											}
										>
											<option value="">Direct + transitive</option>
											<option value="direct">Direct only</option>
											<option value="transitive">Transitive only</option>
											<option value="unknown">Unspecified</option>
										</select>
										{entries.length > 1 && (
											<select
												className="input"
												aria-label="Filter dependencies by manifest file"
												value={depFileEntryId}
												onChange={(e) => setDepFileEntryId(e.target.value)}
											>
												<option value="">All manifest files ({entries.length})</option>
												{entries.map((entry) => (
													<option key={entry.id} value={entry.id}>
														{entry.path}
													</option>
												))}
											</select>
										)}
										{depFiltersActive && (
											<Button
												size="sm"
												variant="ghost"
												onClick={() => {
													setDepSearch("");
													setDepEcosystem("");
													setDepRelationship("");
													setDepFileEntryId("");
												}}
											>
												Reset
											</Button>
										)}
									</div>
								</div>
							)}
							{inventoryError && (
								<EmptyState title="Dependencies unavailable" hint={inventoryError} />
							)}
							{!inventoryError && dependencies.length > 0 && (
								<Table<Dependency>
									testId="normalized-dependencies"
									rows={dependencies}
									rowKey={(d) => d.id}
									minWidth={0}
									columns={[
										{
											key: "pkg",
											label: "Package",
											primary: true,
											render: (d) => (
												<>
													<div className="cell-main row-actions">
														<span>
															{d.package.namespace
																? `${d.package.namespace}/${d.package.name}`
																: d.package.name}
														</span>
														{typeof d.evidence?.license === "string" && d.evidence.license && (
															<span className="muted text-[12px]">{d.evidence.license}</span>
														)}
													</div>
													<div className="cell-sub mono max-w-[42ch]" title={d.package.purl}>
														{d.package.purl}
													</div>
												</>
											),
										},
										{
											key: "version",
											label: "Version",
											render: (d) => {
												const ver = d.resolved_version || d.package.version;
												return (
													<>
														{ver ? (
															<code title={ver}>{compactVersion(ver)}</code>
														) : (
															<span className="muted">unresolved</span>
														)}
														{d.integrity && (
															<div className="cell-sub mono" title={d.integrity}>
																{d.integrity.slice(0, 22)}…
															</div>
														)}
													</>
												);
											},
										},
										{
											key: "rel",
											label: "Relationship",
											nowrap: true,
											render: (d) => {
												const relLabel =
													d.relationship === "direct"
														? "Direct"
														: d.relationship === "transitive"
															? "Transitive"
															: d.relationship === "unknown"
																? "Lockfile"
																: d.relationship;
												return (
													<span className={d.relationship === "direct" ? "font-medium" : "muted"}>
														{relLabel}
													</span>
												);
											},
										},
										{
											key: "scope",
											label: "Scope",
											nowrap: true,
											render: (d) => {
												switch (d.scope) {
													case "runtime":
														return "Runtime";
													case "development":
														return "Dev";
													case "optional":
														return "Optional";
													case "peer":
														return "Peer";
													case "test":
														return "Test";
													case "build":
														return "Build";
													case "unknown":
														return <span className="muted">—</span>;
													default:
														return d.scope;
												}
											},
										},
										{
											key: "source",
											label: "Source",
											render: (d) => (
												<>
													<code className="path">
														{entryByID.get(d.file_entry_id)?.path ?? "unknown file"}
													</code>
													{d.requirement && (
														<div className="cell-sub max-w-[24ch]" title={d.requirement}>
															requires {d.requirement}
														</div>
													)}
												</>
											),
										},
									]}
								/>
							)}
							{!inventoryError && dependencies.length === 0 && snapshot && (
								<EmptyState
									title={
										depFiltersActive
											? "No dependencies match filter"
											: "No normalized dependencies yet"
									}
									hint={
										depFiltersActive
											? "Clear search or manifest filters above to view all parsed repository dependencies."
											: ingestionCounts && ingestionCounts.parse_queued > 0
												? "Parser jobs are queued. Rows appear after the immutable manifest blobs are parsed."
												: "No supported manifest or lockfile produced normalized rows in this snapshot. Unsupported formats are marked in the dependency-file table."
									}
									action={
										depFiltersActive ? (
											<Button
												size="sm"
												onClick={() => {
													setDepSearch("");
													setDepEcosystem("");
													setDepRelationship("");
													setDepFileEntryId("");
												}}
											>
												Reset filters
											</Button>
										) : undefined
									}
								/>
							)}
							{!inventoryError && !snapshot && dependencies.length === 0 && (
								<EmptyState
									title="Dependency parsing pending"
									hint="Rows appear after inventory, blob ingestion and parsing complete."
								/>
							)}
						</Card>
					)}

					<Card
						title="Scan input files"
						sub={
							snapshot
								? `${visibleEntries.length} of ${entries.length} scan input paths`
								: "Waiting for first snapshot"
						}
						actions={
							entries.length > 0 && (
								<Input
									type="search"
									className="w-56 max-w-full"
									placeholder="Filter paths or ecosystem…"
									aria-label="Filter scan input files"
									value={fileSearch}
									onChange={(e) => setFileSearch(e.target.value)}
								/>
							)
						}
						className="mt-4"
					>
						{inventoryError && <EmptyState title="Inventory unavailable" hint={inventoryError} />}
						{!inventoryError && visibleEntries.length > 0 && (
							<Table<Entry>
								testId="dependency-files"
								rows={visibleEntries}
								rowKey={(e) => e.id}
								minWidth={0}
								columns={[
									{
										key: "path",
										label: "Path",
										primary: true,
										render: (e) => (
											<>
												<code className="path">{e.path}</code>
												<div className="cell-sub">
													{e.ecosystem || e.config_type || "unclassified"} ·{" "}
													{kindLabel(e.file_kind)}
												</div>
											</>
										),
									},
									{
										key: "size",
										label: "Size",
										nowrap: true,
										render: (e) => fileSize(e.size_bytes),
									},
									{
										key: "blob",
										label: "Blob",
										render: (e) => {
											const sha256 = ingestionByEntry.get(e.id)?.blob?.content_sha256;
											return (
												<>
													<code title={e.blob_sha}>{shortSHA(e.blob_sha)}</code>
													{sha256 && (
														<div className="cell-sub mono" title={sha256}>
															sha256 {shortSHA(sha256)}
														</div>
													)}
												</>
											);
										},
									},
									{
										key: "ingest",
										label: "Ingestion",
										render: (e) => {
											const ing = ingestionByEntry.get(e.id);
											return (
												<>
													<StatusTag status={ing?.status ?? "pending"} />
													{ing?.error ? (
														<div className="cell-sub wrap errtext">{ing.error}</div>
													) : ing ? (
														<div className="cell-sub">limit {fileSize(ing.max_bytes)}</div>
													) : (
														<div className="cell-sub">waiting for ingestion pass</div>
													)}
												</>
											);
										},
									},
									{
										key: "parse",
										label: "Parser",
										render: (e) => {
											const ing = ingestionByEntry.get(e.id);
											const status = ing?.parser_status ?? "not_requested";
											return (
												<>
													<StatusTag status={status} label={parserLabel(status)} />
													{ing?.parser_error && (
														<div className="cell-sub wrap errtext">{ing.parser_error}</div>
													)}
													{ing?.parser_status === "parsed" && (
														<div className="cell-sub">
															{(dependencyFileCounts[ing.id] ?? 0) > 0 ? (
																<button
																	type="button"
																	className="link text-left text-(--text-2) bg-transparent border-0 p-0 cursor-pointer"
																	onClick={() => {
																		setDepFileEntryId(e.id);
																		setDependencyOffset(0);
																		setDepView("list");
																	}}
																>
																	{dependencyFileCounts[ing.id]} normalized rows
																</button>
															) : (
																<span>0 normalized rows</span>
															)}
														</div>
													)}
													{!ing?.parser_error && ing?.parser_detail && (
														<div className="cell-sub" title={ing.parser_detail}>
															{ing.parser_detail}
														</div>
													)}
												</>
											);
										},
									},
								]}
							/>
						)}
						{!inventoryError && entries.length > 0 && visibleEntries.length === 0 && (
							<EmptyState
								title="No matching input paths"
								hint="Clear the filter input to view all discovered files."
							/>
						)}
						{!inventoryError && entries.length === 0 && (
							<EmptyState
								title="No scan input files detected"
								hint="The latest tree snapshot is real, but contains no known dependency or supported configuration inputs. Unsupported files are not invented."
							/>
						)}
						{!inventoryError && !snapshot && (
							<EmptyState
								title="Dependency discovery pending"
								hint="Manifest and lockfile paths appear after the first inventory snapshot completes."
							/>
						)}
					</Card>
				</>
			)}

			{activeTab === "scans" && (
				<>
					<ProjectScanPanel
						projectId={projectID}
						snapshotReady={
							!!snapshot &&
							!snapshot.truncated &&
							!snapshot.error &&
							snapshot.manifest_count + snapshot.lockfile_count > 0
						}
					/>
					{scanHistory.length > 0 && (
						<Card
							title="Scan history"
							sub="Every scan recorded for this repository"
							className="mt-4"
						>
							<Table
								rows={scanHistory}
								rowKey={(r) => r.id}
								minWidth={0}
								columns={[
									{
										key: "type",
										label: "Scan",
										primary: true,
										render: (r) => (
											<>
												<div className="cell-main">
													<Link className="link" to={`/scans/${r.id}`}>
														{scanTypeLabel(r.scan_type)}
													</Link>
												</div>
												<div className="cell-sub mono">{targetRef(r.target)}</div>
											</>
										),
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (r) => <StatusTag status={r.status} />,
									},
									{
										key: "updated",
										label: "Updated",
										nowrap: true,
										render: (r) => <Time value={r.updated_at} />,
									},
								]}
							/>
						</Card>
					)}
				</>
			)}

			{activeTab === "automation" && (
				<div style={{ marginTop: 10 }}>
					<ProjectAutomationPanel
						projectId={projectID}
						repoFullName={project.repo_full_name}
						archived={project.archived}
					/>
				</div>
			)}

			{activeTab === "settings" && (
				<div className="pn-grid pn-g2" style={{ marginTop: 10 }}>
					<Card
						title={
							snapshot
								? "Latest inventory snapshot"
								: entries.length > 0
									? "Scan input files"
									: "Latest inventory snapshot"
						}
						sub={
							snapshot
								? "Observed repository tree"
								: entries.length > 0
									? "Derived from the latest CI upload"
									: "Not ingested yet"
						}
					>
						{snapshot ? (
							<div className="pad">
								<KV
									rows={[
										["Observed", <Time value={snapshot.updated_at} />],
										[
											"Commit",
											<code title={snapshot.commit_sha}>{shortSHA(snapshot.commit_sha)}</code>,
										],
										["Tree", <code title={snapshot.tree_sha}>{shortSHA(snapshot.tree_sha)}</code>],
										["Branch", <code>{snapshot.default_branch}</code>],
										[
											"Evidence",
											snapshot.error ? (
												<span className="errtext">{snapshot.error}</span>
											) : snapshot.truncated ? (
												<span className="errtext">GitHub truncated the recursive tree</span>
											) : (
												"Complete tree response"
											),
										],
									]}
								/>
							</div>
						) : (
							<EmptyState
								title={
									entries.length > 0
										? "Shown from the latest CI upload"
										: "No inventory snapshot yet"
								}
								hint={
									entries.length > 0
										? "This project has no repository snapshot. Files and packages below come from its latest default-branch CI scan. Connect a provider to get the full repository tree."
										: "Parcelot creates one after repository synchronization. Inventory reads repository metadata only; no package-manager or repository code runs in the API."
								}
								action={<ButtonLink to="/integrations">Open integrations</ButtonLink>}
							/>
						)}
					</Card>
					<Card title="Synchronization" sub="Provider metadata">
						<div className="pad">
							<KV
								rows={[
									["Repository", <code>{project.repo_full_name}</code>],
									["Default branch", <code>{project.default_branch}</code>],
									["Status", project.status],
									["Last seen", <Time value={project.last_seen_at} />],
									["Connection", <code>{project.connection_id ?? "not recorded"}</code>],
								]}
							/>
						</div>
					</Card>
				</div>
			)}
		</>
	);
}
