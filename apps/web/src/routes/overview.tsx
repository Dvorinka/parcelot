import { confirmDialog } from "../components/controls";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, incompleteScanLabel, scanTypeLabel, shortSHA } from "../lib/format";
import { Severity } from "../components/findings";
import { Board, BoardEmpty } from "../components/board";
import { FirstRunFlow } from "../components/first-run";
import { FixThisWeekCard } from "../components/fix-this-week";
import { PostureTimeTravel } from "../components/posture-time-travel";
import {
	EPSSMeter,
	PostureTrendChart,
	RiskSpectrumBar,
	ScanCadenceChart,
} from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Notice,
	PageLoading,
	Segmented,
	StatusTag,
	Tag,
	Time,
} from "../components/ui";

type BoardBootstrap = ResponseOf<"/board/bootstrap", "get">;
type Jobs = ResponseOf<"/jobs", "get">;
type PostureSnapshot = ResponseOf<"/reports/trends/snapshot", "post">;

export function OverviewPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [matrixFilter, setMatrixFilter] = useState<"risk" | "all" | "clean" | "incomplete">("risk");
	const [activityTab, setActivityTab] = useState<"scans" | "jobs">("scans");
	const [trendDays, setTrendDays] = useState<"30" | "90">("30");
	const [snapshotNotice, setSnapshotNotice] = useState<{
		tone: "ok" | "err";
		message: string;
	} | null>(null);
	const captureSnapshot = useMutation({
		mutationFn: () => api.post<PostureSnapshot>("/reports/trends/snapshot"),
		onSuccess: (res) => {
			setSnapshotNotice({
				tone: "ok",
				message: `Snapshot captured: ${res.snapshot.total_findings.toLocaleString()} findings across ${res.snapshot.scanned_projects} scanned of ${res.snapshot.total_projects} projects.`,
			});
			void qc.invalidateQueries({ queryKey: ["posture-trends"] });
			void qc.invalidateQueries({ queryKey: ["board-bootstrap"] });
		},
		onError: (err) => {
			setSnapshotNotice({
				tone: "err",
				message: err instanceof APIError ? err.message : "Could not capture the posture snapshot.",
			});
		},
	});
	const [onboardingDismissed, setOnboardingDismissed] = useState<boolean>(() => {
		try {
			return localStorage.getItem("parcelot-onboarding-dismissed") === "1";
		} catch {
			return false;
		}
	});
	const dismissOnboarding = () => {
		setOnboardingDismissed(true);
		try {
			localStorage.setItem("parcelot-onboarding-dismissed", "1");
		} catch {
			// storage unavailable - dismissal still applies this session
		}
	};

	const bootstrap = useQuery({
		queryKey: ["board-bootstrap", trendDays],
		queryFn: async () => {
			const res = await api.get<BoardBootstrap>(`/board/bootstrap?trend_days=${trendDays}`);
			// Seed sibling query caches so navigation and command palette reuse warm data.
			qc.setQueryData(["overview"], res.overview);
			qc.setQueryData(["scans", "overview"], res.scans);
			qc.setQueryData(["portfolio-report"], res.portfolio);
			qc.setQueryData(["posture-trends", trendDays], res.trends);
			qc.setQueryData(["fleet-status"], res.fleet);
			qc.setQueryData(["connections"], res.connections);
			qc.setQueryData(["intelligence-matches", "overview"], res.intelligence);
			qc.setQueryData(["portfolio-packages", "board"], res.packages);
			return res;
		},
		refetchInterval: (q) => {
			const o = q.state.data?.overview.overview;
			const scanActive = (q.state.data?.scans.scan_requests ?? []).some((s) =>
				["queued", "running", "cancelling"].includes(s.status),
			);
			const jobActive = (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0;
			return jobActive || scanActive ? 15000 : 60000;
		},
	});
	const getActivePoll = () => {
		const o = bootstrap.data?.overview.overview;
		const s = bootstrap.data?.scans.scan_requests;
		const jobActive = (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0;
		const scanActive = (s ?? []).some((row) =>
			["queued", "running", "cancelling"].includes(row.status),
		);
		return jobActive || scanActive ? 15000 : 60000;
	};
	const jobs = useQuery({
		queryKey: ["jobs", "recent"],
		queryFn: () => api.get<Jobs>("/jobs?limit=5"),
		refetchInterval: getActivePoll,
		enabled: activityTab === "jobs",
	});

	if (bootstrap.isLoading) return <PageLoading />;

	const overviewData = bootstrap.data?.overview;
	const scansData = bootstrap.data?.scans;
	const portfolioData = bootstrap.data?.portfolio;
	const trendsData = bootstrap.data?.trends;
	const fleetData = bootstrap.data?.fleet;
	const connectionsData = bootstrap.data?.connections;
	const intelMatchesData = bootstrap.data?.intelligence;
	const packagesData = bootstrap.data?.packages;

	const o = overviewData?.overview ?? {};
	const queued = o.jobs_queued ?? 0;
	const running = o.jobs_running ?? 0;
	const failed = o.jobs_failed ?? 0;
	const names = new Map(
		(portfolioData?.projects ?? []).map((p) => [p.project_id, p.repo_full_name]),
	);
	const conns = connectionsData?.connections ?? [];
	const liveConns = conns.filter((c) => c.status !== "disconnected");
	const visibleConns = liveConns.length > 0 ? liveConns : conns.slice(0, 2);
	const jobRows = (jobs.data?.jobs ?? []).slice(0, 5);
	const recentScans = (scansData?.scan_requests ?? []).slice(0, 5);

	const summary = portfolioData?.summary;
	const scannedProjects = summary?.scanned_projects ?? 0;
	const kevCount = summary?.kev_exploited_findings ?? 0;
	const unscanned = scannedProjects === 0;

	const sortedProjects = [...(portfolioData?.projects ?? [])].sort((a, b) => {
		if (a.kev_exploited !== b.kev_exploited) return b.kev_exploited - a.kev_exploited;
		if (a.critical !== b.critical) return b.critical - a.critical;
		if (a.high !== b.high) return b.high - a.high;
		return b.finding_count - a.finding_count;
	});
	const incompleteProjects = sortedProjects.filter(
		(p) => p.scanned && (p.incomplete_file_count ?? 0) > 0,
	);
	const incomplete = {
		projects: incompleteProjects.length,
		files: incompleteProjects.reduce((sum, p) => sum + (p.incomplete_file_count ?? 0), 0),
	};
	const atRiskCount = sortedProjects.filter(
		(p) => p.finding_count > 0 || !p.scanned || (p.incomplete_file_count ?? 0) > 0,
	).length;
	const cleanCount = sortedProjects.filter(
		(p) => p.scanned && p.finding_count === 0 && (p.incomplete_file_count ?? 0) === 0,
	).length;
	const filteredProjects = sortedProjects.filter((row) => {
		if (matrixFilter === "risk")
			return row.finding_count > 0 || !row.scanned || (row.incomplete_file_count ?? 0) > 0;
		if (matrixFilter === "clean")
			return row.scanned && row.finding_count === 0 && (row.incomplete_file_count ?? 0) === 0;
		if (matrixFilter === "incomplete") return row.scanned && (row.incomplete_file_count ?? 0) > 0;
		return true;
	});
	const visibleProjects = filteredProjects.slice(0, 8);

	const matches = (intelMatchesData?.matches ?? []).slice(0, 5);
	const matchTotal = intelMatchesData?.summary?.total ?? matches.length;
	const runtimeKev = bootstrap.data?.runtime_kev;
	const runtimeKevRows = (runtimeKev?.findings ?? []).slice(0, 5);
	const groups = packagesData?.packages ?? [];

	const fleetPools = fleetData?.fleet.pools ?? [];
	const totalWorkersOnline = fleetPools.reduce((sum, p) => sum + p.workers_online, 0);

	return (
		<>
			<FixThisWeekCard />

			{groups.length > 0 ? (
				<Board
					groups={groups}
					total={packagesData?.summary.total ?? 0}
					packageTotal={packagesData?.page.total ?? groups.length}
					exploited={kevCount}
					canAdmin={canAdmin}
					incomplete={incomplete}
				/>
			) : bootstrap.isError ? (
				<Notice tone="err">Could not load the board. Reload the page to try again.</Notice>
			) : incomplete.projects > 0 ? (
				<BoardEmpty
					title={incompleteScanLabel(incomplete.files)}
					hint={`${incomplete.projects === 1 ? "One repository has" : `${incomplete.projects} repositories have`} dependency files Parcelot could not read. They are incomplete, not clean. Fix the lockfiles or set allow_incomplete: true in .parcelot.yml.`}
					incomplete={incomplete}
					action={<ButtonLink to="/scans">Go to scans</ButtonLink>}
				/>
			) : unscanned ? (
				<BoardEmpty
					title="Nothing scanned yet."
					hint="Scan a repository and its packages take their place here. Scans read lockfiles. They never run your code."
					action={<ButtonLink to="/scans">Go to scans</ButtonLink>}
				/>
			) : (
				<BoardEmpty
					title="All clear."
					hint="No known vulnerabilities in your scanned repositories. New advisories are matched against your inventory as they arrive."
					action={<ButtonLink to="/scans">Go to scans</ButtonLink>}
				/>
			)}

			{!onboardingDismissed && connectionsData && portfolioData && (
				<FirstRunFlow
					connections={conns}
					projects={portfolioData.projects}
					summary={summary}
					canAdmin={canAdmin}
					hasFindings={groups.length > 0}
					onDismiss={dismissOnboarding}
				/>
			)}

			<div className="grid-main">
				<div className="stack-sm">
					<Card
						title="Repositories"
						actions={
							<div className="projects-toolbar">
								<Segmented<"risk" | "all" | "clean" | "incomplete">
									label="Filter overview repositories"
									value={matrixFilter}
									onChange={setMatrixFilter}
									options={[
										{ id: "risk", label: "At risk", count: atRiskCount },
										{ id: "all", label: "All", count: sortedProjects.length },
										{ id: "clean", label: "Clean", count: cleanCount },
										...(incomplete.projects > 0
											? [
													{
														id: "incomplete" as const,
														label: "Incomplete",
														count: incomplete.projects,
													},
												]
											: []),
									]}
								/>
								<Link className="link text-[12.5px] text-(--text-2)" to="/projects">
									View all
								</Link>
							</div>
						}
					>
						{sortedProjects.length === 0 ? (
							<EmptyState
								title="No repositories tracked yet"
								hint="Connect GitHub, GitLab, Gitea, Forgejo, or upload CI scan results."
								action={
									<ButtonLink to="/integrations" variant="primary" size="sm">
										Connect repository
									</ButtonLink>
								}
							/>
						) : visibleProjects.length === 0 ? (
							<div className="list-empty">No repositories match this filter.</div>
						) : (
							<ul className="list">
								{visibleProjects.map((row) => (
									<li className="matrix-row" key={row.project_id}>
										<div className="matrix-main">
											<Link className="link matrix-repo" to={`/projects/${row.project_id}`}>
												{row.repo_full_name}
											</Link>
											<div className="matrix-meta">
												<span>{row.default_branch}</span>
												{row.fixable > 0 && <span>· {row.fixable} fixable</span>}
												{row.kev_exploited > 0 && (
													<span className="errtext font-medium">· {row.kev_exploited} KEV</span>
												)}
												{(row.incomplete_file_count ?? 0) > 0 && (
													<span className="errtext font-medium">
														· {incompleteScanLabel(row.incomplete_file_count ?? 0)}
													</span>
												)}
											</div>
										</div>
										<div className="matrix-bar">
											<Link to={`/vulnerabilities?project=${row.project_id}`}>
												<RiskSpectrumBar
													critical={row.critical}
													high={row.high}
													medium={row.medium}
													low={row.low}
													unknown={row.unknown}
													scanned={row.scanned}
													compact
												/>
											</Link>
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>
				</div>

				<div className="stack-sm">
					<Card
						title="Active threats"
						actions={
							<Link className="link text-[12.5px] text-(--text-2)" to="/intelligence">
								All {matchTotal > 0 ? matchTotal.toLocaleString() : ""}
							</Link>
						}
						foot={
							<div className="row-actions">
								<Link className="link text-(--text-2)" to="/intelligence?tab=feed">
									Advisory feed
								</Link>
								<span className="muted">·</span>
								<Link className="link text-(--text-2)" to="/intelligence?tab=mirrors">
									Sources &amp; mirrors
								</Link>
							</div>
						}
					>
						{matches.length === 0 ? (
							<div className="list-empty">No KEV/EPSS matches observed on current scans.</div>
						) : (
							<ul className="list">
								{matches.map((m) => (
									<li className="list-row" key={`${m.scan_finding_id}-${m.scan_run_id}`}>
										<div className="list-main">
											<div className="list-title row-actions">
												<Link
													className="link mono"
													to={`/vulnerabilities?q=${encodeURIComponent(m.vulnerability_id)}`}
												>
													{m.vulnerability_id}
												</Link>
												{m.kev_exploited && <Tag tone="err">KEV</Tag>}
											</div>
											<div className="list-sub">
												{m.project_name} ·{" "}
												<code>
													{m.package_name}@{compactVersion(m.package_version)}
												</code>
											</div>
										</div>
										<div className="list-end">
											<EPSSMeter score={m.max_epss} compact />
											<Severity value={m.effective_severity} />
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>

					<Card
						title="Runtime-live KEV"
						sub="Running container workloads matched to exploited advisories"
						testId="runtime-kev-card"
					>
						{runtimeKev ? (
							<>
								<div className="runtime-kev-summary muted num">
									{runtimeKev.summary.workloads.toLocaleString()} workloads ·{" "}
									{runtimeKev.summary.matched_digests.toLocaleString()} matched digests ·{" "}
									{runtimeKev.summary.kev_findings.toLocaleString()} KEV{" "}
									{runtimeKev.summary.kev_findings === 1 ? "finding" : "findings"}
									{runtimeKev.summary.last_synced_at && (
										<>
											{" "}
											· last sync <Time value={runtimeKev.summary.last_synced_at} />
										</>
									)}
									{runtimeKev.summary.sources && runtimeKev.summary.sources.length > 0 && (
										<> · agent {runtimeKev.summary.sources.join(", ")}</>
									)}
								</div>
								{runtimeKevRows.length === 0 ? (
									<div className="list-empty">
										{runtimeKev.summary.workloads === 0
											? "No live workloads synced yet. Run parcelot cluster-sync from an in-cluster CronJob to correlate running digests with KEV advisories."
											: `${runtimeKev.summary.workloads.toLocaleString()} live ${runtimeKev.summary.workloads === 1 ? "workload" : "workloads"} synced, no runtime-live KEV findings.`}
									</div>
								) : (
									<ul className="list">
										{runtimeKevRows.map((f) => (
											<li
												className="list-row"
												key={`${f.workload_id}-${f.scan_finding_id}-${f.vulnerability_id}`}
											>
												<div className="list-main">
													<div className="list-title row-actions">
														<Link
															className="link mono"
															to={`/vulnerabilities?q=${encodeURIComponent(f.vulnerability_id)}`}
														>
															{f.vulnerability_id}
														</Link>
														<Tag tone="err">KEV</Tag>
													</div>
													<div className="list-sub">
														<code>{f.workload}</code> · {f.cluster}
														{f.namespace ? ` / ${f.namespace}` : ""} · {f.package_name}@
														{compactVersion(f.package_version)}
														{f.project_id && (
															<>
																{" · "}
																<Link className="link" to={`/projects/${f.project_id}`}>
																	{f.project_name || shortSHA(f.project_id, 8)}
																</Link>
															</>
														)}
													</div>
												</div>
												<div className="list-end">
													<Severity value={f.severity} />
												</div>
											</li>
										))}
									</ul>
								)}
								{(runtimeKev.truncated ||
									(runtimeKev.summary.kev_findings ?? 0) > runtimeKevRows.length) &&
									runtimeKevRows.length > 0 && (
										<div className="list-empty">
											Showing {runtimeKevRows.length} of{" "}
											{runtimeKev.summary.kev_findings.toLocaleString()} runtime-live KEV{" "}
											{runtimeKev.summary.kev_findings === 1 ? "finding" : "findings"}.
										</div>
									)}
							</>
						) : (
							<div className="list-empty">Runtime-live KEV data could not be loaded.</div>
						)}
					</Card>

					<Card
						title="Recent activity"
						actions={
							<Segmented<"scans" | "jobs">
								label="Activity feed mode"
								value={activityTab}
								onChange={setActivityTab}
								options={[
									{ id: "scans", label: "Scans" },
									{ id: "jobs", label: "Jobs" },
								]}
							/>
						}
						foot={
							<Link
								className="link text-(--text-2)"
								to={activityTab === "scans" ? "/scans" : "/jobs"}
							>
								{activityTab === "scans" ? "View scan history" : "View job queue"}
							</Link>
						}
					>
						{activityTab === "scans" ? (
							recentScans.length === 0 ? (
								<div className="list-empty">No scans yet. Start one from a project page.</div>
							) : (
								<ul className="list">
									{recentScans.map((s) => (
										<li key={s.id}>
											<Link className="list-row" to={`/scans/${s.id}`}>
												<div className="list-main">
													<div className="list-title">
														{names.get(s.project_id) ?? shortSHA(s.project_id, 8)}
													</div>
													<div className="list-sub">
														{scanTypeLabel(s.scan_type)} ·{" "}
														<code className="mono">
															{shortSHA(
																typeof s.target.reference === "string" ? s.target.reference : "",
																8,
															)}
														</code>
													</div>
												</div>
												<div className="list-end">
													<Time value={s.updated_at} />
													<StatusTag status={s.status} />
												</div>
											</Link>
										</li>
									))}
								</ul>
							)
						) : jobRows.length === 0 ? (
							<div className="list-empty">No jobs have run yet.</div>
						) : (
							<ul className="list">
								{jobRows.map((j) => (
									<li className="list-row" key={j.id}>
										<div className="list-main">
											<div className="list-title mono">{j.type}</div>
										</div>
										<div className="list-end">
											<Time value={j.created_at} />
											<StatusTag status={j.status} />
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>
				</div>
			</div>

			<div className="grid-main">
				<Card
					title="Findings over time"
					sub="Daily snapshot of the latest scan of each repository"
					actions={
						<div className="row-actions">
							<Segmented<"30" | "90">
								label="Posture trend window"
								value={trendDays}
								onChange={setTrendDays}
								options={[
									{ id: "30", label: "30d" },
									{ id: "90", label: "90d" },
								]}
							/>
							{canAdmin && (
								<Button
									size="sm"
									data-testid="capture-snapshot-button"
									disabled={captureSnapshot.isPending}
									onClick={async () => {
										if (
											!(await confirmDialog({
												title: "Capture posture snapshot",
												message:
													"Capture today's posture snapshot from the latest scan of each repository?",
												confirmLabel: "Capture snapshot",
												tone: "primary",
											}))
										)
											return;
										setSnapshotNotice(null);
										captureSnapshot.mutate();
									}}
								>
									{captureSnapshot.isPending ? "Capturing…" : "Capture snapshot"}
								</Button>
							)}
						</div>
					}
				>
					<div className="pad">
						{snapshotNotice && <Notice tone={snapshotNotice.tone}>{snapshotNotice.message}</Notice>}
						{trendsData?.snapshots == null && bootstrap.isLoading ? (
							<p className="note">Loading posture history…</p>
						) : bootstrap.isError ? (
							<Notice tone="err">Could not load posture trends.</Notice>
						) : (
							<>
								<PostureTrendChart snapshots={trendsData?.snapshots ?? []} />
								<PostureTimeTravel snapshots={trendsData?.snapshots ?? []} />
								{trendsData?.summary && (
									<p className="cell-sub" style={{ marginTop: 8 }}>
										<span className="num">
											Δ {trendDays}d: findings{" "}
											{trendsData.summary.delta_total_findings >= 0 ? "+" : ""}
											{trendsData.summary.delta_total_findings} · critical{" "}
											{trendsData.summary.delta_critical >= 0 ? "+" : ""}
											{trendsData.summary.delta_critical} · high{" "}
											{trendsData.summary.delta_high >= 0 ? "+" : ""}
											{trendsData.summary.delta_high} · KEV{" "}
											{trendsData.summary.delta_kev >= 0 ? "+" : ""}
											{trendsData.summary.delta_kev}
											{trendsData.summary.policy_compliance_pct != null &&
												` · policy compliance ${trendsData.summary.policy_compliance_pct.toFixed(1)}%`}
										</span>
									</p>
								)}
							</>
						)}
					</div>
				</Card>
				<Card title="Scan activity" sub="Last 14 days">
					<div className="pad">
						<ScanCadenceChart scans={scansData?.scan_requests ?? []} />
					</div>
				</Card>
			</div>

			<footer className="status-footer" aria-label="Control plane status">
				<div className="status-footer-items">
					{visibleConns.length === 0 ? (
						<span>No providers connected</span>
					) : (
						visibleConns.map((c) => (
							<StatusTag
								key={c.id}
								status={c.status}
								label={`${c.provider} · ${c.account_login || "pending"}`}
							/>
						))
					)}
					{fleetData?.fleet && (
						<StatusTag
							status={fleetData.fleet.instance.is_scheduler_leader ? "succeeded" : "online"}
							label={
								fleetData.fleet.instance.is_scheduler_leader
									? `Scheduler leader${totalWorkersOnline > 0 ? ` · ${totalWorkersOnline} workers` : ""}`
									: "Standby replica"
							}
						/>
					)}
					<span className="num muted">
						{queued + running} queue active{failed > 0 ? ` · ${failed} failed` : ""}
					</span>
				</div>
				<div className="status-footer-links">
					<Link className="link text-(--text-2)" to="/integrations">
						Integrations
					</Link>
					<Link className="link text-(--text-2)" to="/jobs">
						Fleet &amp; Jobs
					</Link>
					<Link className="link text-(--text-2)" to="/settings">
						Settings
					</Link>
				</div>
			</footer>
		</>
	);
}
