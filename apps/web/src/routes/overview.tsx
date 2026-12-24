import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, incompleteScanLabel, scanTypeLabel, shortSHA } from "../lib/format";
import { Severity } from "../components/findings";
import { Board, BoardEmpty } from "../components/board";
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

type Overview = ResponseOf<"/overview", "get">;
type Connections = ResponseOf<"/connections", "get">;
type Jobs = ResponseOf<"/jobs", "get">;
type Scans = ResponseOf<"/scan-requests", "get">;
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;
type PostureTrends = ResponseOf<"/reports/trends", "get">;
type FleetStatus = ResponseOf<"/fleet/status", "get">;
type IntelMatches = ResponseOf<"/intelligence/matches", "get">;
type PackageGroupsResponse = ResponseOf<"/findings/packages", "get">;

export function OverviewPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [matrixFilter, setMatrixFilter] = useState<"risk" | "all" | "clean" | "incomplete">("risk");
	const [activityTab, setActivityTab] = useState<"scans" | "jobs">("scans");
	const [trendDays, setTrendDays] = useState<"30" | "90">("30");
	const [onboardingDismissed, setOnboardingDismissed] = useState<boolean>(() => {
		try {
			return localStorage.getItem("hexu-onboarding-dismissed") === "1";
		} catch {
			return false;
		}
	});
	const dismissOnboarding = () => {
		setOnboardingDismissed(true);
		try {
			localStorage.setItem("hexu-onboarding-dismissed", "1");
		} catch {
			// storage unavailable — dismissal still applies this session
		}
	};

	const overview = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: (q) => {
			const o = q.state.data?.overview;
			return (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0 ? 15000 : 60000;
		},
	});
	const scans = useQuery({
		queryKey: ["scans", "overview"],
		queryFn: () => api.get<Scans>("/scan-requests?limit=25"),
		refetchInterval: (q) => {
			const o = qc.getQueryData<Overview>(["overview"])?.overview;
			const hasActiveScan = (q.state.data?.scan_requests ?? []).some((s) =>
				["queued", "running", "cancelling"].includes(s.status),
			);
			const hasActiveJob = (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0;
			return hasActiveScan || hasActiveJob ? 15000 : 60000;
		},
	});
	const getActivePoll = () => {
		const o = qc.getQueryData<Overview>(["overview"])?.overview;
		const s = qc.getQueryData<Scans>(["scans", "overview"])?.scan_requests;
		const jobActive = (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0;
		const scanActive = (s ?? []).some((row) =>
			["queued", "running", "cancelling"].includes(row.status),
		);
		return jobActive || scanActive ? 15000 : 60000;
	};
	const portfolio = useQuery({
		queryKey: ["portfolio-report"],
		queryFn: () => api.get<PortfolioReport>("/reports/portfolio"),
		refetchInterval: getActivePoll,
	});
	const trends = useQuery({
		queryKey: ["posture-trends", trendDays],
		queryFn: () => api.get<PostureTrends>(`/reports/trends?days=${trendDays}`),
		refetchInterval: getActivePoll,
	});
	const fleet = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetStatus>("/fleet/status"),
		refetchInterval: getActivePoll,
	});
	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
	});
	const jobs = useQuery({
		queryKey: ["jobs", "recent"],
		queryFn: () => api.get<Jobs>("/jobs?limit=5"),
		refetchInterval: getActivePoll,
		enabled: activityTab === "jobs",
	});
	const intelMatches = useQuery({
		queryKey: ["intelligence-matches", "overview"],
		queryFn: () => api.get<IntelMatches>("/intelligence/matches?limit=5"),
		refetchInterval: getActivePoll,
	});
	const packages = useQuery({
		queryKey: ["portfolio-packages", "board"],
		queryFn: () => api.get<PackageGroupsResponse>("/findings/packages?sort=impact&limit=200"),
		refetchInterval: getActivePoll,
	});

	if (overview.isLoading) return <PageLoading />;

	const o = overview.data?.overview ?? {};
	const queued = o.jobs_queued ?? 0;
	const running = o.jobs_running ?? 0;
	const failed = o.jobs_failed ?? 0;
	const names = new Map(
		(portfolio.data?.projects ?? []).map((p) => [p.project_id, p.repo_full_name]),
	);
	const conns = connections.data?.connections ?? [];
	const liveConns = conns.filter((c) => c.status !== "disconnected");
	const visibleConns = liveConns.length > 0 ? liveConns : conns.slice(0, 2);
	const jobRows = (jobs.data?.jobs ?? []).slice(0, 5);
	const recentScans = (scans.data?.scan_requests ?? []).slice(0, 5);

	const summary = portfolio.data?.summary;
	const scannedProjects = summary?.scanned_projects ?? 0;
	const kevCount = summary?.kev_exploited_findings ?? 0;
	const unscanned = scannedProjects === 0;

	const sortedProjects = [...(portfolio.data?.projects ?? [])].sort((a, b) => {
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

	const matches = (intelMatches.data?.matches ?? []).slice(0, 5);
	const matchTotal = intelMatches.data?.summary?.total ?? matches.length;
	const groups = packages.data?.packages ?? [];

	const fleetPools = fleet.data?.fleet.pools ?? [];
	const totalWorkersOnline = fleetPools.reduce((sum, p) => sum + p.workers_online, 0);

	return (
		<>
			{groups.length > 0 ? (
				<Board
					groups={groups}
					total={packages.data?.summary.total ?? 0}
					packageTotal={packages.data?.page.total ?? groups.length}
					exploited={kevCount}
					canAdmin={canAdmin}
					incomplete={incomplete}
				/>
			) : packages.isError ? (
				<Notice tone="err">Could not load the board. Reload the page to try again.</Notice>
			) : packages.isLoading || portfolio.isLoading ? null : incomplete.projects > 0 ? (
				<BoardEmpty
					title={incompleteScanLabel(incomplete.files)}
					hint={`${incomplete.projects === 1 ? "One repository has" : `${incomplete.projects} repositories have`} dependency files Parcelot could not read. They are incomplete, not clean. Fix the lockfiles or set allow_incomplete: true in .hexu.yml.`}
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

			{!onboardingDismissed &&
				(liveConns.length === 0 || totalWorkersOnline === 0 || scannedProjects === 0) && (
					<Card
						title="Get Parcelot running"
						sub="Four steps to your first real result."
						actions={
							<Button size="sm" variant="ghost" onClick={dismissOnboarding}>
								Dismiss
							</Button>
						}
					>
						<div className="pad onboarding">
							<div className="onboarding-steps">
								<Link className="onboarding-step" to="/integrations">
									<span className="step-n">1</span>
									<span>
										<strong>Connect a provider</strong>
										<span className="cell-sub block">
											GitHub, GitLab, Gitea, or Forgejo: {liveConns.length} live connection
											{liveConns.length === 1 ? "" : "s"} right now.
										</span>
									</span>
								</Link>
								<Link className="onboarding-step" to="/jobs">
									<span className="step-n">2</span>
									<span>
										<strong>Register a worker</strong>
										<span className="cell-sub block">
											{totalWorkersOnline} worker{totalWorkersOnline === 1 ? "" : "s"} online. Scans
											run on isolated workers.
										</span>
									</span>
								</Link>
								<Link className="onboarding-step" to="/scans">
									<span className="step-n">3</span>
									<span>
										<strong>Run a first scan</strong>
										<span className="cell-sub block">
											{scannedProjects} scanned repositories so far.
										</span>
									</span>
								</Link>
								<Link className="onboarding-step" to="/intelligence">
									<span className="step-n">4</span>
									<span>
										<strong>Sync threat intelligence</strong>
										<span className="cell-sub block">
											KEV, EPSS, and OSV mirrors enrich findings once synced.
										</span>
									</span>
								</Link>
							</div>
						</div>
					</Card>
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
						<Segmented<"30" | "90">
							label="Posture trend window"
							value={trendDays}
							onChange={setTrendDays}
							options={[
								{ id: "30", label: "30d" },
								{ id: "90", label: "90d" },
							]}
						/>
					}
				>
					<div className="pad">
						{trends.isLoading ? (
							<p className="note">Loading posture history…</p>
						) : trends.isError ? (
							<Notice tone="err">Could not load posture trends.</Notice>
						) : (
							<>
								<PostureTrendChart snapshots={trends.data?.snapshots ?? []} />
								{trends.data?.summary && (
									<p className="cell-sub" style={{ marginTop: 8 }}>
										<span className="num">
											Δ {trendDays}d: findings{" "}
											{trends.data.summary.delta_total_findings >= 0 ? "+" : ""}
											{trends.data.summary.delta_total_findings} · critical{" "}
											{trends.data.summary.delta_critical >= 0 ? "+" : ""}
											{trends.data.summary.delta_critical} · high{" "}
											{trends.data.summary.delta_high >= 0 ? "+" : ""}
											{trends.data.summary.delta_high} · KEV{" "}
											{trends.data.summary.delta_kev >= 0 ? "+" : ""}
											{trends.data.summary.delta_kev}
											{trends.data.summary.policy_compliance_pct != null &&
												` · policy compliance ${trends.data.summary.policy_compliance_pct.toFixed(1)}%`}
										</span>
									</p>
								)}
							</>
						)}
					</div>
				</Card>
				<Card title="Scan activity" sub="Last 14 days">
					<div className="pad">
						<ScanCadenceChart scans={scans.data?.scan_requests ?? []} />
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
					{fleet.data?.fleet && (
						<StatusTag
							status={fleet.data.fleet.instance.is_scheduler_leader ? "succeeded" : "online"}
							label={
								fleet.data.fleet.instance.is_scheduler_leader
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
