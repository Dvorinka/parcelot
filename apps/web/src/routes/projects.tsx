import { Select } from "../components/controls";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { FolderGit2, Zap } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { incompleteScanLabel, shortSHA } from "../lib/format";
import { Knight } from "../components/brand";
import { MiniMap, SearchBox, Tabs } from "../components/parcel";
import type { PackageGroup } from "../components/board";
import {
	Button,
	ButtonLink,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type Project = Projects["projects"][number];
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;
type PackagesResponse = ResponseOf<"/findings/packages", "get">;

type ProjectFilterMode = "all" | "findings" | "clean" | "incomplete" | "unscanned" | "archived";
type ProjectSort = "risk" | "findings" | "recent" | "name";
const PAGE_SIZE = 24;

function severityOf(g: PackageGroup): number {
	const v = (g.effective_severity || g.max_severity).toUpperCase();
	if (v === "CRITICAL") return 4;
	if (v === "HIGH") return 3;
	if (v === "MEDIUM" || v === "MODERATE") return 2;
	return 1;
}

function bestNext(groups: PackageGroup[]): PackageGroup | undefined {
	return [...groups]
		.filter((g) => g.suggested_version && g.fixable_count > 0)
		.sort(
			(a, b) =>
				Number(b.kev_exploited) - Number(a.kev_exploited) ||
				b.fixable_count - a.fixable_count ||
				severityOf(b) - severityOf(a),
		)[0];
}

export function ProjectsPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [filter, setFilter] = useState("");
	const [provider, setProvider] = useState("all");
	const [mode, setMode] = useState<ProjectFilterMode>("all");
	const [sortBy, setSortBy] = useState<ProjectSort>("risk");
	const [offset, setOffset] = useState(0);
	const [scanningId, setScanningId] = useState<string | null>(null);
	const [scanFeedback, setScanFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
	} | null>(null);

	const { data, isLoading } = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		refetchInterval: 20000,
	});
	const portfolio = useQuery({
		queryKey: ["portfolio-report"],
		queryFn: () => api.get<PortfolioReport>("/reports/portfolio"),
		refetchInterval: 20000,
	});
	const packages = useQuery({
		queryKey: ["portfolio-packages", "projects"],
		queryFn: () => api.get<PackagesResponse>("/findings/packages?sort=impact&limit=200"),
		refetchInterval: 60000,
	});

	const quickScanOne = useMutation({
		mutationFn: async (p: Project) => {
			setScanningId(p.id);
			return api.post<ResponseOf<"/projects/{id}/scans/quick", "post">>(
				`/projects/${encodeURIComponent(p.id)}/scans/quick`,
			);
		},
		onSuccess: (res, p) => {
			setScanningId(null);
			setScanFeedback({
				tone: "ok",
				message: `Queued Quick OSV Scan for ${p.repo_full_name} (job ${shortSHA(res.job.id, 8)}).`,
			});
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		},
		onError: (err, p) => {
			setScanningId(null);
			const msg = err instanceof APIError ? err.message : "Could not queue quick scan.";
			setScanFeedback({ tone: "err", message: `${p.repo_full_name}: ${msg}` });
		},
	});

	const quickScanAll = useMutation({
		mutationFn: () => api.post<ResponseOf<"/scans/quick-all", "post">>("/scans/quick-all", {}),
		onSuccess: (res) => {
			setScanFeedback({
				tone: res.queued === 0 && res.skipped > 0 ? "warn" : "ok",
				message: `Queued Quick OSV Scan for ${res.queued} active repositories${res.skipped > 0 ? ` (${res.skipped} skipped awaiting snapshot or already queued)` : ""}.`,
			});
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		},
		onError: (err) => {
			const msg = err instanceof APIError ? err.message : "Could not queue portfolio quick scans.";
			setScanFeedback({ tone: "err", message: msg });
		},
	});

	const groupsByProject = useMemo(() => {
		const map = new Map<string, PackageGroup[]>();
		for (const g of packages.data?.packages ?? []) {
			const list = map.get(g.project_id) ?? [];
			list.push(g);
			map.set(g.project_id, list);
		}
		return map;
	}, [packages.data]);

	if (isLoading) return <PageLoading />;

	const projects = data?.projects ?? [];
	const portfolioById = new Map(
		(portfolio.data?.projects ?? []).map((row) => [row.project_id, row]),
	);
	const archived = projects.filter((p) => p.archived).length;
	const removed = projects.filter((p) => p.status === "removed").length;
	const scannedCount = projects.filter((p) => portfolioById.get(p.id)?.scanned).length;
	const unscannedCount = projects.length - scannedCount;
	const withFindingsCount = projects.filter(
		(p) => (portfolioById.get(p.id)?.finding_count ?? 0) > 0,
	).length;
	const incompleteCount = projects.filter((p) => {
		const pr = portfolioById.get(p.id);
		return pr?.scanned && (pr.incomplete_file_count ?? 0) > 0;
	}).length;
	const cleanCount = projects.filter((p) => {
		const pr = portfolioById.get(p.id);
		return pr?.scanned && (pr.finding_count ?? 0) === 0 && (pr.incomplete_file_count ?? 0) === 0;
	}).length;
	const needWork = withFindingsCount + unscannedCount + incompleteCount;

	const providers = [...new Set(projects.map((p) => p.provider).filter(Boolean))].sort();
	const needle = filter.trim().toLowerCase();
	const visible = projects
		.filter((p) => {
			if (mode === "findings") return (portfolioById.get(p.id)?.finding_count ?? 0) > 0;
			if (mode === "clean") {
				const pr = portfolioById.get(p.id);
				return Boolean(
					pr?.scanned && (pr.finding_count ?? 0) === 0 && (pr.incomplete_file_count ?? 0) === 0,
				);
			}
			if (mode === "incomplete") {
				const pr = portfolioById.get(p.id);
				return Boolean(pr?.scanned && (pr.incomplete_file_count ?? 0) > 0);
			}
			if (mode === "unscanned") return !portfolioById.get(p.id)?.scanned;
			if (mode === "archived") return p.archived || p.status === "removed";
			return true;
		})
		.filter((p) => provider === "all" || p.provider === provider)
		.filter(
			(p) =>
				!needle ||
				p.repo_full_name.toLowerCase().includes(needle) ||
				p.provider.toLowerCase().includes(needle),
		)
		.sort((a, b) => {
			const ra = portfolioById.get(a.id);
			const rb = portfolioById.get(b.id);
			if (sortBy === "risk") {
				const byKev = (rb?.kev_exploited ?? 0) - (ra?.kev_exploited ?? 0);
				if (byKev !== 0) return byKev;
				const byCrit = (rb?.critical ?? 0) - (ra?.critical ?? 0);
				if (byCrit !== 0) return byCrit;
				const byHigh = (rb?.high ?? 0) - (ra?.high ?? 0);
				if (byHigh !== 0) return byHigh;
				const byTotal = (rb?.finding_count ?? 0) - (ra?.finding_count ?? 0);
				if (byTotal !== 0) return byTotal;
			} else if (sortBy === "findings") {
				const byTotal = (rb?.finding_count ?? 0) - (ra?.finding_count ?? 0);
				if (byTotal !== 0) return byTotal;
			} else if (sortBy === "recent") {
				const diff = Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at);
				if (diff !== 0) return diff;
			}
			return a.repo_full_name.localeCompare(b.repo_full_name);
		});
	const safeOffset = offset >= visible.length ? 0 : offset;
	const pagedVisible = visible.slice(safeOffset, safeOffset + PAGE_SIZE);

	const modeOptions: { id: ProjectFilterMode; label: string; count: number }[] = [
		{ id: "all", label: "All", count: projects.length },
		{ id: "findings", label: "Need work", count: withFindingsCount },
		{ id: "clean", label: "Clean", count: cleanCount },
		...(incompleteCount > 0
			? [{ id: "incomplete" as const, label: "Incomplete", count: incompleteCount }]
			: []),
		...(unscannedCount > 0
			? [{ id: "unscanned" as const, label: "Unscanned", count: unscannedCount }]
			: []),
		...(archived + removed > 0
			? [{ id: "archived" as const, label: "Archived", count: archived + removed }]
			: []),
	];

	return (
		<div className="pn">
			<PageHeader
				title={
					projects.length === 0
						? "No repositories yet."
						: needWork > 0
							? `${needWork} of ${projects.length} repositories need work.`
							: `${projects.length} repositories, all clean.`
				}
				desc="Each tile is that repository's own map. The coral block is its best next upgrade."
				actions={
					<>
						{canAdmin && projects.length > 0 && (
							<Button disabled={quickScanAll.isPending} onClick={() => quickScanAll.mutate()}>
								<Zap size={13} strokeWidth={2} aria-hidden="true" />
								{quickScanAll.isPending ? "Queuing scans…" : "Scan all"}
							</Button>
						)}
						<ButtonLink to="/integrations" variant="primary">
							Connect a repository
						</ButtonLink>
					</>
				}
			/>

			{scanFeedback && <Notice tone={scanFeedback.tone}>{scanFeedback.message}</Notice>}

			{projects.length === 0 ? (
				<div className="pn-parcel">
					<EmptyState
						icon={<FolderGit2 size={18} strokeWidth={1.6} />}
						title="No repositories imported"
						hint="Connect a GitHub App installation or run a standalone scan and upload it from any repository."
						action={
							<ButtonLink to="/integrations" variant="primary">
								Open integrations
							</ButtonLink>
						}
					/>
				</div>
			) : (
				<>
					<div className="pn-bars">
						<SearchBox
							value={filter}
							onChange={(v) => {
								setOffset(0);
								setFilter(v);
							}}
							placeholder="Find a repository"
						/>
						<Tabs
							value={mode}
							options={modeOptions}
							label="Filter repositories by posture"
							onChange={(m) => {
								setOffset(0);
								setMode(m);
							}}
						/>
						{providers.length > 1 && (
							<Select
								className="input"
								aria-label="Filter repositories by provider"
								value={provider}
								onChange={(e) => {
									setOffset(0);
									setProvider(e.target.value);
								}}
								style={{ flex: "0 0 auto", width: "auto" }}
							>
								<option value="all">All providers</option>
								{providers.map((p) => (
									<option key={p} value={p}>
										{p}
									</option>
								))}
							</Select>
						)}
						<Select
							className="input"
							aria-label="Sort repositories"
							value={sortBy}
							onChange={(e) => {
								setOffset(0);
								setSortBy(e.target.value as ProjectSort);
							}}
							style={{ flex: "0 0 auto", width: "auto" }}
						>
							<option value="risk">Sort: Risk priority</option>
							<option value="findings">Sort: Most findings</option>
							<option value="recent">Sort: Recently updated</option>
							<option value="name">Sort: Name A-Z</option>
						</Select>
					</div>

					{visible.length === 0 ? (
						<div className="pn-parcel">
							<div className="pn-empty">
								<Knight size={92} calm />
								<h2>No repository with that name</h2>
								<p>Clear the search or pick another posture tab.</p>
								<Button
									onClick={() => {
										setFilter("");
										setMode("all");
										setProvider("all");
									}}
								>
									Clear filters
								</Button>
							</div>
						</div>
					) : (
						<div className="pn-tiles">
							{pagedVisible.map((p, index) => {
								const pr = portfolioById.get(p.id);
								const list = groupsByProject.get(p.id) ?? [];
								const findings = pr?.finding_count ?? 0;
								const hot = bestNext(list)?.package_name;
								const biggest =
									sortBy === "risk" && index === 0 && findings > 50 && pagedVisible.length > 3;
								return (
									<article key={p.id} className={`pn-tile${biggest ? " pn-xl" : ""}`}>
										<Link
											to={`/projects/${p.id}`}
											style={{
												display: "flex",
												flexDirection: "column",
												gap: 12,
												flex: 1,
												minHeight: 0,
											}}
										>
											<MiniMap groups={list} hot={hot} knight={<Knight size={120} calm />} />
											<span className="pn-tile-foot">
												<b>{p.repo_full_name}</b>
												<span>
													{findings > 0
														? `${findings.toLocaleString()} ${findings === 1 ? "advisory" : "advisories"} in ${(pr?.package_count ?? list.length).toLocaleString()} packages${hot ? ` · start with ${hot}` : ""}`
														: pr?.scanned && (pr.incomplete_file_count ?? 0) > 0
															? incompleteScanLabel(pr.incomplete_file_count ?? 0)
															: pr?.scanned
																? `${(pr.package_count ?? 0).toLocaleString()} packages, all clean`
																: "Not scanned yet"}
												</span>
												{(pr?.incomplete_file_count ?? 0) > 0 && findings > 0 && (
													<span className="errtext">
														{incompleteScanLabel(pr?.incomplete_file_count ?? 0)} — incomplete, not
														clean
													</span>
												)}
											</span>
										</Link>
										<div
											style={{
												display: "flex",
												alignItems: "center",
												justifyContent: "space-between",
												gap: 8,
												padding: "0 6px 4px",
												fontSize: 12.5,
												color: "var(--text-3)",
											}}
										>
											<span className="pn-mono">
												{pr?.latest_commit_sha
													? shortSHA(pr.latest_commit_sha, 7)
													: p.default_branch}
											</span>
											{canAdmin && !p.archived && p.status === "active" && (
												<button
													type="button"
													className="pn-link"
													disabled={scanningId === p.id}
													onClick={() => quickScanOne.mutate(p)}
												>
													{scanningId === p.id ? "Queuing…" : "Scan"}
												</button>
											)}
										</div>
									</article>
								);
							})}
						</div>
					)}

					{visible.length > PAGE_SIZE && (
						<div style={{ display: "flex", justifyContent: "flex-end" }}>
							<Pager
								offset={safeOffset}
								total={visible.length}
								page={PAGE_SIZE}
								onChange={setOffset}
							/>
						</div>
					)}
				</>
			)}
		</div>
	);
}
