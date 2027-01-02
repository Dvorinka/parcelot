import { Select } from "../components/controls";
import { DeleteProjectDialog } from "../components/projects/delete-project-dialog";
import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { FolderGit2, MoreHorizontal, SlidersHorizontal, Zap } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { countLabel, incompleteScanLabel, shortSHA } from "../lib/format";
import { Knight } from "../components/brand";
import { MiniMap, SearchBox, Tabs } from "../components/parcel";
import type { PackageGroup } from "../components/board";
import {
	Button,
	ButtonLink,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Table,
	Tag,
	Time,
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type Project = Projects["projects"][number];
type Exclusions = ResponseOf<"/project-exclusions", "get">;
type Exclusion = Exclusions["exclusions"][number];
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;
type PackagesResponse = ResponseOf<"/findings/packages", "get">;

type ProjectFilterMode =
	| "all"
	| "findings"
	| "clean"
	| "incomplete"
	| "unscanned"
	| "archived"
	| "hidden"
	| "disabled"
	| "removed"
	| "excluded";
type ProjectSort = "risk" | "findings" | "recent" | "name";
const PAGE_SIZE = 24;

function parseProjectMode(raw: string | null): ProjectFilterMode {
	switch (raw) {
		case "findings":
		case "clean":
		case "incomplete":
		case "unscanned":
		case "archived":
		case "hidden":
		case "disabled":
		case "removed":
		case "excluded":
			return raw;
		default:
			return "all";
	}
}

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
	const [searchParams, setSearchParams] = useSearchParams();
	const mode = parseProjectMode(searchParams.get("mode"));
	const setMode = (next: ProjectFilterMode) => {
		const params = new URLSearchParams(searchParams);
		if (next === "all") params.delete("mode");
		else params.set("mode", next);
		setSearchParams(params, { replace: true });
		setOffset(0);
		setOpenMenuId(null);
	};

	const [filter, setFilter] = useState("");
	const [provider, setProvider] = useState("all");
	const [sortBy, setSortBy] = useState<ProjectSort>("risk");
	const [offset, setOffset] = useState(0);
	const [scanningId, setScanningId] = useState<string | null>(null);
	const [manageMode, setManageMode] = useState(false);
	const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(new Set());
	const [openMenuId, setOpenMenuId] = useState<string | null>(null);
	const [deleteTarget, setDeleteTarget] = useState<
		{ kind: "single"; project: Project } | { kind: "bulk"; ids: string[] } | null
	>(null);
	const [deleteError, setDeleteError] = useState<string | null>(null);
	const [exclRepo, setExclRepo] = useState("");
	const [exclProvider, setExclProvider] = useState("github");
	const [exclReason, setExclReason] = useState("");
	const [feedback, setFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
	} | null>(null);
	const menuRef = useRef<HTMLDivElement>(null);

	useEffect(() => {
		if (!openMenuId) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setOpenMenuId(null);
		};
		const onDown = (e: MouseEvent) => {
			if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
				setOpenMenuId(null);
			}
		};
		window.addEventListener("keydown", onKey);
		window.addEventListener("mousedown", onDown);
		return () => {
			window.removeEventListener("keydown", onKey);
			window.removeEventListener("mousedown", onDown);
		};
	}, [openMenuId]);

	const { data, isLoading } = useQuery({
		queryKey: ["projects", "all"],
		queryFn: () =>
			api.get<Projects>("/projects?include_hidden=true&include_disabled=true&include_removed=true"),
		refetchInterval: 20000,
	});
	const exclusionsQuery = useQuery({
		queryKey: ["project-exclusions"],
		queryFn: () => api.get<Exclusions>("/project-exclusions"),
		refetchInterval: 30000,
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

	const invalidatePortfolio = () => {
		void qc.invalidateQueries({ queryKey: ["projects"] });
		void qc.invalidateQueries({ queryKey: ["project-exclusions"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		void qc.invalidateQueries({ queryKey: ["board-bootstrap"] });
		void qc.invalidateQueries({ queryKey: ["overview"] });
	};

	const quickScanOne = useMutation({
		mutationFn: async (p: Project) => {
			setScanningId(p.id);
			return api.post<ResponseOf<"/projects/{id}/scans/quick", "post">>(
				`/projects/${encodeURIComponent(p.id)}/scans/quick`,
			);
		},
		onSuccess: (res, p) => {
			setScanningId(null);
			setFeedback({
				tone: "ok",
				message: `Queued Quick OSV Scan for ${p.repo_full_name} (job ${shortSHA(res.job.id, 8)}).`,
			});
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			invalidatePortfolio();
		},
		onError: (err, p) => {
			setScanningId(null);
			const msg = err instanceof APIError ? err.message : "Could not queue quick scan.";
			setFeedback({ tone: "err", message: `${p.repo_full_name}: ${msg}` });
		},
	});

	const quickScanAll = useMutation({
		mutationFn: () => api.post<ResponseOf<"/scans/quick-all", "post">>("/scans/quick-all", {}),
		onSuccess: (res) => {
			setFeedback({
				tone: res.queued === 0 && res.skipped > 0 ? "warn" : "ok",
				message: `Queued Quick OSV Scan for ${res.queued} active repositories${res.skipped > 0 ? ` (${res.skipped} skipped awaiting snapshot or already queued)` : ""}.`,
			});
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			invalidatePortfolio();
		},
		onError: (err) => {
			const msg = err instanceof APIError ? err.message : "Could not queue portfolio quick scans.";
			setFeedback({ tone: "err", message: msg });
		},
	});

	const patchProject = useMutation({
		mutationFn: ({
			id,
			body,
		}: {
			id: string;
			body: { hidden?: boolean; status?: "active" | "disabled" };
			label: string;
		}) =>
			api.patch<ResponseOf<"/projects/{id}", "patch">>(`/projects/${encodeURIComponent(id)}`, body),
		onSuccess: (_res, vars) => {
			setOpenMenuId(null);
			setFeedback({ tone: "ok", message: vars.label });
			void qc.invalidateQueries({ queryKey: ["project", vars.id] });
			invalidatePortfolio();
		},
		onError: (err) => {
			setFeedback({
				tone: "err",
				message: err instanceof APIError ? err.message : "Could not update project.",
			});
		},
	});

	const deleteOne = useMutation({
		mutationFn: ({
			id,
			blockResync,
			reason,
		}: {
			id: string;
			name: string;
			blockResync: boolean;
			reason: string;
		}) => {
			const q = new URLSearchParams({ block_resync: String(blockResync) });
			if (reason) q.set("reason", reason);
			return api.delete<ResponseOf<"/projects/{id}", "delete">>(
				`/projects/${encodeURIComponent(id)}?${q.toString()}`,
			);
		},
		onSuccess: (_res, vars) => {
			setDeleteTarget(null);
			setDeleteError(null);
			setOpenMenuId(null);
			setSelectedIds((prev) => {
				const next = new Set(prev);
				next.delete(vars.id);
				return next;
			});
			setFeedback({
				tone: "ok",
				message: vars.blockResync
					? `Deleted ${vars.name} and added it to sync exclusions.`
					: `Deleted ${vars.name}.`,
			});
			invalidatePortfolio();
		},
		onError: (err) => {
			setDeleteError(err instanceof APIError ? err.message : "Could not delete project.");
		},
	});

	const bulkAction = useMutation({
		mutationFn: (body: {
			project_ids: string[];
			action: "hide" | "unhide" | "disable" | "enable" | "delete";
			block_resync?: boolean;
			reason?: string;
		}) => api.post<ResponseOf<"/project-actions/bulk", "post">>("/project-actions/bulk", body),
		onSuccess: (res, vars) => {
			setDeleteTarget(null);
			setDeleteError(null);
			setSelectedIds(new Set());
			const verb =
				vars.action === "delete"
					? `Deleted ${res.affected} project${res.affected === 1 ? "" : "s"}${res.exclusions_created > 0 ? ` (${res.exclusions_created} excluded from sync)` : ""}.`
					: `Updated ${res.affected} project${res.affected === 1 ? "" : "s"} (${vars.action}).`;
			setFeedback({ tone: "ok", message: verb });
			invalidatePortfolio();
		},
		onError: (err, vars) => {
			const msg = err instanceof APIError ? err.message : "Bulk action failed.";
			if (vars.action === "delete") setDeleteError(msg);
			else setFeedback({ tone: "err", message: msg });
		},
	});

	const createExclusion = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/project-exclusions", "post">>("/project-exclusions", {
				provider: exclProvider,
				repo_full_name: exclRepo.trim(),
				reason: exclReason.trim(),
				delete_existing: true,
			}),
		onSuccess: (res) => {
			setExclRepo("");
			setExclReason("");
			setFeedback({
				tone: "ok",
				message: res.deleted_existing
					? `Excluded ${res.exclusion.repo_full_name} and removed the tracked project.`
					: `Excluded ${res.exclusion.repo_full_name} from provider sync.`,
			});
			invalidatePortfolio();
		},
		onError: (err) => {
			setFeedback({
				tone: "err",
				message: err instanceof APIError ? err.message : "Could not add exclusion.",
			});
		},
	});

	const deleteExclusion = useMutation({
		mutationFn: ({ id, resync }: { id: string; name: string; resync: boolean }) =>
			api.delete<ResponseOf<"/project-exclusions/{id}", "delete">>(
				`/project-exclusions/${encodeURIComponent(id)}?resync=${resync}`,
			),
		onSuccess: (res, vars) => {
			setFeedback({
				tone: "ok",
				message: res.sync_job_id
					? `Allowed ${vars.name} and queued a provider sync.`
					: `Removed sync exclusion for ${vars.name}.`,
			});
			invalidatePortfolio();
		},
		onError: (err) => {
			setFeedback({
				tone: "err",
				message: err instanceof APIError ? err.message : "Could not remove exclusion.",
			});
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

	const allProjects = data?.projects ?? [];
	const exclusions = exclusionsQuery.data?.exclusions ?? [];
	const activeVisible = allProjects.filter((p) => p.status === "active" && !p.hidden);
	const hiddenProjects = allProjects.filter((p) => p.hidden && p.status !== "removed");
	const disabledProjects = allProjects.filter((p) => p.status === "disabled");
	const removedProjects = allProjects.filter((p) => p.status === "removed");
	const archivedActive = activeVisible.filter((p) => p.archived);

	const portfolioById = new Map(
		(portfolio.data?.projects ?? []).map((row) => [row.project_id, row]),
	);
	const scannedCount = activeVisible.filter((p) => portfolioById.get(p.id)?.scanned).length;
	const unscannedCount = activeVisible.length - scannedCount;
	const withFindingsCount = activeVisible.filter(
		(p) => (portfolioById.get(p.id)?.finding_count ?? 0) > 0,
	).length;
	const incompleteCount = activeVisible.filter((p) => {
		const pr = portfolioById.get(p.id);
		return pr?.scanned && (pr.incomplete_file_count ?? 0) > 0;
	}).length;
	const cleanCount = activeVisible.filter((p) => {
		const pr = portfolioById.get(p.id);
		return pr?.scanned && (pr.finding_count ?? 0) === 0 && (pr.incomplete_file_count ?? 0) === 0;
	}).length;
	const needWork = withFindingsCount + unscannedCount + incompleteCount;

	const providers = [...new Set(allProjects.map((p) => p.provider).filter(Boolean))].sort();
	const needle = filter.trim().toLowerCase();
	const visible = allProjects
		.filter((p) => {
			if (mode === "excluded") return false;
			if (mode === "hidden") return p.hidden && p.status !== "removed";
			if (mode === "disabled") return p.status === "disabled";
			if (mode === "removed") return p.status === "removed";
			if (mode === "archived") return p.status === "active" && !p.hidden && p.archived;
			if (p.status !== "active" || p.hidden) return false;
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

	const visibleExclusions = exclusions.filter(
		(e) =>
			!needle ||
			e.repo_full_name.toLowerCase().includes(needle) ||
			e.provider.toLowerCase().includes(needle) ||
			e.reason.toLowerCase().includes(needle),
	);

	const modeOptions: { id: ProjectFilterMode; label: string; count: number }[] = [
		{ id: "all", label: "All", count: activeVisible.length },
		{ id: "findings", label: "Need work", count: withFindingsCount },
		{ id: "clean", label: "Clean", count: cleanCount },
		...(incompleteCount > 0
			? [{ id: "incomplete" as const, label: "Incomplete", count: incompleteCount }]
			: []),
		...(unscannedCount > 0
			? [{ id: "unscanned" as const, label: "Unscanned", count: unscannedCount }]
			: []),
		...(archivedActive.length > 0
			? [{ id: "archived" as const, label: "Archived", count: archivedActive.length }]
			: []),
		...(hiddenProjects.length > 0
			? [{ id: "hidden" as const, label: "Hidden", count: hiddenProjects.length }]
			: []),
		...(disabledProjects.length > 0
			? [{ id: "disabled" as const, label: "Disabled", count: disabledProjects.length }]
			: []),
		...(removedProjects.length > 0
			? [{ id: "removed" as const, label: "Removed", count: removedProjects.length }]
			: []),
		...(exclusions.length > 0 || canAdmin
			? [{ id: "excluded" as const, label: "Excluded", count: exclusions.length }]
			: []),
	];

	const toggleSelected = (id: string) => {
		setSelectedIds((prev) => {
			const next = new Set(prev);
			if (next.has(id)) next.delete(id);
			else next.add(id);
			return next;
		});
	};

	const submitExclusion = (e: FormEvent) => {
		e.preventDefault();
		if (!exclRepo.trim()) return;
		createExclusion.mutate();
	};

	const showZeroState = allProjects.length === 0 && exclusions.length === 0 && mode !== "excluded";
	const selectedList = Array.from(selectedIds);
	const bulkBusy = bulkAction.isPending;

	return (
		<div className="pn">
			<PageHeader
				title={
					activeVisible.length === 0
						? allProjects.length === 0
							? "No repositories yet."
							: "All repositories are hidden, disabled, or removed."
						: needWork > 0
							? `${needWork} of ${activeVisible.length} repositories need work.`
							: `${activeVisible.length} repositories, all clean.`
				}
				desc="Each tile is that repository's own map. The coral block is its best next upgrade."
				actions={
					<>
						{canAdmin && allProjects.length > 0 && mode !== "excluded" && (
							<Button
								aria-pressed={manageMode}
								data-testid="toggle-manage-projects"
								onClick={() => {
									setManageMode((prev) => !prev);
									setSelectedIds(new Set());
								}}
							>
								<SlidersHorizontal size={13} strokeWidth={1.9} aria-hidden="true" />
								{manageMode ? "Done" : "Manage"}
							</Button>
						)}
						{canAdmin && activeVisible.length > 0 && (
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

			{feedback && <Notice tone={feedback.tone}>{feedback.message}</Notice>}

			{showZeroState ? (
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
							onChange={setMode}
						/>
						{mode !== "excluded" && providers.length > 1 && (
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
						{mode !== "excluded" && (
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
						)}
					</div>

					{canAdmin && manageMode && mode !== "excluded" && (
						<div className="pn-parcel proj-bulk-bar" data-testid="project-bulk-bar">
							<span className="proj-bulk-count">{selectedList.length} selected</span>
							<div className="row-actions">
								<Button size="sm" onClick={() => setSelectedIds(new Set(visible.map((p) => p.id)))}>
									Select visible ({visible.length})
								</Button>
								{selectedList.length > 0 && (
									<Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
										Clear
									</Button>
								)}
								<Button
									size="sm"
									disabled={selectedList.length === 0 || bulkBusy}
									onClick={() => bulkAction.mutate({ project_ids: selectedList, action: "hide" })}
								>
									Hide
								</Button>
								<Button
									size="sm"
									disabled={selectedList.length === 0 || bulkBusy}
									onClick={() => bulkAction.mutate({ project_ids: selectedList, action: "unhide" })}
								>
									Unhide
								</Button>
								<Button
									size="sm"
									disabled={selectedList.length === 0 || bulkBusy}
									onClick={() =>
										bulkAction.mutate({ project_ids: selectedList, action: "disable" })
									}
								>
									Disable
								</Button>
								<Button
									size="sm"
									disabled={selectedList.length === 0 || bulkBusy}
									onClick={() => bulkAction.mutate({ project_ids: selectedList, action: "enable" })}
								>
									Enable
								</Button>
								<Button
									size="sm"
									variant="danger"
									disabled={selectedList.length === 0 || bulkBusy}
									onClick={() => {
										setDeleteError(null);
										setDeleteTarget({ kind: "bulk", ids: selectedList });
									}}
								>
									Delete…
								</Button>
							</div>
						</div>
					)}

					{mode === "excluded" ? (
						<div className="stack-sm">
							{canAdmin && (
								<form
									className="pn-parcel proj-exclude-form"
									onSubmit={submitExclusion}
									data-testid="exclude-repo-form"
								>
									<Input
										value={exclRepo}
										onChange={(e) => setExclRepo(e.target.value)}
										placeholder="owner/repository"
										aria-label="Repository to exclude"
										maxLength={255}
										spellCheck={false}
										required
									/>
									<Select
										className="input"
										aria-label="Exclusion provider"
										value={exclProvider}
										onChange={(e) => setExclProvider(e.target.value)}
									>
										<option value="github">GitHub</option>
										<option value="gitlab">GitLab</option>
										<option value="gitea">Gitea</option>
										<option value="forgejo">Forgejo</option>
										<option value="bitbucket">Bitbucket</option>
										<option value="azuredevops">Azure DevOps</option>
										<option value="git">Git</option>
									</Select>
									<Input
										value={exclReason}
										onChange={(e) => setExclReason(e.target.value)}
										placeholder="Reason (optional)"
										aria-label="Exclusion reason"
										maxLength={300}
									/>
									<Button type="submit" variant="primary" disabled={createExclusion.isPending}>
										{createExclusion.isPending ? "Excluding…" : "Exclude repository"}
									</Button>
								</form>
							)}
							<div className="pn-parcel pn-flush">
								{visibleExclusions.length === 0 ? (
									<EmptyState
										title="No excluded repositories"
										hint="Repositories deleted with Block provider sync enabled appear here so GitHub All repositories sync never re-imports them."
									/>
								) : (
									<Table<Exclusion>
										testId="project-exclusions-table"
										rows={visibleExclusions}
										rowKey={(e) => e.id}
										minWidth={0}
										columns={[
											{
												key: "repo",
												label: "Repository",
												primary: true,
												render: (e) => (
													<>
														<div className="cell-main mono">{e.repo_full_name}</div>
														{e.external_repo_id && (
															<div className="cell-sub mono">ID {e.external_repo_id}</div>
														)}
													</>
												),
											},
											{
												key: "provider",
												label: "Provider",
												nowrap: true,
												render: (e) => (
													<span>
														{e.provider}
														{e.instance_key ? (
															<span className="cell-sub mono"> · {e.instance_key}</span>
														) : null}
													</span>
												),
											},
											{
												key: "reason",
												label: "Reason",
												render: (e) => e.reason || <span className="muted">—</span>,
											},
											{
												key: "created",
												label: "Excluded",
												nowrap: true,
												render: (e) => <Time value={e.created_at} />,
											},
											...(canAdmin
												? [
														{
															key: "actions",
															label: "Actions",
															hideLabel: true,
															align: "right" as const,
															render: (e: Exclusion) => (
																<span className="row-actions">
																	<Button
																		size="sm"
																		disabled={deleteExclusion.isPending}
																		onClick={() =>
																			deleteExclusion.mutate({
																				id: e.id,
																				name: e.repo_full_name,
																				resync: false,
																			})
																		}
																	>
																		Allow re-import
																	</Button>
																	{e.connection_id && (
																		<Button
																			size="sm"
																			disabled={deleteExclusion.isPending}
																			onClick={() =>
																				deleteExclusion.mutate({
																					id: e.id,
																					name: e.repo_full_name,
																					resync: true,
																				})
																			}
																		>
																			Allow &amp; sync
																		</Button>
																	)}
																</span>
															),
														},
													]
												: []),
										]}
									/>
								)}
							</div>
						</div>
					) : visible.length === 0 ? (
						<div className="pn-parcel">
							<div className="pn-empty" data-knight-field>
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
									mode === "all" &&
									sortBy === "risk" &&
									index === 0 &&
									findings > 50 &&
									pagedVisible.length > 3;
								const isSelected = selectedIds.has(p.id);
								const menuOpen = openMenuId === p.id;
								return (
									<article
										key={p.id}
										className={`pn-tile${biggest ? " pn-xl" : ""}${isSelected ? " is-selected" : ""}`}
										data-project-id={p.id}
									>
										{canAdmin && manageMode && (
											<label className="proj-tile-check">
												<input
													type="checkbox"
													checked={isSelected}
													aria-label={`Select ${p.repo_full_name}`}
													onChange={() => toggleSelected(p.id)}
												/>
												<span>Select</span>
											</label>
										)}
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
														? `${countLabel(findings, "advisory", "advisories")} in ${countLabel(pr?.package_count ?? list.length, "package")}${hot ? ` · start with ${hot}` : ""}`
														: pr?.scanned && (pr.incomplete_file_count ?? 0) > 0
															? incompleteScanLabel(pr.incomplete_file_count ?? 0)
															: pr?.scanned
																? `${countLabel(pr.package_count ?? 0, "package")}, all clean`
																: "Not scanned yet"}
												</span>
												{(p.hidden || p.status !== "active" || p.archived) && (
													<span className="proj-tile-tags">
														{p.hidden && <Tag tone="outline">Hidden</Tag>}
														{p.status === "disabled" && <Tag tone="outline">Disabled</Tag>}
														{p.status === "removed" && <Tag tone="outline">Removed</Tag>}
														{p.archived && <Tag tone="outline">Archived</Tag>}
													</span>
												)}
												{(pr?.incomplete_file_count ?? 0) > 0 && findings > 0 && (
													<span className="errtext">
														{incompleteScanLabel(pr?.incomplete_file_count ?? 0)} — incomplete, not
														clean
													</span>
												)}
											</span>
										</Link>
										<div className="proj-tile-bar">
											<span className="pn-mono">
												{pr?.latest_commit_sha
													? shortSHA(pr.latest_commit_sha, 7)
													: p.default_branch}
											</span>
											<div className="proj-tile-actions" ref={menuOpen ? menuRef : undefined}>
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
												{canAdmin && (
													<>
														<button
															type="button"
															className="proj-menu-trigger"
															aria-label={`Manage ${p.repo_full_name}`}
															aria-expanded={menuOpen}
															aria-haspopup="menu"
															onClick={() => setOpenMenuId(menuOpen ? null : p.id)}
														>
															<MoreHorizontal size={15} strokeWidth={1.9} aria-hidden="true" />
														</button>
														{menuOpen && (
															<div
																className="proj-menu"
																role="menu"
																aria-label={`Actions for ${p.repo_full_name}`}
															>
																<button
																	type="button"
																	role="menuitem"
																	disabled={patchProject.isPending}
																	onClick={() =>
																		patchProject.mutate({
																			id: p.id,
																			body: { hidden: !p.hidden },
																			label: p.hidden
																				? `Unhid ${p.repo_full_name}.`
																				: `Hid ${p.repo_full_name} from portfolio views.`,
																		})
																	}
																>
																	{p.hidden ? "Unhide" : "Hide from portfolio"}
																</button>
																{p.status !== "removed" && (
																	<button
																		type="button"
																		role="menuitem"
																		disabled={patchProject.isPending}
																		onClick={() =>
																			patchProject.mutate({
																				id: p.id,
																				body: {
																					status: p.status === "disabled" ? "active" : "disabled",
																				},
																				label:
																					p.status === "disabled"
																						? `Enabled scanning for ${p.repo_full_name}.`
																						: `Disabled scanning for ${p.repo_full_name}.`,
																			})
																		}
																	>
																		{p.status === "disabled"
																			? "Enable scanning"
																			: "Disable scanning"}
																	</button>
																)}
																<button
																	type="button"
																	role="menuitem"
																	className="is-danger"
																	onClick={() => {
																		setOpenMenuId(null);
																		setDeleteError(null);
																		setDeleteTarget({ kind: "single", project: p });
																	}}
																>
																	Delete project…
																</button>
															</div>
														)}
													</>
												)}
											</div>
										</div>
									</article>
								);
							})}
						</div>
					)}

					{mode !== "excluded" && visible.length > PAGE_SIZE && (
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

			<DeleteProjectDialog
				open={deleteTarget !== null}
				targetLabel={
					deleteTarget?.kind === "single"
						? deleteTarget.project.repo_full_name
						: `${deleteTarget?.ids.length ?? 0} selected repositories`
				}
				count={deleteTarget?.kind === "bulk" ? deleteTarget.ids.length : 1}
				pending={deleteOne.isPending || bulkAction.isPending}
				error={deleteError}
				onCancel={() => {
					setDeleteTarget(null);
					setDeleteError(null);
				}}
				onConfirm={({ blockResync, reason }) => {
					if (!deleteTarget) return;
					if (deleteTarget.kind === "single") {
						deleteOne.mutate({
							id: deleteTarget.project.id,
							name: deleteTarget.project.repo_full_name,
							blockResync,
							reason,
						});
					} else {
						bulkAction.mutate({
							project_ids: deleteTarget.ids,
							action: "delete",
							block_resync: blockResync,
							reason,
						});
					}
				}}
			/>
		</div>
	);
}
