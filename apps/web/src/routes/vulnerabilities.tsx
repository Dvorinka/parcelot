import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Download, ExternalLink, GitPullRequest, RefreshCw, ShieldCheck } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { countLabel } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
} from "../components/ui";
import {
	AdvisoryGroupsTable,
	AdvisoryInspectorDrawer,
	FindingsTable,
	type AdvisoryGroup,
} from "../components/vulnerabilities/advisory-drawer";
import {
	BulkDock,
	EvidenceExportCard,
	PackageInspectorDrawer,
	usePortfolioQueries,
	useVulnerabilityActions,
	type Exposure,
	type PackageGroup,
	type PackageSort,
	type AdvisorySort,
	type FindingSort,
} from "../components/vulnerabilities/package-drawer";
import { FilterBar } from "../components/vulnerabilities/filter-bar";
import { EvidenceQualityLegend } from "../components/vulnerabilities/evidence-quality";
import { GroupedParcelList, TriageDeck } from "../components/vulnerabilities/parcel-list";
import { RemediationPlansSection } from "../components/vulnerabilities/remediation-plans";
import { RiskAcceptancesSection } from "../components/vulnerabilities/risk-acceptances";
import { InlineAIActionCard } from "../components/ai-draft";

type Projects = ResponseOf<"/projects", "get">;
type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
type IntelligenceSourcesResponse = ResponseOf<"/intelligence/sources", "get">;
type ViewMode = "grouped" | "advisories" | "findings";
type Reachability = "reachable" | "imported" | "unreachable" | "unknown";

const PAGE_OPTIONS = [25, 50, 100];

export function VulnerabilitiesPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const [params, setParams] = useSearchParams();
	const [offset, setOffset] = useState(0);
	const [pageSize, setPageSize] = useState(25);
	const [searchInput, setSearchInput] = useState(() => params.get("q") ?? "");
	const debouncedSearch = useDebouncedValue(searchInput.trim(), 220);
	const [inspectedGroup, setInspectedGroup] = useState<PackageGroup | null>(null);
	const [inspectedAdvisory, setInspectedAdvisory] = useState<AdvisoryGroup | null>(null);
	const [selectedGroups, setSelectedGroups] = useState<Record<string, PackageGroup>>({});
	const [focusedRow, setFocusedRow] = useState(0);
	const [showKeysHelp, setShowKeysHelp] = useState(false);
	const [triageMode, setTriageMode] = useState(() => params.get("triage") === "1");

	const selectedProjectId = params.get("project") ?? "";
	const severityFilter = (params.get("severity") ?? "").toUpperCase();
	const ecosystemFilter = params.get("ecosystem") ?? "";
	const fixableOnly = params.get("fixable") === "true";
	const kevOnly = params.get("kev") === "true";
	const unassessedOnly = params.get("unassessed") === "true";
	const rawHasPR = params.get("has_pr");
	const hasPRFilter: "" | "true" | "false" =
		rawHasPR === "true" || rawHasPR === "false" ? rawHasPR : "";
	const sourceFilter = params.get("source") ?? "";
	const rawExposure = params.get("exposure");
	const exposureFilter: "" | Exposure =
		rawExposure === "runtime" || rawExposure === "development" || rawExposure === "unknown"
			? rawExposure
			: "";
	const rawReachability = params.get("reachability");
	const reachabilityFilter: "" | Reachability =
		rawReachability === "reachable" ||
		rawReachability === "imported" ||
		rawReachability === "unreachable" ||
		rawReachability === "unknown"
			? rawReachability
			: "";
	const rawEnvironment = params.get("environment");
	const environmentFilter: string =
		rawEnvironment === "production" ||
		rawEnvironment === "staging" ||
		rawEnvironment === "development" ||
		rawEnvironment === "unknown"
			? rawEnvironment
			: "";
	const rawView = params.get("view");
	const viewMode: ViewMode =
		rawView === "advisories" || rawView === "findings" ? rawView : "grouped";
	const rawSort = params.get("sort");
	const packageSortBy: PackageSort =
		rawSort === "impact" || rawSort === "epss" || rawSort === "package" || rawSort === "environment"
			? rawSort
			: "risk";
	const advisorySortBy: AdvisorySort =
		rawSort === "repos" ||
		rawSort === "packages" ||
		rawSort === "epss" ||
		rawSort === "advisory" ||
		rawSort === "environment"
			? rawSort
			: "risk";
	const findingSortBy: FindingSort =
		rawSort === "epss" ||
		rawSort === "severity" ||
		rawSort === "package" ||
		rawSort === "repo" ||
		rawSort === "environment"
			? rawSort
			: "risk";
	const sortBy =
		viewMode === "grouped"
			? packageSortBy
			: viewMode === "advisories"
				? advisorySortBy
				: findingSortBy;

	const urlQ = params.get("q") ?? "";
	useEffect(() => {
		setSearchInput(urlQ);
	}, [urlQ]);

	const urlTriage = params.get("triage") === "1";
	useEffect(() => {
		setTriageMode(urlTriage);
	}, [urlTriage]);

	useEffect(() => {
		setOffset(0);
		setFocusedRow(0);
	}, [
		selectedProjectId,
		severityFilter,
		ecosystemFilter,
		fixableOnly,
		kevOnly,
		unassessedOnly,
		hasPRFilter,
		sourceFilter,
		exposureFilter,
		reachabilityFilter,
		environmentFilter,
		sortBy,
		viewMode,
		debouncedSearch,
		pageSize,
	]);

	const updateParams = (patch: Record<string, string | null>) => {
		const next = new URLSearchParams(params);
		for (const [k, v] of Object.entries(patch)) {
			if (!v) next.delete(k);
			else next.set(k, v);
		}
		setOffset(0);
		setParams(next, { replace: true });
	};

	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const list = projects.data?.projects ?? [];

	const sourcesQuery = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<IntelligenceSourcesResponse>("/intelligence/sources"),
	});
	const intelSources = sourcesQuery.data?.sources ?? [];

	const { packagesQuery, advisoriesQuery, findingsQuery, appendSharedFilterParams } =
		usePortfolioQueries({
			selectedProjectId,
			severityFilter,
			ecosystemFilter,
			fixableOnly,
			kevOnly,
			unassessedOnly,
			hasPRFilter,
			sourceFilter,
			exposureFilter,
			reachabilityFilter,
			environmentFilter,
			debouncedSearch,
			pageSize,
			offset,
			viewMode,
			packageSortBy,
			advisorySortBy,
			findingSortBy,
		});

	const singleProjectQuery = useQuery({
		queryKey: ["project-findings", selectedProjectId, 0],
		queryFn: () =>
			api.get<ProjectFindings>(
				`/projects/${encodeURIComponent(selectedProjectId)}/findings?limit=100&offset=0`,
			),
		enabled: selectedProjectId !== "",
	});

	const invalidateAll = () => {
		void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-advisories"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		void qc.invalidateQueries({ queryKey: ["project-findings"] });
		void qc.invalidateQueries({ queryKey: ["automation-items"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
	};

	const { openPR, openGroupedPR, openIssue, syncAutomation, activeActionKey, actionFeedback } =
		useVulnerabilityActions({
			selectedProjectId,
			invalidateAll,
			onGroupedOpened: () => setSelectedGroups({}),
		});

	const header = (actions?: React.ReactNode, desc?: React.ReactNode) => (
		<PageHeader
			title={triageMode ? "Decide one package at a time." : summaryHeadline}
			desc={
				desc ??
				(triageMode
					? "Inspect a fix, open a pull request, or skip for now. Use the keyboard and your hands never leave it."
					: "They carry real advisories. The coral row is the next package to look at.")
			}
			actions={actions}
		/>
	);
	const csvParams = new URLSearchParams({ format: "csv" });
	appendSharedFilterParams(csvParams);
	if (viewMode === "findings" && findingSortBy !== "risk") {
		csvParams.set("sort", findingSortBy);
	} else if (rawSort === "epss") {
		csvParams.set("sort", "epss");
	}
	const csvExportUrl = `/api/v1/findings?${csvParams.toString()}`;

	const picker = (
		<div className="projects-toolbar">
			<div className="pn-lens" role="group" aria-label="Vulnerability view style">
				<button
					type="button"
					aria-pressed={!triageMode}
					onClick={() => {
						setTriageMode(false);
						updateParams({ triage: null });
					}}
				>
					List
				</button>
				<button
					type="button"
					aria-pressed={triageMode}
					onClick={() => {
						setTriageMode(true);
						updateParams({ triage: "1" });
					}}
				>
					One at a time
				</button>
			</div>
			{!triageMode && (
				<Segmented<ViewMode>
					label="Vulnerabilities view mode"
					value={viewMode}
					onChange={(v) => {
						setSelectedGroups({});
						updateParams({ view: v === "grouped" ? null : v, sort: null });
					}}
					options={[
						{ id: "grouped", label: "By package" },
						{ id: "advisories", label: "By advisory" },
						{ id: "findings", label: "Individual findings" },
					]}
				/>
			)}
			{canAdmin && (
				<Button
					size="sm"
					disabled={syncAutomation.isPending}
					onClick={() => syncAutomation.mutate()}
				>
					<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
					{syncAutomation.isPending ? "Syncing…" : "Sync PRs & issues"}
				</Button>
			)}
			<a className="btn btn-sm" href={csvExportUrl} download="parcelot-findings.csv">
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Export CSV
			</a>
			<a className="btn btn-sm" href="/api/v1/reports/portfolio?download=true" download>
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Portfolio JSON
			</a>
		</div>
	);

	const pkgData = packagesQuery.data;
	const groups = pkgData?.packages ?? [];
	const totalPackages = pkgData?.page.total ?? 0;

	const advData = advisoriesQuery.data;
	const advisoryGroups = advData?.advisories ?? [];
	const totalAdvisories = advData?.page.total ?? 0;

	const findData = findingsQuery.data;
	const findings = findData?.findings ?? [];
	const totalFindings = findData?.page.total ?? 0;

	const activeSummary =
		viewMode === "grouped"
			? pkgData?.summary
			: viewMode === "advisories"
				? advData?.summary
				: findData?.summary;

	const activeTotal =
		viewMode === "grouped"
			? totalPackages
			: viewMode === "advisories"
				? totalAdvisories
				: totalFindings;

	const ecoItems = (pkgData?.summary.ecosystems ?? []).map((e) => ({
		ecosystem: e.ecosystem,
		count: e.findings,
		critical: e.critical,
		high: e.high,
	}));

	const fixablePackages = pkgData?.summary.fixable_packages ?? 0;
	const summaryHeadline =
		viewMode === "grouped"
			? `${countLabel(totalPackages, "package")} ${totalPackages === 1 ? "needs" : "need"} attention. ${fixablePackages.toLocaleString()} ${fixablePackages === 1 ? "has" : "have"} a fix.`
			: viewMode === "advisories"
				? `${totalAdvisories.toLocaleString()} advisories affect your repositories.`
				: `${countLabel(totalFindings, "finding")} across your repositories.`;
	const singleData = singleProjectQuery.data;
	const singleEvidence = singleData?.evidence ?? null;
	const encodedProjectId = encodeURIComponent(selectedProjectId);
	const selectedList = Object.values(selectedGroups);
	const selectedProjects = Array.from(new Set(selectedList.map((g) => g.project_id)));
	const singleSelectedProjectId = selectedProjects.length === 1 ? (selectedProjects[0] ?? "") : "";
	const singleSelectedProjectName =
		selectedList.find((g) => g.project_id === singleSelectedProjectId)?.project_name ??
		singleSelectedProjectId;
	const selectedProjectName =
		list.find((p) => p.id === selectedProjectId)?.repo_full_name ?? selectedProjectId;
	const canOpenEcosystemPR =
		canAdmin &&
		viewMode === "grouped" &&
		selectedProjectId !== "" &&
		ecosystemFilter !== "" &&
		groups.some((g) => g.can_try_pr);
	const mutationBusy = openPR.isPending || openGroupedPR.isPending || openIssue.isPending;

	const selectableOnPage = groups.filter((g) => g.can_try_pr);
	const selectedOnPageCount = selectableOnPage.filter((g) => Boolean(selectedGroups[g.key])).length;
	const allPageSelected =
		selectableOnPage.length > 0 && selectedOnPageCount === selectableOnPage.length;
	const somePageSelected = selectedOnPageCount > 0 && !allPageSelected;

	const severityCount = (sevKey: string): number | undefined => {
		if (!activeSummary) return undefined;
		switch (sevKey) {
			case "":
				return activeSummary.total;
			case "CRITICAL":
				return activeSummary.critical;
			case "HIGH":
				return activeSummary.high;
			case "MEDIUM":
				return activeSummary.medium;
			case "LOW":
				return activeSummary.low;
			case "UNKNOWN":
				return activeSummary.unknown;
			default:
				return undefined;
		}
	};

	const activePreset =
		exposureFilter === "runtime" && kevOnly
			? "prod-kev"
			: exposureFilter === "runtime" &&
				  fixableOnly &&
				  (severityFilter === "HIGH" || severityFilter === "CRITICAL")
				? "fixable-runtime-high"
				: exposureFilter === "development"
					? "dev-only"
					: severityFilter === "CRITICAL"
						? "critical"
						: null;
	const applyPreset = (patch: Record<string, string | null>) => {
		setSelectedGroups({});
		updateParams(patch);
	};

	const subtitle =
		viewMode === "grouped"
			? `${countLabel(totalPackages, "affected package")} across ${countLabel(activeSummary?.total ?? 0, "finding")}`
			: viewMode === "advisories"
				? `${totalAdvisories.toLocaleString()} unique advisories across ${(activeSummary?.total ?? 0).toLocaleString()} findings`
				: `${countLabel(totalFindings, "matching finding")}`;

	const activeRowCount =
		viewMode === "grouped"
			? groups.length
			: viewMode === "advisories"
				? advisoryGroups.length
				: findings.length;
	const activeTestId =
		viewMode === "grouped"
			? "grouped-findings-table"
			: viewMode === "advisories"
				? "advisory-groups-table"
				: "findings";

	useEffect(() => {
		const root = document.querySelector(`[data-testid="${activeTestId}"] table`);
		if (!root) return;
		const rows = root.querySelectorAll("tbody tr");
		rows.forEach((row, idx) => {
			const el = row as HTMLElement;
			el.style.boxShadow = idx === focusedRow ? "inset 3px 0 0 var(--text)" : "";
			el.style.background =
				idx === focusedRow ? "color-mix(in srgb, var(--text) 7%, transparent)" : "";
		});
		const focused = rows[focusedRow] as HTMLElement | undefined;
		focused?.scrollIntoView({ block: "nearest" });
	}, [focusedRow, activeRowCount, activeTestId, viewMode]);

	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.metaKey || e.ctrlKey || e.altKey) return;
			const inField = (node: EventTarget | null) => {
				const el = node instanceof HTMLElement ? node : null;
				return Boolean(el?.closest('input, textarea, select, [contenteditable="true"]'));
			};
			if (inField(e.target) || inField(document.activeElement)) return;
			if (inspectedGroup || inspectedAdvisory) return;
			if (e.key === "j") {
				e.preventDefault();
				setFocusedRow((i) => Math.min(Math.max(activeRowCount - 1, 0), i + 1));
			} else if (e.key === "k") {
				e.preventDefault();
				setFocusedRow((i) => Math.max(0, i - 1));
			} else if (e.key === "/") {
				e.preventDefault();
				document.getElementById("vuln-search")?.focus();
			} else if (e.key === "Enter") {
				const row =
					viewMode === "grouped"
						? groups[focusedRow]
						: viewMode === "advisories"
							? advisoryGroups[focusedRow]
							: undefined;
				if (!row) return;
				e.preventDefault();
				if (viewMode === "grouped") setInspectedGroup(row as PackageGroup);
				else setInspectedAdvisory(row as AdvisoryGroup);
			} else if (e.key === "x" && viewMode === "grouped") {
				const g = groups[focusedRow];
				if (!g?.can_try_pr) return;
				e.preventDefault();
				setSelectedGroups((prev) => {
					if (prev[g.key]) {
						const next = { ...prev };
						delete next[g.key];
						return next;
					}
					return { ...prev, [g.key]: g };
				});
			}
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [
		activeRowCount,
		focusedRow,
		groups,
		advisoryGroups,
		viewMode,
		inspectedGroup,
		inspectedAdvisory,
	]);

	if (projects.isLoading) return <PageLoading />;
	if (list.length === 0) {
		return (
			<>
				{header()}
				<Card>
					<EmptyState
						title="No repositories imported"
						hint="Findings belong to scans of imported repositories."
						action={
							<ButtonLink to="/integrations" variant="primary">
								Open integrations
							</ButtonLink>
						}
					/>
				</Card>
			</>
		);
	}

	return (
		<>
			{header(picker, viewMode === "grouped" && !triageMode ? subtitle : undefined)}
			{!triageMode && (
				<>
					<FilterBar
						searchInput={searchInput}
						onSearchInput={setSearchInput}
						severityFilter={severityFilter}
						severityCount={severityCount}
						onSeveritySelect={(key) => {
							setSelectedGroups({});
							updateParams({ severity: key || null });
						}}
						ecosystemFilter={ecosystemFilter}
						exposureFilter={exposureFilter}
						reachabilityFilter={reachabilityFilter}
						environmentFilter={environmentFilter}
						selectedProjectId={selectedProjectId}
						sourceFilter={sourceFilter}
						hasPRFilter={hasPRFilter}
						sortBy={sortBy}
						fixableOnly={fixableOnly}
						kevOnly={kevOnly}
						unassessedOnly={unassessedOnly}
						ecoItems={ecoItems}
						projects={list}
						intelSources={intelSources}
						sortOptions={
							viewMode === "grouped"
								? [
										{ value: "risk", label: "Sort: Risk priority" },
										{ value: "impact", label: "Sort: Advisory count" },
										{ value: "epss", label: "Sort: Highest EPSS" },
										{ value: "package", label: "Sort: Package A-Z" },
										{ value: "environment", label: "Sort: Production first" },
									]
								: viewMode === "advisories"
									? [
											{ value: "risk", label: "Sort: Risk priority" },
											{ value: "repos", label: "Sort: Most repos" },
											{ value: "packages", label: "Sort: Most packages" },
											{ value: "epss", label: "Sort: Highest EPSS" },
											{ value: "advisory", label: "Sort: Advisory ID" },
											{ value: "environment", label: "Sort: Production first" },
										]
									: [
											{ value: "risk", label: "Sort: Risk priority" },
											{ value: "epss", label: "Sort: Highest EPSS" },
											{ value: "severity", label: "Sort: Severity" },
											{ value: "package", label: "Sort: Package A-Z" },
											{ value: "repo", label: "Sort: Repository A-Z" },
											{ value: "environment", label: "Sort: Production first" },
										]
						}
						activeSummary={activeSummary}
						activePreset={activePreset}
						showKeysHelp={showKeysHelp}
						onToggleKeysHelp={() => setShowKeysHelp((v) => !v)}
						onPatch={(patch) => {
							setSelectedGroups({});
							updateParams(patch);
						}}
						onApplyPreset={(patch) => applyPreset(patch)}
						onResetAll={() => {
							setSearchInput("");
							setSelectedGroups({});
							setParams(
								viewMode === "grouped"
									? new URLSearchParams()
									: new URLSearchParams({ view: viewMode }),
								{ replace: true },
							);
						}}
					/>
					{showKeysHelp && (
						<Notice>
							<span className="row-actions" data-testid="keyboard-help">
								<span>
									<kbd>j</kbd>/<kbd>k</kbd> move row
								</span>
								<span>
									<kbd>Enter</kbd> inspect
								</span>
								<span>
									<kbd>x</kbd> select (packages)
								</span>
								<span>
									<kbd>/</kbd> search
								</span>
								<span>
									<kbd>?</kbd> keyboard shortcuts
								</span>
							</span>
						</Notice>
					)}
				</>
			)}
			{actionFeedback && (
				<Notice tone={actionFeedback.tone}>
					<div className="row-actions">
						<span>{actionFeedback.message}</span>
						{actionFeedback.url && (
							<a
								className="link inline-flex items-center gap-1"
								href={actionFeedback.url}
								target="_blank"
								rel="noreferrer"
							>
								{actionFeedback.linkLabel ?? "Open on GitHub"}
								<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
							</a>
						)}
					</div>
				</Notice>
			)}

			{triageMode ? (
				<TriageDeck
					groups={groups}
					canAdmin={canAdmin}
					onInspect={(g) => setInspectedGroup(g)}
					onOpenPR={(g) => openPR.mutate(g)}
					onChanged={invalidateAll}
				/>
			) : (
				<Card
					title={subtitle}
					actions={
						<div className="projects-toolbar">
							{canOpenEcosystemPR && (
								<Button
									size="sm"
									variant={selectedList.length === 0 ? "primary" : "default"}
									disabled={mutationBusy}
									onClick={() =>
										openGroupedPR.mutate({
											projectId: selectedProjectId,
											projectName: selectedProjectName,
											groupEcosystem: ecosystemFilter,
										})
									}
								>
									<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
									{activeActionKey === `pr:eco:${ecosystemFilter}`
										? "Opening…"
										: `Open ${ecosystemFilter} PR`}
								</Button>
							)}
							<Pager
								offset={offset}
								total={activeTotal}
								page={pageSize}
								onChange={setOffset}
								pageSizeOptions={PAGE_OPTIONS}
								onPageSizeChange={(n) => {
									setOffset(0);
									setPageSize(n);
								}}
							/>
						</div>
					}
				>
					{viewMode === "grouped" ? (
						packagesQuery.isLoading && !packagesQuery.data ? (
							<PageLoading />
						) : packagesQuery.isError ? (
							<EmptyState
								title="Vulnerable packages unavailable"
								hint="The control plane could not read grouped portfolio vulnerabilities."
							/>
						) : groups.length === 0 ? (
							<EmptyState
								icon={<ShieldCheck size={18} strokeWidth={1.6} />}
								title="No matching vulnerable packages"
								hint="Adjust filters above or run Quick OSV Scan from Projects to refresh dependency evidence."
							/>
						) : (
							<GroupedParcelList
								groups={groups}
								canAdmin={canAdmin}
								selectedGroups={selectedGroups}
								selectableOnPage={selectableOnPage}
								allPageSelected={allPageSelected}
								somePageSelected={somePageSelected}
								mutationBusy={mutationBusy}
								activeActionKey={activeActionKey}
								focusedRow={focusedRow}
								onToggleGroup={(g, checked) =>
									setSelectedGroups((prev) => {
										if (checked) return { ...prev, [g.key]: g };
										const next = { ...prev };
										delete next[g.key];
										return next;
									})
								}
								onTogglePage={(checked) =>
									setSelectedGroups((prev) => {
										const next = { ...prev };
										for (const g of selectableOnPage) {
											if (checked) next[g.key] = g;
											else delete next[g.key];
										}
										return next;
									})
								}
								onInspect={(g) => setInspectedGroup(g)}
								onOpenPR={(g) => openPR.mutate(g)}
								onOpenIssue={(g) => openIssue.mutate(g)}
							/>
						)
					) : viewMode === "advisories" ? (
						advisoriesQuery.isLoading && !advisoriesQuery.data ? (
							<PageLoading />
						) : advisoriesQuery.isError ? (
							<EmptyState
								title="Advisories unavailable"
								hint="The control plane could not aggregate portfolio findings by advisory."
							/>
						) : advisoryGroups.length === 0 ? (
							<EmptyState
								icon={<ShieldCheck size={18} strokeWidth={1.6} />}
								title="No matching advisories"
								hint="Adjust filters above or run Quick OSV Scan from Projects to refresh dependency evidence."
							/>
						) : (
							<AdvisoryGroupsTable
								advisoryGroups={advisoryGroups}
								onInspect={(a) => setInspectedAdvisory(a)}
								onFilterToPackages={(a) => {
									setSelectedGroups({});
									updateParams({ view: null, sort: null, q: a.vulnerability_id });
								}}
							/>
						)
					) : findingsQuery.isLoading && !findingsQuery.data ? (
						<PageLoading />
					) : findingsQuery.isError ? (
						<EmptyState
							title="Findings unavailable"
							hint="The control plane could not load portfolio vulnerability findings."
						/>
					) : findings.length === 0 ? (
						<EmptyState
							icon={<ShieldCheck size={18} strokeWidth={1.6} />}
							title="No findings match"
							hint="Clear filters or run a Quick OSV Scan from Projects to inspect latest dependencies."
						/>
					) : (
						<>
							<div className="pad">
								<EvidenceQualityLegend />
							</div>
							<FindingsTable findings={findings} onSaved={invalidateAll} />
						</>
					)}
				</Card>
			)}

			{canAdmin && viewMode === "grouped" && (
				<BulkDock
					selectedList={selectedList}
					selectedProjects={selectedProjects}
					singleSelectedProjectId={singleSelectedProjectId}
					singleSelectedProjectName={singleSelectedProjectName}
					mutationBusy={mutationBusy}
					activeActionKey={activeActionKey}
					onClear={() => setSelectedGroups({})}
					onOpenGrouped={(input) => openGroupedPR.mutate(input)}
				/>
			)}

			<PackageInspectorDrawer
				pkg={inspectedGroup}
				canAdmin={canAdmin}
				activeActionKey={activeActionKey}
				actionBusy={mutationBusy}
				onOpenPR={(g) => openPR.mutate(g)}
				onOpenIssue={(g) => openIssue.mutate(g)}
				onSaved={() => {
					invalidateAll();
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "inspector"] });
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "advisory-inspector"] });
				}}
				onClose={() => setInspectedGroup(null)}
			/>

			<AdvisoryInspectorDrawer
				advisory={inspectedAdvisory}
				onSaved={() => {
					invalidateAll();
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "inspector"] });
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "advisory-inspector"] });
				}}
				onFilterToAdvisory={(vulnID) => {
					setSelectedGroups({});
					updateParams({ view: null, sort: null, q: vulnID });
				}}
				onClose={() => setInspectedAdvisory(null)}
			/>

			{selectedProjectId !== "" && (
				<>
					{singleEvidence && (
						<EvidenceExportCard evidence={singleEvidence} encodedProjectId={encodedProjectId} />
					)}
					<RiskAcceptancesSection
						projectId={selectedProjectId}
						findings={singleData?.findings ?? []}
						hasEvidence={Boolean(singleEvidence)}
						onChanged={invalidateAll}
					/>
					<RemediationPlansSection
						projectId={selectedProjectId}
						findings={singleData?.findings ?? []}
						hasEvidence={Boolean(singleEvidence)}
					/>
				</>
			)}
			<InlineAIActionCard
				surface="Vulnerabilities"
				defaultQuestion="What critical KEV findings require action?"
			/>
		</>
	);
}
