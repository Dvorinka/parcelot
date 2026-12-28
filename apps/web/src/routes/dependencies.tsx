import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { ChevronRight } from "lucide-react";
import { api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { ecosystemLabel } from "../components/telemetry";
import { useDebouncedValue } from "../lib/hooks";
import { Severity } from "../components/findings";
import {
	Button,
	Card,
	CopyButton,
	EmptyState,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	SlideDrawer,
	StatusTag,
	Tag,
	Time,
} from "../components/ui";
import {
	DependencyFilterBar,
	type DependencyFilterPatch,
	type DependencySort,
	type DependencyRelationship,
} from "../components/dependencies/filter-bar";

type Projects = ResponseOf<"/projects", "get">;
type PackagesResponse = ResponseOf<"/dependency-packages", "get">;
type ConsolidateResponse = ResponseOf<"/updates/portfolio/consolidate", "post">;
type PackageGroup = PackagesResponse["packages"][number];
type VersionEntry = PackageGroup["versions"][number];
type ConsolidateEcosystem =
	| "npm"
	| "golang"
	| "pypi"
	| "cargo"
	| "gem"
	| "composer"
	| "maven"
	| "nuget"
	| "pub"
	| "docker"
	| "githubactions"
	| "terraform";
const CONSOLIDATE_ECOSYSTEMS: Record<string, ConsolidateEcosystem> = {
	npm: "npm",
	golang: "golang",
	go: "golang",
	pypi: "pypi",
	cargo: "cargo",
	"crates.io": "cargo",
	gem: "gem",
	rubygems: "gem",
	bundler: "gem",
	composer: "composer",
	packagist: "composer",
	maven: "maven",
	nuget: "nuget",
	pub: "pub",
	docker: "docker",
	githubactions: "githubactions",
	terraform: "terraform",
};
const PAGE_OPTIONS = [25, 50, 100];

function consolidateEcosystem(raw: string): ConsolidateEcosystem | null {
	return CONSOLIDATE_ECOSYSTEMS[raw.trim().toLowerCase()] ?? null;
}

function packageFullName(group: PackageGroup): string {
	return group.namespace ? `${group.namespace}/${group.name}` : group.name;
}

function formatRelationshipParts(
	entry: Pick<VersionEntry, "direct_count" | "transitive_count" | "unknown_count" | "occurrences">,
): string {
	const parts: string[] = [];
	if (entry.direct_count > 0) parts.push(`${entry.direct_count} direct`);
	if (entry.transitive_count > 0) parts.push(`${entry.transitive_count} transitive`);
	if (entry.unknown_count > 0) parts.push(`${entry.unknown_count} lockfile`);
	if (parts.length === 0) {
		return `${entry.occurrences} ${entry.occurrences === 1 ? "occurrence" : "occurrences"}`;
	}
	return parts.join(" · ");
}

function versionLabel(version: VersionEntry): string {
	const raw = version.package.version;
	const shown = raw ? (raw.length > 24 ? raw.slice(0, 7) : raw) : "any";
	return version.vuln_count > 0 ? `${shown} (${version.vuln_count})` : shown;
}

function compareVersionStrings(a: string, b: string): number {
	const pa = (a.match(/\d+/g) ?? []).map(Number);
	const pb = (b.match(/\d+/g) ?? []).map(Number);
	const len = Math.max(pa.length, pb.length);
	for (let i = 0; i < len; i++) {
		const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
		if (diff !== 0) return diff;
	}
	return a.localeCompare(b);
}

function consolidationPlan(group: PackageGroup): {
	target: VersionEntry;
	laggingVersions: number;
	laggingRepos: number;
	command: string;
} | null {
	if (!group.sprawled || group.versions.length < 2) return null;
	const sorted = [...group.versions].sort((a, b) => {
		const cleanA = a.vuln_count === 0 ? 1 : 0;
		const cleanB = b.vuln_count === 0 ? 1 : 0;
		if (cleanA !== cleanB) return cleanB - cleanA;
		return compareVersionStrings(b.package.version, a.package.version);
	});
	const target = sorted[0];
	if (!target) return null;
	const ver = target.package.version || "latest";
	const name = packageFullName(group);
	const eco = group.ecosystem.toLowerCase();
	let command = `Update ${name} to ${ver}`;
	if (eco === "npm") command = `npm install ${name}@${ver}`;
	else if (eco === "go" || eco === "golang") command = `go get ${name}@v${ver.replace(/^v/, "")}`;
	else if (eco === "cargo" || eco === "crates.io")
		command = `cargo update -p ${name} --precise ${ver}`;
	else if (eco === "pypi") command = `pip install "${name}==${ver}"`;
	else if (eco === "rubygems" || eco === "gem" || eco === "bundler")
		command = `bundle update ${name}`;
	else if (eco === "composer" || eco === "packagist") command = `composer require ${name}:${ver}`;
	return {
		target,
		laggingVersions: Math.max(0, group.version_count - 1),
		laggingRepos: Math.max(0, group.project_count - target.project_count),
		command,
	};
}

function versionTitle(version: VersionEntry): string {
	const repos =
		version.project_names.length > 6
			? `${version.project_names.slice(0, 6).join(", ")} +${version.project_names.length - 6} more`
			: version.project_names.join(", ");
	const label = version.package.version || "any version";
	const advisories =
		version.vuln_count > 0
			? `, ${version.vuln_count} ${version.vuln_count === 1 ? "advisory" : "advisories"}`
			: "";
	return `${label} in ${repos || "no repositories"}${advisories}`;
}

export function DependenciesPage() {
	const [q, setQ] = useState("");
	const debouncedQ = useDebouncedValue(q.trim(), 220);
	const [ecosystem, setEcosystem] = useState("");
	const [projectId, setProjectId] = useState("");
	const [relationship, setRelationship] = useState<DependencyRelationship>("");
	const [vulnerableOnly, setVulnerableOnly] = useState(false);
	const [kevOnly, setKevOnly] = useState(false);
	const [sprawlOnly, setSprawlOnly] = useState(false);
	const [selected, setSelected] = useState<PackageGroup | null>(null);
	const [sortBy, setSortBy] = useState<DependencySort>("projects");
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);
	const [sweepResult, setSweepResult] = useState<{
		key: string;
		response: ConsolidateResponse;
	} | null>(null);
	const qc = useQueryClient();

	const sweep = useMutation({
		mutationFn: (input: {
			key: string;
			package_name: string;
			namespace: string;
			ecosystem: ConsolidateEcosystem;
			target_version: string;
		}) =>
			api.post<ConsolidateResponse>("/updates/portfolio/consolidate", {
				package_name: input.package_name,
				namespace: input.namespace,
				ecosystem: input.ecosystem,
				target_version: input.target_version,
			}),
		onSuccess: (response, input) => {
			setSweepResult({ key: input.key, response });
			void qc.invalidateQueries({ queryKey: ["update-requests"] });
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-update-campaigns"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
	});

	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const projectList = projectsQuery.data?.projects ?? [];

	const params = new URLSearchParams({
		limit: String(pageSize),
		offset: String(offset),
		sort: sortBy,
	});
	if (debouncedQ) params.set("q", debouncedQ);
	if (ecosystem) params.set("ecosystem", ecosystem);
	if (projectId) params.set("project_id", projectId);
	if (relationship) params.set("relationship", relationship);
	if (vulnerableOnly) params.set("vulnerable_only", "true");
	if (kevOnly) params.set("kev_only", "true");
	if (sprawlOnly) params.set("sprawl_only", "true");

	const query = useQuery({
		queryKey: [
			"dependency-packages",
			debouncedQ,
			ecosystem,
			projectId,
			relationship,
			vulnerableOnly,
			kevOnly,
			sprawlOnly,
			sortBy,
			pageSize,
			offset,
		],
		queryFn: () => api.get<PackagesResponse>(`/dependency-packages?${params}`),
		placeholderData: (prev) => prev,
	});

	if (query.isLoading && !query.data) return <PageLoading />;

	const packages = query.data?.packages ?? [];
	const total = query.data?.page.total ?? 0;
	const summary = query.data?.summary;
	const ecoItems = [...(summary?.ecosystems ?? [])].sort((a, b) => b.versions - a.versions);
	const anyFilter =
		q.trim() !== "" ||
		ecosystem !== "" ||
		projectId !== "" ||
		relationship !== "" ||
		vulnerableOnly ||
		kevOnly ||
		sprawlOnly;

	const resetAll = () => {
		setQ("");
		setEcosystem("");
		setProjectId("");
		setRelationship("");
		setVulnerableOnly(false);
		setKevOnly(false);
		setSprawlOnly(false);
		setSortBy("projects");
		setOffset(0);
	};

	const applyPatch = (patch: DependencyFilterPatch) => {
		setOffset(0);
		if ("ecosystem" in patch) setEcosystem(patch.ecosystem ?? "");
		if ("project" in patch) setProjectId(patch.project ?? "");
		if ("relationship" in patch) {
			setRelationship((patch.relationship ?? "") as DependencyRelationship);
		}
		if ("sort" in patch) setSortBy((patch.sort ?? "projects") as DependencySort);
		if ("vulnerable" in patch) setVulnerableOnly(Boolean(patch.vulnerable));
		if ("kev" in patch) setKevOnly(Boolean(patch.kev));
		if ("sprawl" in patch) setSprawlOnly(Boolean(patch.sprawl));
	};

	const selectedName = selected ? packageFullName(selected) : "";
	const vulnerabilityHref = selected
		? `/vulnerabilities?q=${encodeURIComponent(selectedName)}&ecosystem=${encodeURIComponent(selected.ecosystem)}`
		: "/vulnerabilities";
	const selectedPlan = selected ? consolidationPlan(selected) : null;
	const selectedKey = selected
		? `${selected.ecosystem}\0${selected.namespace}\0${selected.name}`
		: "";
	const sweepEcosystem = selected ? consolidateEcosystem(selected.ecosystem) : null;
	const sweepTargetVersion = selectedPlan?.target.package.version ?? "";
	const sweepReady = Boolean(selected && sweepEcosystem && sweepTargetVersion);
	const sweepPending = sweep.isPending && sweep.variables?.key === selectedKey;
	const sweepError =
		sweep.isError && sweep.variables?.key === selectedKey
			? apiErrorMessage(sweep.error, "Could not queue the consolidation sweep.")
			: null;
	const activeSweepResult = sweepResult?.key === selectedKey ? sweepResult.response : null;
	const selectedRepos = new Map<string, string>();
	if (selected) {
		for (const version of selected.versions) {
			version.project_ids.forEach((id, index) => {
				selectedRepos.set(id, version.project_names[index] ?? id);
			});
		}
	}

	return (
		<>
			<PageHeader
				title="Dependencies"
				desc={
					summary
						? `${summary.total_packages.toLocaleString()} ${summary.total_packages === 1 ? "package" : "packages"} across ${projectList.length.toLocaleString()} repositories · ${summary.sprawled_packages.toLocaleString()} sprawled · ${summary.vulnerable_packages.toLocaleString()} with advisories`
						: "Cross-repository package index with version spread, advisories, and consolidation guidance."
				}
			/>

			{ecoItems.length > 0 && (
				<div className="deps-ecosystems" role="group" aria-label="Filter by ecosystem">
					{ecoItems.map((eco) => {
						const active = ecosystem === eco.ecosystem;
						return (
							<button
								key={eco.ecosystem}
								type="button"
								className={`pn-block deps-eco-chip${active ? " is-active" : ""}`}
								aria-pressed={active}
								data-ecosystem={eco.ecosystem}
								title={`${ecosystemLabel(eco.ecosystem)}: ${eco.versions.toLocaleString()} versions across ${eco.packages.toLocaleString()} packages${eco.vulnerable ? `, ${eco.vulnerable.toLocaleString()} vulnerable` : ""}`}
								onClick={() => {
									setOffset(0);
									setEcosystem(active ? "" : eco.ecosystem);
								}}
							>
								<b>{ecosystemLabel(eco.ecosystem)}</b>
								<span className="deps-eco-meta">
									<span className="pn-num">{eco.packages.toLocaleString()} pkgs</span>
									{eco.vulnerable > 0 && (
										<span className="deps-eco-vuln">{eco.vulnerable.toLocaleString()} vuln</span>
									)}
								</span>
							</button>
						);
					})}
				</div>
			)}

			<DependencyFilterBar
				searchInput={q}
				onSearchInput={(value) => {
					setOffset(0);
					setQ(value);
				}}
				ecosystem={ecosystem}
				projectFilter={projectId}
				relationshipFilter={relationship}
				sortBy={sortBy}
				vulnerableOnly={vulnerableOnly}
				kevOnly={kevOnly}
				sprawlOnly={sprawlOnly}
				projects={projectList}
				counts={{
					vulnerable: summary?.vulnerable_packages ?? 0,
					sprawl: summary?.sprawled_packages ?? 0,
				}}
				onPatch={applyPatch}
				onResetAll={resetAll}
			/>

			<Card
				title={ecosystem ? `${ecosystemLabel(ecosystem)} packages` : "Package index"}
				sub={
					ecosystem
						? `${total.toLocaleString()} matching · every package in this ecosystem appears below`
						: `${total.toLocaleString()} matching ${total === 1 ? "package" : "packages"} across ${projectList.length || 0} repositories`
				}
				actions={
					<Pager
						offset={offset}
						total={total}
						page={pageSize}
						onChange={setOffset}
						pageSizeOptions={PAGE_OPTIONS}
						onPageSizeChange={(n) => {
							setOffset(0);
							setPageSize(n);
						}}
					/>
				}
			>
				{query.isError ? (
					<EmptyState
						title="Package index unavailable"
						hint="The control plane could not read the cross-repository dependency index."
					/>
				) : packages.length === 0 ? (
					<EmptyState
						title={anyFilter ? "No matching packages" : "No indexed dependencies yet"}
						hint={
							anyFilter
								? "Clear the search or filters, or wait for the next inventory sync."
								: "Dependencies appear after an inventory sync or an uploaded scan."
						}
						action={
							anyFilter ? (
								<Button size="sm" onClick={resetAll}>
									Clear filters
								</Button>
							) : undefined
						}
					/>
				) : (
					<div className="pn-list" data-testid="dependency-package-list">
						{packages.map((group) => {
							const key = `${group.ecosystem}\0${group.namespace}\0${group.name}`;
							return (
								<div
									key={key}
									className="pn-row deps-row pn-hover"
									data-testid="dependency-package-row"
									data-ecosystem={group.ecosystem}
								>
									<span className="deps-row-main">
										<button
											type="button"
											className="pn-pkg-link wrap-break-word"
											onClick={() => setSelected(group)}
										>
											<b>{packageFullName(group)}</b>
										</button>
										<small>
											{ecosystemLabel(group.ecosystem)} · {group.project_count.toLocaleString()}{" "}
											{group.project_count === 1 ? "repo" : "repos"} ·{" "}
											{group.occurrences.toLocaleString()} occurrence
											{group.occurrences === 1 ? "" : "s"}
											{group.sprawled ? ` · ${group.version_count.toLocaleString()} versions` : ""}
										</small>
									</span>
									<span
										className="pn-versions"
										data-testid="dependency-version-segments"
										aria-label={`${packageFullName(group)} versions`}
									>
										{group.versions.map((version) => (
											<u
												key={version.package.id}
												className={version.vuln_count > 0 ? "pn-vuln" : "pn-ok"}
												style={{
													flexGrow: Math.max(1, version.project_count),
													flexBasis: 0,
												}}
												title={versionTitle(version)}
											>
												{versionLabel(version)}
											</u>
										))}
									</span>
									<span className="deps-row-health">
										{group.vuln_count > 0 ? (
											<>
												<Severity value={group.max_severity} />
												<span className="deps-row-vuln-count">
													{group.vuln_count.toLocaleString()}{" "}
													{group.vuln_count === 1 ? "advisory" : "advisories"}
												</span>
												{group.kev_exploited && <Tag tone="err">KEV</Tag>}
											</>
										) : (
											<Tag tone="ok">Clean</Tag>
										)}
									</span>
									<ChevronRight
										size={15}
										strokeWidth={1.7}
										aria-hidden="true"
										className="deps-row-chev"
									/>
								</div>
							);
						})}
					</div>
				)}
			</Card>

			<SlideDrawer
				open={selected !== null}
				onClose={() => setSelected(null)}
				testId="dependency-blast-radius-drawer"
				title={
					selected ? (
						<span className="wrap-break-word">{packageFullName(selected)}</span>
					) : (
						"Dependency details"
					)
				}
				subtitle={
					selected && (
						<span>
							{ecosystemLabel(selected.ecosystem)} · {selected.version_count.toLocaleString()}{" "}
							{selected.version_count === 1 ? "version" : "versions"}
						</span>
					)
				}
			>
				{selected && (
					<>
						<KV
							rows={[
								["Versions", selected.version_count.toLocaleString()],
								["Repositories", selected.project_count.toLocaleString()],
								["Occurrences", selected.occurrences.toLocaleString()],
								["Relationship", formatRelationshipParts(selected)],
								[
									"Vulnerabilities",
									selected.vuln_count > 0 ? (
										<Link className="row-actions" to={vulnerabilityHref}>
											<Severity value={selected.max_severity} />
											<span className="muted text-[12px] num">
												{selected.vuln_count}{" "}
												{selected.vuln_count === 1 ? "advisory" : "advisories"}
											</span>
											{selected.kev_exploited && <Tag tone="err">KEV</Tag>}
										</Link>
									) : (
										<span className="muted">clean</span>
									),
								],
								["Last updated", <Time value={selected.last_updated_at} />],
							]}
						/>
						<div className="pn-list" data-testid="dependency-drawer-versions">
							{selected.versions.map((version) => (
								<div
									key={version.package.id}
									className="pn-parcel pn-quiet"
									style={{ display: "grid", gap: 6, marginTop: 6 }}
								>
									<div className="row-actions" style={{ justifyContent: "space-between" }}>
										<b className="pn-mono wrap-break-word">
											{version.package.version || "any version"}
										</b>
										<span className="muted text-[12px] num">
											{version.project_count}{" "}
											{version.project_count === 1 ? "repository" : "repositories"}
										</span>
									</div>
									<div className="row-actions">
										{version.project_ids.length > 0 ? (
											version.project_ids.slice(0, 6).map((pid, index) => (
												<Link key={pid} className="link" to={`/projects/${pid}`}>
													{version.project_names[index] ?? pid}
												</Link>
											))
										) : (
											<span className="muted text-[12px]">No repositories linked</span>
										)}
										{version.project_ids.length > 6 && (
											<span className="muted text-[12px]">
												+{version.project_ids.length - 6} more
											</span>
										)}
									</div>
									<div className="row-actions" style={{ justifyContent: "space-between" }}>
										{version.vuln_count > 0 ? (
											<Link className="row-actions" to={vulnerabilityHref}>
												<Severity value={version.max_severity} />
												<span className="muted text-[12px] num">
													{version.vuln_count}{" "}
													{version.vuln_count === 1 ? "advisory" : "advisories"}
												</span>
												{version.kev_exploited && <Tag tone="err">KEV</Tag>}
											</Link>
										) : (
											<span className="muted text-[12px]">clean</span>
										)}
										<CopyButton value={version.package.purl} label="Copy PURL" />
									</div>
								</div>
							))}
						</div>
						{selectedPlan && (
							<div className="pn-parcel dep-consolidate" data-testid="dependency-consolidation">
								<div className="row-actions" style={{ justifyContent: "space-between" }}>
									<b>Version consolidation</b>
									<Tag tone={selectedPlan.target.vuln_count === 0 ? "ok" : "warn"}>
										{selectedPlan.target.vuln_count === 0 ? "Clean target" : "Lowest-risk target"}
									</Tag>
								</div>
								<p className="muted text-[12.5px]">
									Align {selectedPlan.laggingRepos}{" "}
									{selectedPlan.laggingRepos === 1 ? "repository" : "repositories"} across{" "}
									{selectedPlan.laggingVersions}{" "}
									{selectedPlan.laggingVersions === 1 ? "older version" : "older versions"} to{" "}
									<code className="pn-mono">{selectedPlan.target.package.version || "latest"}</code>
									.
								</p>
								<div className="dep-consolidate-cmd">
									<code className="pn-mono">{selectedPlan.command}</code>
									<CopyButton value={selectedPlan.command} label="Copy command" />
								</div>
								<div className="dep-consolidate-sweep">
									<Button
										size="sm"
										variant="primary"
										data-testid="queue-consolidation-sweep"
										disabled={!sweepReady || sweepPending}
										title={
											sweepReady
												? "Queue lockfile-regen security-fix updates in every visible repository lagging behind the target version"
												: !sweepEcosystem
													? "This ecosystem is not supported for automatic consolidation sweeps."
													: "A concrete target version is required to queue updates."
										}
										onClick={() => {
											if (!selected || !sweepEcosystem || !sweepTargetVersion) return;
											sweep.mutate({
												key: selectedKey,
												package_name: selected.name,
												namespace: selected.namespace,
												ecosystem: sweepEcosystem,
												target_version: sweepTargetVersion,
											});
										}}
									>
										{sweepPending ? "Queueing sweep…" : "Queue consolidation sweep"}
									</Button>
									{!sweepReady && (
										<span className="cell-sub">
											{!sweepEcosystem
												? "Automatic sweeps are unavailable for this ecosystem."
												: "A concrete target version is required to queue updates."}
										</span>
									)}
								</div>
								{sweepError && <Notice tone="err">{sweepError}</Notice>}
								{activeSweepResult && (
									<div className="dep-sweep-results" data-testid="dependency-sweep-results">
										<div className="row-actions">
											<b>Sweep results</b>
											<Tag tone={activeSweepResult.totals.queued > 0 ? "ok" : "outline"}>
												{activeSweepResult.totals.queued} queued
											</Tag>
											<Tag tone={activeSweepResult.totals.skipped > 0 ? "warn" : "outline"}>
												{activeSweepResult.totals.skipped} skipped
											</Tag>
											<span className="muted text-[12px] num">
												{activeSweepResult.totals.matched} matched
											</span>
										</div>
										{activeSweepResult.truncated && (
											<Notice tone="warn">
												Only the first {activeSweepResult.results.length} repositories were
												evaluated. Narrow the sweep with filters or run it again after these updates
												finish.
											</Notice>
										)}
										{activeSweepResult.results.length === 0 ? (
											<p className="cell-sub">
												No visible repository uses a version older than{" "}
												<code className="pn-mono">{activeSweepResult.target_version}</code>.
											</p>
										) : (
											<ul className="dep-sweep-list">
												{activeSweepResult.results.map((r) => (
													<li key={r.project_id} className="dep-sweep-row">
														<div className="row-actions">
															<Link className="link" to={`/projects/${r.project_id}`}>
																{r.repo_full_name}
															</Link>
															<StatusTag status={r.status} />
															{r.status === "queued" && r.update_request_id && (
																<Link
																	className="link text-(--text-2)"
																	to={`/updates?project=${r.project_id}`}
																>
																	Review update
																</Link>
															)}
														</div>
														<div className="cell-sub">
															{r.reason}
															{r.from_versions.length > 0
																? ` · from ${r.from_versions.join(", ")}`
																: ""}
															{r.target_paths.length > 0
																? ` · targets ${r.target_paths.join(", ")}`
																: ""}
														</div>
													</li>
												))}
											</ul>
										)}
									</div>
								)}
							</div>
						)}
						<div className="row-actions">
							<Link className="btn btn-sm" to={vulnerabilityHref}>
								Open in vulnerabilities
							</Link>
						</div>
						{selected.sprawled && (
							<p className="note">
								Version sprawl: {selected.version_count} distinct versions of this package are in
								use. Align them to reduce duplicated exposure.
							</p>
						)}
					</>
				)}
			</SlideDrawer>
		</>
	);
}
