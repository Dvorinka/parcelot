import { Select } from "../controls";
import { compactVersion, fileSize, shortSHA } from "../../lib/format";
import { ecosystemLabel } from "../telemetry";
import { Button, Card, EmptyState, Input, Pager, Segmented, StatusTag, Table } from "../ui";
import { DependencyGraphPanel } from "../dependency-graph";
import { DEP_PAGE_OPTIONS, kindLabel, parserLabel, type Dependency, type Entry } from "./model";
import type { ProjectDetailView } from "./view";

export function ProjectPackagesTab({ view }: { view: ProjectDetailView }) {
	const {
		depEcosystem,
		depEcosystems,
		depFileEntryId,
		depFiltersActive,
		depPageSize,
		depRelationship,
		depSearch,
		depView,
		dependencies,
		dependencyCounts,
		dependencyFileCounts,
		dependencyOffset,
		dependencyTotal,
		entries,
		entryByID,
		fileSearch,
		ingestionByEntry,
		ingestionCounts,
		inventory,
		inventoryError,
		projectID,
		setDepEcosystem,
		setDepFileEntryId,
		setDepPageSize,
		setDepRelationship,
		setDepSearch,
		setDepView,
		setDependencyOffset,
		setFileSearch,
		snapshot,
		visibleEntries,
	} = view;
	return (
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
									<Select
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
									</Select>
								)}
								<Select
									className="input"
									aria-label="Filter dependencies by relationship"
									value={depRelationship}
									onChange={(e) =>
										setDepRelationship(e.target.value as "" | "direct" | "transitive" | "unknown")
									}
								>
									<option value="">Direct + transitive</option>
									<option value="direct">Direct only</option>
									<option value="transitive">Transitive only</option>
									<option value="unknown">Unspecified</option>
								</Select>
								{entries.length > 1 && (
									<Select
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
									</Select>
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
					{inventoryError && <EmptyState title="Dependencies unavailable" hint={inventoryError} />}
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
								depFiltersActive ? "No dependencies match filter" : "No normalized dependencies yet"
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
											{e.ecosystem || e.config_type || "unclassified"} · {kindLabel(e.file_kind)}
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
	);
}
