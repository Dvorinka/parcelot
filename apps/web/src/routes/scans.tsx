import { Select, confirmDialog } from "../components/controls";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { Download, ScanSearch } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
	countLabel,
	containerTargetLabel,
	fileSize,
	scanTypeLabel,
	shortSHA,
	str,
	targetRef,
} from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";
import { ScanEvidencePanel, ScanObservationsPanel } from "../components/findings";
import { isObservationScan, ScanStory } from "../components/scan-story";

type Scans = ResponseOf<"/scan-requests", "get">;
type ScanDetail = ResponseOf<"/scan-requests/{id}", "get">;
type Run = ScanDetail["runs"][number];
type Artifact = ScanDetail["artifacts"][number];
type Projects = ResponseOf<"/projects", "get">;
type Workers = ResponseOf<"/scan-workers", "get">;

const ACTIVE = new Set(["queued", "running", "cancelling"]);

function scanTypeText(scanType: string): string {
	return scanType === "container-vulnerabilities" ? "Container images" : scanTypeLabel(scanType);
}

function WorkerNotice() {
	const { data } = useQuery({
		queryKey: ["scan-workers"],
		queryFn: () => api.get<Workers>("/scan-workers"),
		refetchInterval: 15000,
	});
	if (!data) return null;
	const workers = data.workers.filter((w) => w.status !== "disabled");
	if (workers.length === 0) return null;
	const onlineWorkers = workers.filter((w) => w.status === "online");
	const draining = workers.filter((w) => w.status === "draining").length;
	const totalSlots = onlineWorkers.reduce((sum, w) => sum + w.max_concurrency, 0);
	return (
		<Notice tone={onlineWorkers.length > 0 ? "ok" : "warn"}>
			<b>
				{onlineWorkers.length} of {workers.length} worker{workers.length === 1 ? "" : "s"} online (
				{totalSlots} active slot{totalSlots === 1 ? "" : "s"}
				{draining > 0 ? `, ${draining} draining` : ""}).
			</b>{" "}
			{onlineWorkers.length === 0
				? "Queued scans wait for a worker heartbeat."
				: "Workers match target worker pools and claim queued scans fairly across active projects."}{" "}
			Isolation depends on each worker backend; the control plane does not verify it.
		</Notice>
	);
}

type Filter = "all" | "active" | "succeeded" | "failed" | "cancelled";
const PAGE_OPTIONS = [25, 50, 100];

export function ScansPage() {
	const [filter, setFilter] = useState<Filter>("all");
	const [projectFilter, setProjectFilter] = useState("");
	const [scanType, setScanType] = useState("");
	const [search, setSearch] = useState("");
	const debouncedSearch = useDebouncedValue(search.trim(), 220);
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);
	const [selectedId, setSelectedId] = useState("");
	const { data, isLoading } = useQuery({
		queryKey: ["scans", filter, projectFilter, scanType, debouncedSearch, pageSize, offset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(pageSize),
				offset: String(offset),
			});
			if (filter !== "all") q.set("status", filter);
			if (projectFilter) q.set("project_id", projectFilter);
			if (scanType) q.set("scan_type", scanType);
			if (debouncedSearch) q.set("q", debouncedSearch);
			return api.get<Scans>(`/scan-requests?${q.toString()}`);
		},
		refetchInterval: (q) => ((q.state.data?.summary.active ?? 0) > 0 ? 4000 : 15000),
		placeholderData: (prev) => prev,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	if (isLoading && !data) return <PageLoading />;
	const scans = data?.scan_requests ?? [];
	const summary = data?.summary;
	const total = data?.page.total ?? scans.length;
	const totalAll = summary?.total ?? total;
	const active = summary?.active ?? 0;
	const queuedCount = summary?.queued ?? 0;
	const succeededCount = summary?.succeeded ?? 0;
	const failedCount = summary?.failed ?? 0;
	const cancelledCount = summary?.cancelled ?? 0;
	const projectList = projects.data?.projects ?? [];
	const names = new Map(projectList.map((p) => [p.id, p.repo_full_name]));
	const anyFilter =
		filter !== "all" || projectFilter !== "" || scanType !== "" || search.trim() !== "";
	return (
		<>
			<PageHeader
				title={
					totalAll === 0
						? "No scans yet."
						: `${totalAll.toLocaleString()} scans recorded${failedCount > 0 ? `, ${failedCount.toLocaleString()} failed.` : ", nothing failed."}`
				}
				desc={
					active > 0
						? `${active.toLocaleString()} running or queued, ${queuedCount.toLocaleString()} waiting for a worker. Pick a scan to see what it read and what it found.`
						: "Dependency, SBOM, secret, configuration and container scans. Pick one to see what it read and what it found."
				}
				actions={
					<ButtonLink to="/projects" variant="primary" size="sm">
						Choose project
					</ButtonLink>
				}
			/>
			<WorkerNotice />
			<Card
				title="Scan history"
				sub={
					total === totalAll
						? `${totalAll.toLocaleString()} total · ${succeededCount.toLocaleString()} succeeded`
						: `${total.toLocaleString()} matching of ${totalAll.toLocaleString()}`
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
				{(totalAll > 0 || anyFilter) && (
					<div className="card-toolbar">
						<div className="toolbar-row">
							<div className="tab-strip" role="group" aria-label="Filter scans">
								{(
									[
										{ id: "all", label: "All", count: totalAll },
										{ id: "active", label: "Active", count: active },
										{ id: "succeeded", label: "Succeeded", count: succeededCount },
										{ id: "failed", label: "Failed", count: failedCount },
										{ id: "cancelled", label: "Cancelled", count: cancelledCount },
									] satisfies { id: Filter; label: string; count: number }[]
								).map((opt) => (
									<button
										key={opt.id}
										type="button"
										className="tab-btn"
										aria-pressed={filter === opt.id}
										onClick={() => {
											setOffset(0);
											setFilter(opt.id);
										}}
									>
										<span>{opt.label}</span>
										<span className="tab-count">{opt.count.toLocaleString()}</span>
									</button>
								))}
							</div>
							<Input
								type="search"
								className="toolbar-search"
								placeholder="Filter repo, ref, or scan ID…"
								aria-label="Search scans"
								value={search}
								onChange={(e) => {
									setOffset(0);
									setSearch(e.target.value);
								}}
							/>
							{projectList.length > 0 && (
								<Select
									className="input"
									aria-label="Filter scans by repository"
									value={projectFilter}
									onChange={(e) => {
										setOffset(0);
										setProjectFilter(e.target.value);
									}}
								>
									<option value="">All repositories ({projectList.length})</option>
									{projectList.map((p) => (
										<option key={p.id} value={p.id}>
											{p.repo_full_name}
										</option>
									))}
								</Select>
							)}
							<Select
								className="input"
								aria-label="Filter scans by type"
								value={scanType}
								onChange={(e) => {
									setOffset(0);
									setScanType(e.target.value);
								}}
							>
								<option value="">All scan types</option>
								<option value="dependency-vulnerabilities">Dependencies</option>
								<option value="sbom-analysis">SBOM</option>
								<option value="secret-detection">Secrets</option>
								<option value="misconfiguration-detection">Misconfig</option>
								<option value="container-vulnerabilities">Container images</option>
							</Select>
							{anyFilter && (
								<Button
									size="sm"
									variant="ghost"
									onClick={() => {
										setOffset(0);
										setFilter("all");
										setProjectFilter("");
										setScanType("");
										setSearch("");
									}}
								>
									Reset
								</Button>
							)}
						</div>
					</div>
				)}
				{totalAll === 0 && !anyFilter && (
					<EmptyState
						icon={<ScanSearch size={18} strokeWidth={1.6} />}
						title="No scans yet"
						hint="Open a project with detected manifests or lockfiles and start a dependency, SBOM, or secret scan, or enable push/recurring scan automation."
						action={
							<ButtonLink to="/projects" variant="primary">
								Open projects
							</ButtonLink>
						}
					/>
				)}
				{(totalAll > 0 || anyFilter) && scans.length === 0 && (
					<EmptyState title="No scans match the active filter" />
				)}
				{scans.length > 0 &&
					(() => {
						const first = scans[0];
						if (!first) return null;
						const selected = scans.find((x) => x.id === selectedId) ?? first;
						const selectedProject =
							names.get(selected.project_id) ?? shortSHA(selected.project_id, 8);
						return (
							<div className="pn-grid pn-split-rev">
								<div className="pn-parcel pn-flush">
									<div className="pn-list">
										{scans.map((scan) => {
											const projectName =
												names.get(scan.project_id) ?? shortSHA(scan.project_id, 8);
											const isSelected = scan.id === selected.id;
											return (
												<button
													key={scan.id}
													type="button"
													className={`pn-row${isSelected ? " pn-hot" : " pn-hover"}`}
													style={{ gridTemplateColumns: "minmax(0,1fr) auto" }}
													aria-pressed={isSelected}
													onClick={() => setSelectedId(scan.id)}
												>
													<span style={{ minWidth: 0 }}>
														<b>{projectName}</b>
														<small>
															{scanTypeText(scan.scan_type)} · <Time value={scan.updated_at} />
														</small>
													</span>
													<span
														className="pn-right"
														style={{ display: "grid", gap: 4, justifyItems: "end" }}
													>
														<StatusTag status={scan.status} />
														<span className="pn-mono" style={{ fontSize: 12 }}>
															{shortSHA(scan.id, 6)}
														</span>
													</span>
												</button>
											);
										})}
									</div>
								</div>
								<section className="pn-parcel" aria-live="polite">
									<div
										style={{
											display: "flex",
											flexWrap: "wrap",
											gap: 12,
											justifyContent: "space-between",
											alignItems: "flex-start",
										}}
									>
										<div>
											<h2 className="pn-mid">{selectedProject}</h2>
											<p className="pn-muted">
												{scanTypeText(selected.scan_type)} · <StatusTag status={selected.status} />
											</p>
										</div>
										<ButtonLink to={`/scans/${selected.id}`} size="sm" variant="primary">
											Open scan
										</ButtonLink>
									</div>
									<div className="pn-story" style={{ marginTop: 20 }}>
										<i />
										<div>
											<h3>Asked to {scanTypeText(selected.scan_type).toLowerCase()}</h3>
											<p>
												Target{" "}
												<code>
													{containerTargetLabel(selected.target) ?? targetRef(selected.target)}
												</code>{" "}
												on{" "}
												<code>
													{str(selected.engine.name, "engine")} {str(selected.engine.version, "")}
												</code>
												.
											</p>
										</div>
										<i className={selected.status === "failed" ? "pn-f" : ""} />
										<div>
											<h3>
												{selected.status === "succeeded"
													? "Finished cleanly"
													: selected.status === "failed"
														? "Scan failed"
														: selected.status === "cancelled"
															? "Scan cancelled"
															: selected.status === "running"
																? "Scanning now"
																: "Waiting for a worker"}
											</h3>
											<p>
												Pool <code>{selected.worker_pool}</code>. Priority {selected.priority}, up
												to {selected.max_attempts} attempt{selected.max_attempts === 1 ? "" : "s"}.
											</p>
										</div>
										<i />
										<div>
											<h3>What it read and found</h3>
											<p>
												Open the scan to see packages read, anything that could not be parsed, and
												the advisories matched. The full evidence stays with the scan.
											</p>
										</div>
										<i />
										<div>
											<h3>Timing</h3>
											<p>
												Created <Time value={selected.created_at} />, updated{" "}
												<Time value={selected.updated_at} />.
											</p>
										</div>
									</div>
								</section>
							</div>
						);
					})()}{" "}
			</Card>
		</>
	);
}

export function ScanDetailPage() {
	const id = useParams().id ?? "";
	const { user } = useAuth();
	const qc = useQueryClient();
	const query = useQuery({
		queryKey: ["scan", id],
		queryFn: () => api.get<ScanDetail>(`/scan-requests/${id}`),
		refetchInterval: (q) =>
			q.state.data && ACTIVE.has(q.state.data.scan_request.status) ? 3000 : false,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const cancel = useMutation({
		mutationFn: () =>
			api.post(`/scan-requests/${id}/cancel`, {
				reason: "cancelled by operator from the scan page",
			}),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["scan", id] });
			void qc.invalidateQueries({ queryKey: ["scans"] });
		},
	});
	if (query.isLoading) return <PageLoading />;
	if (query.isError || !query.data) {
		const notFound = query.error instanceof APIError && query.error.status === 404;
		return (
			<>
				<PageHeader title="Scan" crumbs={[{ to: "/scans", label: "Scans" }]} />
				<Card>
					<EmptyState
						title={notFound ? "Scan not found" : "Scan unavailable"}
						hint={
							notFound
								? "It does not exist in this organization."
								: "The control plane could not load this scan."
						}
						action={<ButtonLink to="/scans">Back to scans</ButtonLink>}
					/>
				</Card>
			</>
		);
	}
	const { scan_request: scan, artifacts, runs } = query.data;
	const project = projects.data?.projects.find((p) => p.id === scan.project_id);
	const active = ACTIVE.has(scan.status);
	const iso = scan.isolation;
	const egress =
		iso.allowed_egress && iso.allowed_egress.length > 0 ? iso.allowed_egress.join(", ") : "none";
	const cpuLimit =
		typeof iso.max_cpu_millicores === "number"
			? `${iso.max_cpu_millicores} mcores (${(iso.max_cpu_millicores / 1000).toFixed(iso.max_cpu_millicores % 1000 === 0 ? 0 : 1)} vCPU)`
			: "unspecified";
	const diskLimit =
		typeof iso.max_disk_mib === "number" ? `${iso.max_disk_mib} MiB tmpfs` : "unspecified";
	// Quick scans and CI uploads never ran under the worker sandbox contract.
	const execution =
		iso.network_policy === "control-plane-in-process"
			? {
					sub: "Not sandboxed",
					egress,
					foot: "Quick scans run inside the Parcelot control plane and query the OSV API. No worker sandbox applies.",
				}
			: iso.network_policy === "client-attested"
				? {
						sub: "Client-attested",
						// Parcelot never sees the CI runner's network access.
						egress: "not recorded",
						foot: "The uploading CI runner executed this scan. Parcelot stored its results; it did not run or isolate the scan.",
					}
				: null;
	const lastRun = runs[runs.length - 1];
	const summary = lastRun?.summary ?? null;
	const observationScan = isObservationScan(scan.scan_type);
	// The opening sentence answers what happened, with live numbers (T-14).
	let headline: string;
	switch (scan.status) {
		case "succeeded": {
			if (!summary) {
				headline = "The scan finished.";
				break;
			}
			const foundCount = summary.finding_count;
			if (observationScan) {
				const noun =
					scan.scan_type === "secret-detection"
						? (["secret detection", "secret detections"] as const)
						: (["misconfiguration", "misconfigurations"] as const);
				headline =
					foundCount > 0
						? `Found ${countLabel(foundCount, noun[0], noun[1])}.`
						: `Found no ${noun[1]}.`;
			} else {
				headline =
					foundCount > 0
						? `Found ${countLabel(foundCount, "advisory", "advisories")} in ${countLabel(summary.package_count, "package")}.`
						: `Read ${countLabel(summary.package_count, "package")} and found nothing known.`;
			}
			break;
		}
		case "failed":
			headline = "The scan failed before it finished.";
			break;
		case "cancelled":
			headline = "The scan was cancelled.";
			break;
		case "queued":
			headline = "Waiting for a worker to claim this scan.";
			break;
		case "cancelling":
			headline = "Cancelling the scan…";
			break;
		default:
			headline = "Scanning now.";
			break;
	}
	return (
		<>
			<PageHeader
				crumbs={[{ to: "/scans", label: "Scans" }]}
				title={headline}
				desc={
					<>
						Scan <code>{shortSHA(scan.id, 8)}</code> · {scanTypeText(scan.scan_type)} scan · engine{" "}
						<code>
							{str(scan.engine.name, "engine")} {str(scan.engine.version, "")}
						</code>{" "}
						· pool <code>{scan.worker_pool}</code> · requested <Time value={scan.created_at} />.
					</>
				}
				meta={
					<>
						<StatusTag status={scan.status} />
						{project ? (
							<Link className="link" to={`/projects/${project.id}`}>
								{project.repo_full_name}
							</Link>
						) : (
							<span>unknown project</span>
						)}
						<span>·</span>
						<code title={str(scan.target.reference)}>
							{containerTargetLabel(scan.target) ?? targetRef(scan.target)}
						</code>
					</>
				}
				actions={
					<div className="actions-row">
						{scan.status === "succeeded" && scan.scan_type !== "secret-detection" && (
							<>
								<a className="btn" href={`/api/v1/scan-requests/${scan.id}/sbom`} download>
									<Download size={13} strokeWidth={1.8} aria-hidden="true" />
									CycloneDX 1.6
								</a>
								<a
									className="btn"
									href={`/api/v1/scan-requests/${scan.id}/sbom?format=spdx`}
									download
								>
									<Download size={13} strokeWidth={1.8} aria-hidden="true" />
									SPDX 2.3
								</a>
							</>
						)}
						{(user?.role === "admin" || user?.role === "owner") && active && (
							<Button
								variant="danger"
								disabled={cancel.isPending || scan.status === "cancelling"}
								onClick={async () => {
									if (
										await confirmDialog({
											title: "Cancel scan",
											message: "Cancel this scan?",
											confirmLabel: "Cancel scan",
											cancelLabel: "Keep running",
										})
									)
										cancel.mutate();
								}}
							>
								{scan.status === "cancelling" ? "Cancelling…" : "Cancel scan"}
							</Button>
						)}
					</div>
				}
			/>
			{cancel.isError && <Notice tone="err">{(cancel.error as Error).message}</Notice>}
			{scan.status === "failed" && (
				<Notice tone="err">
					<b>Scan failed.</b>{" "}
					{lastRun && lastRun.errors.length > 0
						? lastRun.errors.map((e) => (
								<span key={e.code} className="block mt-1">
									<code>{e.code}</code> · {e.retryable ? "retryable" : "not retryable"} —{" "}
									{e.message}
								</span>
							))
						: lastRun?.cancellation_reason ||
							"The run ended without a structured worker error (for example its lease expired)."}
				</Notice>
			)}
			{scan.status === "cancelled" && (
				<Notice tone="warn">
					<b>Cancelled.</b> {scan.cancellation_reason || "No reason recorded."} Cancelled scans
					persist no evidence.
				</Notice>
			)}
			{scan.status === "queued" && (
				<Notice tone="warn">Waiting for a worker to claim this scan.</Notice>
			)}
			<ScanStory scan={scan} runs={runs} />
			{scan.status === "succeeded" &&
				(observationScan ? (
					<ScanObservationsPanel scanId={scan.id} scanType={scan.scan_type} />
				) : (
					<ScanEvidencePanel scanId={scan.id} />
				))}
			<div className="grid-2">
				<Card title="Request" sub={str(scan.scan_type)}>
					<div className="pad">
						<KV
							rows={[
								...(str(scan.target.kind, "") === "container-image"
									? ([
											["Target kind", <code key="target-kind">container-image</code>],
											["Image", <code key="image-name">{str(scan.target.image_name)}</code>],
											[
												"Digest",
												<code key="image-digest" title={str(scan.target.reference)}>
													{str(scan.target.reference)}
												</code>,
											],
										] as [string, string | import("react").ReactNode][])
									: str(scan.target.kind) === "filesystem-archive"
										? ([
												["Target kind", <code key="target-kind">filesystem-archive</code>],
												[
													"Archive SHA-256",
													<code key="archive-sha" title={str(scan.target.reference)}>
														{shortSHA(str(scan.target.reference), 16)}
													</code>,
												],
											] as [string, string | import("react").ReactNode][])
										: ([
												[
													"Commit",
													<code key="commit" title={str(scan.target.reference)}>
														{shortSHA(str(scan.target.reference), 16)}
													</code>,
												],
												["Snapshot", <code key="snapshot">{str(scan.target.snapshot_id)}</code>],
											] as [string, string | import("react").ReactNode][])),
								[
									"Engine",
									<code>
										{str(scan.engine.name)} {str(scan.engine.version)}
									</code>,
								],
								["Worker pool", <code>{scan.worker_pool}</code>],
								[
									"Config digest",
									<code title={str(scan.engine.config_sha256)}>
										{shortSHA(str(scan.engine.config_sha256), 16)}
									</code>,
								],
								[
									"Input digest",
									<code title={scan.input_digest}>{shortSHA(scan.input_digest, 16)}</code>,
								],
								["Timeout", `${scan.timeout_seconds} s`],
								["Requested", <Time value={scan.created_at} />],
								["Updated", <Time value={scan.updated_at} />],
							]}
						/>
					</div>
				</Card>
				{execution ? (
					<Card title="Execution" sub={execution.sub} foot={execution.foot}>
						<div className="pad">
							<KV
								rows={[
									["Mode", str(iso.network_policy)],
									["Egress", <code>{execution.egress}</code>],
									["Credentials", str(iso.credential_mode)],
								]}
							/>
						</div>
					</Card>
				) : (
					<Card
						title="Requested isolation policy"
						sub="Contract, not proof"
						foot={
							<>
								Enforcement is the worker backend&apos;s job: <code>bubblewrap</code> is the default
								worker backend on supported Linux hosts, while explicit opt-in{" "}
								<code>development</code> enforces none of the contract. The execution log artifact
								records which backend ran.
							</>
						}
					>
						<div className="pad">
							<KV
								rows={[
									["Network", str(iso.network_policy)],
									["Egress", <code>{egress}</code>],
									["Credentials", str(iso.credential_mode)],
									["Memory", `${String(iso.max_memory_mib ?? "unknown")} MiB`],
									["Processes", String(iso.max_pids ?? "unknown")],
									["CPU", cpuLimit],
									["Workspace disk", diskLimit],
									[
										"Output cap",
										fileSize(
											typeof iso.max_output_bytes === "number" ? iso.max_output_bytes : null,
										),
									],
								]}
							/>
						</div>
					</Card>
				)}
			</div>
			<Card title="Attempts" sub={`${runs.length} recorded`}>
				{runs.length === 0 ? (
					<EmptyState
						title="No attempt yet"
						hint="A run is recorded when a worker claims this request."
					/>
				) : (
					<Table<Run>
						rows={runs}
						rowKey={(r) => r.id}
						minWidth={640}
						columns={[
							{
								key: "attempt",
								label: "Attempt",
								primary: true,
								render: (r) => <span className="cell-main mono">#{r.attempt}</span>,
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (r) => <StatusTag status={r.status} />,
							},
							{
								key: "started",
								label: "Started",
								nowrap: true,
								render: (r) => <Time value={r.started_at} />,
							},
							{
								key: "finished",
								label: "Finished",
								nowrap: true,
								render: (r) => <Time value={r.finished_at} />,
							},
							{
								key: "result",
								label: "Result",
								render: (r) => (
									<>
										{r.summary ? (
											`${r.summary.package_count} packages, ${r.summary.finding_count} ${
												scan.scan_type === "secret-detection" ? "observations" : "findings"
											}`
										) : (
											<span className="muted">no result envelope</span>
										)}
										{r.errors.length > 0 && (
											<div className="cell-sub errtext">
												{r.errors.map((e) => e.code).join(", ")}
											</div>
										)}
									</>
								),
							},
						]}
					/>
				)}
			</Card>
			<Card
				title="Artifacts"
				sub="Immutable, digest-verified evidence"
				foot="Downloads are re-verified against the recorded size and SHA-256 before the first byte is sent; the digest is returned in the X-PARCELOT-Artifact-SHA256 header."
			>
				{artifacts.length === 0 ? (
					<EmptyState
						title="No artifacts yet"
						hint="Input and output artifacts appear as the worker uploads them."
					/>
				) : (
					<Table<Artifact>
						rows={artifacts}
						rowKey={(a) => a.id}
						minWidth={720}
						columns={[
							{
								key: "kind",
								label: "Kind",
								primary: true,
								render: (a) => (
									<>
										<div className="cell-main">{a.kind}</div>
										<div className="cell-sub mono">{a.schema || a.media_type}</div>
									</>
								),
							},
							{ key: "size", label: "Size", nowrap: true, render: (a) => fileSize(a.size_bytes) },
							{
								key: "sha",
								label: "SHA-256",
								render: (a) => <code title={a.sha256}>{shortSHA(a.sha256, 16)}</code>,
							},
							{
								key: "storage",
								label: "Storage",
								render: (a) => (
									<Tag tone={a.storage === "object-store" ? "ok" : "outline"}>{a.storage}</Tag>
								),
							},
							{
								key: "dl",
								label: "Download",
								hideLabel: true,
								align: "right",
								render: (a) =>
									a.storage === "control-plane" || a.storage === "object-store" ? (
										<a
											className="btn btn-sm"
											href={`/api/v1/scan-requests/${scan.id}/artifacts/${a.id}/content`}
											download
										>
											<Download size={13} strokeWidth={1.8} />
											Download
										</a>
									) : (
										<span className="muted">unavailable</span>
									),
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
