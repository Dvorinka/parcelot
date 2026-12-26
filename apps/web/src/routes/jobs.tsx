import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { APIError, api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { FleetCapacityMeter } from "../components/telemetry";
import {
	Button,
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

type Jobs = ResponseOf<"/jobs", "get">;
type Job = Jobs["jobs"][number];
type CleanupQueueResponse = ResponseOf<"/jobs/cleanup", "post">;
type ObservabilityResponse = ResponseOf<"/observability/status", "get">;
type FleetResponse = ResponseOf<"/fleet/status", "get">;
type PoolSummary = FleetResponse["fleet"]["pools"][number];
type FleetWorker = FleetResponse["fleet"]["workers"][number];
type UpdateWorkerRow = NonNullable<FleetResponse["fleet"]["update_workers"]>[number];
type AgentWorkerRow = NonNullable<FleetResponse["fleet"]["agent_workers"]>[number];

const PAGE_OPTIONS = [25, 50, 100];

type JobsTab = "queue" | "fleet";

function parseJobsTab(raw: string | null): JobsTab {
	return raw === "fleet" ? "fleet" : "queue";
}

export function JobsPage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const isAdmin = user?.role === "owner" || user?.role === "admin";
	const [searchParams, setSearchParams] = useSearchParams();
	const tab = parseJobsTab(searchParams.get("tab"));
	const [workerNotice, setWorkerNotice] = useState<{
		tone: "ok" | "err";
		message: string;
	} | null>(null);
	const [cleanupNotice, setCleanupNotice] = useState<{
		tone: "ok" | "err";
		message: string;
	} | null>(null);
	const [statusFilter, setStatusFilter] = useState<"all" | "active" | "succeeded" | "failed">(
		"all",
	);
	const [jobType, setJobType] = useState("");
	const [jobSearch, setJobSearch] = useState("");
	const debouncedJobSearch = useDebouncedValue(jobSearch.trim(), 220);
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);
	const [selectedJobId, setSelectedJobId] = useState("");

	const { data, isLoading } = useQuery({
		queryKey: ["jobs", statusFilter, jobType, debouncedJobSearch, pageSize, offset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(pageSize),
				offset: String(offset),
			});
			if (statusFilter !== "all") q.set("status", statusFilter);
			if (jobType) q.set("type", jobType);
			if (debouncedJobSearch) q.set("q", debouncedJobSearch);
			return api.get<Jobs>(`/jobs?${q.toString()}`);
		},
		refetchInterval: (q) => ((q.state.data?.summary?.active ?? 0) > 0 ? 4000 : 30000),
		placeholderData: (prev) => prev,
	});
	const obsQuery = useQuery({
		queryKey: ["observability-status"],
		queryFn: () => api.get<ObservabilityResponse>("/observability/status"),
		refetchInterval: tab === "fleet" ? 45000 : false,
		enabled: tab === "fleet",
	});
	const fleetQuery = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetResponse>("/fleet/status"),
		refetchInterval: tab === "fleet" ? 45000 : false,
		enabled: tab === "fleet",
	});
	const workerAction = useMutation({
		mutationFn: async ({ id, action }: { id: string; action: "drain" | "enable" | "disable" }) => {
			if (action === "disable") {
				return api.post<ResponseOf<"/scan-workers/{id}/disable", "post">>(
					`/scan-workers/${id}/disable`,
				);
			}
			return api.post<ResponseOf<"/scan-workers/{id}/drain", "post">>(
				`/scan-workers/${id}/${action}`,
			);
		},
		onSuccess: (_res, vars) => {
			setWorkerNotice({
				tone: "ok",
				message:
					vars.action === "disable"
						? "Worker disabled. It stops claiming scan work until re-enabled."
						: vars.action === "drain"
							? "Worker marked draining. It finishes active runs without claiming new work."
							: "Worker enabled for scan claiming.",
			});
			void qc.invalidateQueries({ queryKey: ["fleet-status"] });
			void qc.invalidateQueries({ queryKey: ["scan-workers"] });
			void qc.invalidateQueries({ queryKey: ["observability-status"] });
		},
		onError: (err) => {
			setWorkerNotice({
				tone: "err",
				message:
					err instanceof APIError ? err.message : "Could not update worker scheduling status.",
			});
		},
	});
	const cleanupQueue = useMutation({
		mutationFn: () =>
			api.post<CleanupQueueResponse>("/jobs/cleanup", { include_recent_completed: true }),
		onSuccess: (res) => {
			setCleanupNotice({
				tone: "ok",
				message: `Removed ${res.jobs_deleted} completed job(s), ${res.webhook_deliveries_deleted} ignored webhook delivery(ies), and ${res.automation_items_deleted} archived automation record(s).`,
			});
			setOffset(0);
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["deliveries"] });
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
		},
		onError: (err) => {
			setCleanupNotice({
				tone: "err",
				message:
					err instanceof APIError ? err.message : "Could not prune completed background jobs.",
			});
		},
	});

	if (isLoading && !data) return <PageLoading />;
	const jobs = data?.jobs ?? [];
	const summary = data?.summary;
	const total = data?.page.total ?? jobs.length;
	const totalAll = summary?.total ?? total;
	const queuedCount = summary?.queued ?? 0;
	const runningCount = summary?.running ?? 0;
	const failedCount = summary?.failed ?? 0;
	const succeededCount = summary?.succeeded ?? 0;
	const activeJobs = summary?.active ?? queuedCount + runningCount;
	const jobTypes = summary?.types ?? [];
	const anyFilter = statusFilter !== "all" || jobType !== "" || jobSearch.trim() !== "";
	const obs = obsQuery.data?.observability;
	const fleet = fleetQuery.data?.fleet;
	const TABS: { id: JobsTab; label: string; count?: number }[] = [
		{ id: "queue", label: "Queue & history", count: totalAll },
		{ id: "fleet", label: "Telemetry & fleet" },
	];
	return (
		<>
			<PageHeader
				title={
					failedCount > 0
						? `${failedCount} job${failedCount === 1 ? "" : "s"} failed. The rest are fine.`
						: activeJobs > 0
							? `${activeJobs} job${activeJobs === 1 ? "" : "s"} running now.`
							: "Everything is running."
				}
				desc={
					failedCount > 0
						? "Failed work is listed first below with its error. Retry it, or open the type filter to narrow the queue."
						: `${queuedCount.toLocaleString()} queued, ${runningCount.toLocaleString()} running, ${succeededCount.toLocaleString()} finished. Jobs below are the latest ${jobs.length}.`
				}
			/>
			<div className="pn-set">
				<nav className="pn-setnav" aria-label="Jobs sections">
					{TABS.map((x) => (
						<button
							key={x.id}
							type="button"
							aria-current={tab === x.id ? "page" : undefined}
							onClick={() => setSearchParams(x.id === "queue" ? {} : { tab: x.id })}
						>
							{x.label}
							{x.count !== undefined && <span className="pn-n">{x.count.toLocaleString()}</span>}
						</button>
					))}
				</nav>
				<div className="pn">
					{tab === "queue" && jobs.length > 0 && (
						<JobLanes
							jobs={jobs}
							queued={queuedCount}
							running={runningCount}
							failed={failedCount}
							succeeded={succeededCount}
							selectedId={selectedJobId}
							onSelect={setSelectedJobId}
						/>
					)}

					{tab === "fleet" && obs && (
						<Card
							title="Telemetry & runtime metrics"
							sub={`Service ${obs.service_name} · Instance ${obs.instance_id} · Prometheus /metrics`}
							testId="observability-card"
							actions={
								<div className="actions-row">
									<Tag tone={obs.is_scheduler_leader ? "ok" : "outline"}>
										{obs.is_scheduler_leader ? "Scheduler leader" : "Scheduler standby"}
									</Tag>
									<Tag
										tone={obs.otlp_enabled ? (obs.export_errors > 0 ? "warn" : "ok") : "outline"}
									>
										{obs.otlp_enabled ? "OTLP enabled" : "OTLP disabled"}
									</Tag>
								</div>
							}
						>
							<div className="pad grid-2">
								<KV
									rows={[
										["Replica instance", <code>{obs.instance_id}</code>],
										[
											"Region & job slots",
											`${obs.region || "unspecified"} · ${obs.job_concurrency} concurrent jobs`,
										],
										[
											"Scheduler leader",
											obs.scheduler_leader_holder ? (
												<code>{obs.scheduler_leader_holder}</code>
											) : (
												<span className="muted">unclaimed</span>
											),
										],
										["OTLP protocol", <code>{obs.otlp_protocol}</code>],
										[
											"OTLP endpoint",
											obs.otlp_endpoint ? (
												<code>{obs.otlp_endpoint}</code>
											) : (
												<span className="muted">not configured</span>
											),
										],
										["Sample ratio", `${Math.round(obs.sample_ratio * 100)}%`],
										["/metrics auth", <code>{obs.metrics_auth_mode}</code>],
										["Last OTLP export", <Time key="exp" value={obs.last_export_at} />],
									]}
								/>
								<KV
									rows={[
										[
											"Trace spans",
											`${obs.spans_recorded} recorded · ${obs.spans_exported} exported · ${obs.spans_dropped} dropped`,
										],
										[
											"OTLP export errors",
											obs.export_errors > 0 ? (
												<span className="errtext">
													{obs.export_errors}
													{obs.last_export_error ? ` (${obs.last_export_error})` : ""}
												</span>
											) : (
												"0"
											),
										],
										[
											"Artifact storage",
											obs.artifact_storage_backend ? (
												<>
													<code>{obs.artifact_storage_backend}</code>
													{obs.artifact_object_store_enabled && obs.artifact_object_store_bucket
														? ` (${obs.artifact_object_store_bucket})`
														: ""}
												</>
											) : (
												<span className="muted">unconfigured</span>
											),
										],
										[
											"Workers online",
											`${obs.scan_workers_online} scan · ${obs.update_workers_online} update · ${obs.agent_workers_online} agent`,
										],
										[
											"Active runtime",
											`${obs.scans_active} scans · ${obs.updates_active} updates · ${obs.agent_tasks_active} agents · ${obs.active_credential_grants} brokered grants`,
										],
										["Uptime", `${Math.floor(obs.uptime_seconds)}s`],
									]}
								/>
							</div>
						</Card>
					)}

					{tab === "fleet" && fleet && (
						<Card
							title="Worker fleet & pools"
							sub={`${fleet.pools.length} pool${fleet.pools.length === 1 ? "" : "s"} · ${fleet.workers.length} scan worker${fleet.workers.length === 1 ? "" : "s"}`}
							testId="fleet-status-card"
							actions={
								<Tag tone={fleet.scheduler_leader.is_current_replica ? "ok" : "outline"}>
									leader: {fleet.scheduler_leader.holder_id || "unclaimed"}
								</Tag>
							}
						>
							<div className="pad stack-sm">
								{workerNotice && <Notice tone={workerNotice.tone}>{workerNotice.message}</Notice>}
								<FleetCapacityMeter fleet={fleet} />
								{(fleet.update_workers ?? []).length > 0 && (
									<div className="section-label">Update workers</div>
								)}
								{(fleet.update_workers ?? []).length > 0 && (
									<Table<UpdateWorkerRow>
										rows={fleet.update_workers ?? []}
										rowKey={(w) => w.id}
										minWidth={560}
										columns={[
											{
												key: "name",
												label: "Update worker",
												primary: true,
												render: (w) => <span className="cell-main">{w.name}</span>,
											},
											{ key: "pool", label: "Pool", render: (w) => <code>{w.pool}</code> },
											{
												key: "region",
												label: "Region",
												render: (w) =>
													w.region ? <code>{w.region}</code> : <span className="muted">—</span>,
											},
											{
												key: "slots",
												label: "Concurrency",
												nowrap: true,
												render: (w) => <span className="num">{w.max_concurrency}</span>,
											},
											{
												key: "status",
												label: "Status",
												nowrap: true,
												render: (w) => <StatusTag status={w.status} />,
											},
											{
												key: "seen",
												label: "Seen",
												nowrap: true,
												render: (w) => <Time value={w.last_seen_at} />,
											},
										]}
									/>
								)}
								{(fleet.agent_workers ?? []).length > 0 && (
									<div className="section-label">Agent workers</div>
								)}
								{(fleet.agent_workers ?? []).length > 0 && (
									<Table<AgentWorkerRow>
										rows={fleet.agent_workers ?? []}
										rowKey={(w) => w.id}
										minWidth={560}
										columns={[
											{
												key: "name",
												label: "Agent worker",
												primary: true,
												render: (w) => <span className="cell-main">{w.name}</span>,
											},
											{ key: "pool", label: "Pool", render: (w) => <code>{w.pool}</code> },
											{
												key: "region",
												label: "Region",
												render: (w) =>
													w.region ? <code>{w.region}</code> : <span className="muted">—</span>,
											},
											{
												key: "slots",
												label: "Concurrency",
												nowrap: true,
												render: (w) => <span className="num">{w.max_concurrency}</span>,
											},
											{
												key: "status",
												label: "Status",
												nowrap: true,
												render: (w) => <StatusTag status={w.status} />,
											},
											{
												key: "seen",
												label: "Seen",
												nowrap: true,
												render: (w) => <Time value={w.last_seen_at} />,
											},
										]}
									/>
								)}
								{fleet.pools.length === 0 ? (
									<EmptyState
										title="No active worker pools"
										hint="Register a scan worker or queue a scan to observe pool slot capacity and queued demand."
									/>
								) : (
									<Table<PoolSummary>
										rows={fleet.pools}
										rowKey={(p) => p.pool}
										minWidth={560}
										columns={[
											{
												key: "pool",
												label: "Pool",
												primary: true,
												render: (p) => <code>{p.pool}</code>,
											},
											{
												key: "regions",
												label: "Regions",
												render: (p) =>
													p.regions.length > 0 ? (
														<code>{p.regions.join(", ")}</code>
													) : (
														<span className="muted">unspecified</span>
													),
											},
											{
												key: "workers",
												label: "Workers",
												nowrap: true,
												render: (p) => (
													<span className="num">
														{p.workers_online}/{p.workers_total} online
														{p.workers_draining > 0 ? ` · ${p.workers_draining} draining` : ""}
													</span>
												),
											},
											{
												key: "capacity",
												label: "Active / Capacity",
												nowrap: true,
												render: (p) => (
													<span className="num">
														{p.active_runs} / {p.total_capacity} slots
													</span>
												),
											},
											{
												key: "queued",
												label: "Queued",
												nowrap: true,
												render: (p) => <span className="num">{p.queued_scans}</span>,
											},
										]}
									/>
								)}
								{fleet.workers.length > 0 && <div className="section-label">Scan workers</div>}
								{fleet.workers.length > 0 && (
									<Table<FleetWorker>
										rows={fleet.workers}
										rowKey={(w) => w.id}
										minWidth={720}
										columns={[
											{
												key: "name",
												label: "Worker",
												primary: true,
												render: (w) => (
													<>
														<span className="cell-main">{w.name}</span>
														<div className="cell-sub mono">{shortSHA(w.id, 8)}</div>
													</>
												),
											},
											{
												key: "pool",
												label: "Pool",
												render: (w) => <code>{w.pool}</code>,
											},
											{
												key: "region",
												label: "Region",
												render: (w) =>
													w.region ? <code>{w.region}</code> : <span className="muted">—</span>,
											},
											{
												key: "slots",
												label: "Slots",
												nowrap: true,
												render: (w) => (
													<span className="num">
														{w.active_runs} / {w.max_concurrency}
													</span>
												),
											},
											{
												key: "status",
												label: "Status",
												nowrap: true,
												render: (w) => <StatusTag status={w.status} />,
											},
											{
												key: "seen",
												label: "Seen",
												nowrap: true,
												render: (w) => <Time value={w.last_seen_at} />,
											},
											...(isAdmin
												? [
														{
															key: "actions",
															label: "Actions",
															align: "right" as const,
															render: (w: FleetWorker) => (
																<div className="row-actions">
																	{w.status === "draining" || w.status === "disabled" ? (
																		<Button
																			size="sm"
																			data-testid={`enable-worker-${w.id}`}
																			disabled={workerAction.isPending}
																			onClick={() => {
																				if (!window.confirm(`Enable scan worker ${w.name}?`))
																					return;
																				workerAction.mutate({
																					id: w.id,
																					action: "enable",
																				});
																			}}
																		>
																			Enable
																		</Button>
																	) : (
																		<>
																			<Button
																				size="sm"
																				data-testid={`drain-worker-${w.id}`}
																				disabled={workerAction.isPending}
																				onClick={() => {
																					if (
																						!window.confirm(
																							`Drain scan worker ${w.name}? It finishes active runs without claiming new work.`,
																						)
																					)
																						return;
																					workerAction.mutate({
																						id: w.id,
																						action: "drain",
																					});
																				}}
																			>
																				Drain
																			</Button>
																			<Button
																				size="sm"
																				data-testid={`disable-worker-${w.id}`}
																				disabled={workerAction.isPending}
																				onClick={() => {
																					if (
																						!window.confirm(
																							`Disable scan worker ${w.name}? It stops claiming scan work until re-enabled.`,
																						)
																					)
																						return;
																					workerAction.mutate({
																						id: w.id,
																						action: "disable",
																					});
																				}}
																			>
																				Disable
																			</Button>
																		</>
																	)}
																</div>
															),
														},
													]
												: []),
										]}
									/>
								)}
							</div>
						</Card>
					)}

					{tab === "queue" && (
						<Card
							title="Latest jobs"
							sub={
								total === totalAll
									? `${totalAll.toLocaleString()} rows`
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
										<div className="tab-strip" role="group" aria-label="Filter jobs by status">
											{(
												[
													{ id: "all", label: "All", count: totalAll },
													{ id: "active", label: "Active", count: activeJobs },
													{ id: "succeeded", label: "Succeeded", count: succeededCount },
													{ id: "failed", label: "Failed", count: failedCount },
												] as const
											).map((opt) => (
												<button
													key={opt.id}
													type="button"
													className="tab-btn"
													aria-pressed={statusFilter === opt.id}
													onClick={() => {
														setOffset(0);
														setStatusFilter(opt.id);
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
											placeholder="Filter job type, ID, or error…"
											aria-label="Filter jobs"
											value={jobSearch}
											onChange={(e) => {
												setOffset(0);
												setJobSearch(e.target.value);
											}}
										/>
										{jobTypes.length > 0 && (
											<select
												className="input"
												aria-label="Filter jobs by type"
												value={jobType}
												onChange={(e) => {
													setOffset(0);
													setJobType(e.target.value);
												}}
											>
												<option value="">All job types</option>
												{jobTypes.map((t) => (
													<option key={t} value={t}>
														{t}
													</option>
												))}
											</select>
										)}
										{anyFilter && (
											<Button
												size="sm"
												variant="ghost"
												onClick={() => {
													setOffset(0);
													setStatusFilter("all");
													setJobType("");
													setJobSearch("");
												}}
											>
												Reset
											</Button>
										)}
										{isAdmin && (
											<Button
												size="sm"
												data-testid="jobs-cleanup-button"
												disabled={cleanupQueue.isPending || succeededCount === 0}
												onClick={() => cleanupQueue.mutate()}
											>
												{cleanupQueue.isPending ? "Cleaning…" : "Clean completed"}
											</Button>
										)}
									</div>
								</div>
							)}
							{cleanupNotice && (
								<div className="pad">
									<Notice tone={cleanupNotice.tone}>{cleanupNotice.message}</Notice>
								</div>
							)}
							{totalAll === 0 && !anyFilter ? (
								<EmptyState
									title="No jobs yet"
									hint="Repository synchronization, parsing and scan orchestration jobs appear here."
								/>
							) : jobs.length === 0 ? (
								<EmptyState title="No jobs match the current filter" />
							) : (
								<Table<Job>
									rows={jobs}
									rowKey={(j) => j.id}
									minWidth={0}
									columns={[
										{
											key: "type",
											label: "Type",
											primary: true,
											render: (j) => (
												<>
													<code>{j.type}</code>
													<div className="cell-sub mono">{shortSHA(j.id, 12)}</div>
												</>
											),
										},
										{
											key: "status",
											label: "Status",
											nowrap: true,
											render: (j) => <StatusTag status={j.status} />,
										},
										{
											key: "attempts",
											label: "Attempts",
											nowrap: true,
											render: (j) => (
												<span className="num">
													{j.attempts}/{j.max_attempts}
												</span>
											),
										},
										{
											key: "created",
											label: "Created",
											nowrap: true,
											render: (j) => <Time value={j.created_at} />,
										},
										{
											key: "finished",
											label: "Finished",
											nowrap: true,
											render: (j) => <Time value={j.completed_at} />,
										},
										{
											key: "error",
											label: "Error",
											render: (j) =>
												j.error ? (
													<span className="errtext">{j.error}</span>
												) : (
													<span className="muted">—</span>
												),
										},
									]}
								/>
							)}
						</Card>
					)}
				</div>
			</div>
		</>
	);
}

type JobLaneBlock = { job: Job; left: number; width: number };
type JobLaneRow = JobLaneBlock[];
type JobLane = { name: string; rows: JobLaneRow[] };

const MIN_LANE_BLOCK_PERCENT = 22;

function layoutLane(name: string, laneJobs: Job[], start: number, span: number): JobLane {
	const blocks = laneJobs
		.map((job) => {
			const startMs = Date.parse(job.started_at || job.created_at);
			const endMs = Date.parse(job.completed_at || job.updated_at);
			const safeStart = Number.isFinite(startMs) ? startMs : start;
			const safeEnd = Number.isFinite(endMs) ? Math.max(safeStart, endMs) : safeStart;
			let left = Math.max(0, Math.min(100, ((safeStart - start) / span) * 100));
			const naturalWidth = Math.min(100, ((safeEnd - start) / span) * 100) - left;
			const width = Math.min(100, Math.max(MIN_LANE_BLOCK_PERCENT, naturalWidth));
			left = Math.max(0, Math.min(left, 100 - width));
			return { job, left, width };
		})
		.sort((a, b) => a.left - b.left || a.job.id.localeCompare(b.job.id));
	const rows: JobLaneRow[] = [];
	for (const block of blocks) {
		const row = rows.find((candidate) => {
			const last = candidate[candidate.length - 1];
			return last !== undefined && last.left + last.width <= block.left + 0.01;
		});
		if (row) row.push(block);
		else rows.push([block]);
	}
	return { name, rows };
}

function laneFor(job: Job): string {
	const t = job.type.toLowerCase();
	if (t.includes("scan") || t.includes("inventory") || t.includes("parse")) return "Scan";
	if (t.includes("update") || t.includes("renovate")) return "Update";
	if (t.includes("agent")) return "Agent";
	return "Control";
}

function JobLanes({
	jobs,
	queued,
	running,
	failed,
	succeeded,
	selectedId,
	onSelect,
}: {
	jobs: Job[];
	queued: number;
	running: number;
	failed: number;
	succeeded: number;
	selectedId: string;
	onSelect: (id: string) => void;
}) {
	const lanesWrapRef = useRef<HTMLDivElement>(null);
	const windows = useMemo(() => {
		const ends = jobs.map((j) =>
			Date.parse(j.completed_at || j.updated_at || j.started_at || j.created_at),
		);
		const now = Math.max(Date.now(), ...ends.filter((n) => Number.isFinite(n)));
		const start = now - 60 * 60 * 1000;
		const span = Math.max(1, now - start);
		const lanes: JobLane[] = ["Control", "Scan", "Update", "Agent"]
			.map((name) =>
				layoutLane(
					name,
					jobs.filter((j) => laneFor(j) === name),
					start,
					span,
				),
			)
			.filter((lane) => lane.rows.length > 0);
		return { start, now, lanes };
	}, [jobs]);
	useEffect(() => {
		const el = lanesWrapRef.current;
		if (!el || el.scrollWidth <= el.clientWidth) return;
		el.scrollLeft = el.scrollWidth - el.clientWidth;
	}, [windows]);
	const selected =
		jobs.find((j) => j.id === selectedId) ?? jobs.find((j) => j.status === "failed") ?? jobs[0];
	if (!selected) return null;
	return (
		<div className="pn">
			<section className="pn-parcel">
				<p className="note pn-lanes-hint">
					Scroll the timeline horizontally for earlier times; the latest jobs are at the right.
				</p>
				<div className="pn-lanes-wrap" ref={lanesWrapRef}>
					<div className="pn-axis" aria-hidden="true">
						{["60 min ago", "45", "30", "15", "Now"].map((t) => (
							<span key={t}>{t}</span>
						))}
					</div>
					{windows.lanes.map((lane) => (
						<div
							className="pn-lane"
							key={lane.name}
							style={{ gridTemplateColumns: "82px minmax(560px, 1fr)" }}
						>
							<b>{lane.name}</b>
							<div className="pn-lane-track">
								{lane.rows.map((row, rowIndex) => (
									<div className="pn-lane-row" key={`${lane.name}-${rowIndex}`}>
										{row.map(({ job: j, left, width }) => {
											const isActive = j.status === "running" || j.status === "queued";
											const cls = j.status === "failed" ? "pn-bad" : isActive ? "pn-run" : "";
											return (
												<button
													key={j.id}
													type="button"
													className={cls}
													aria-pressed={j.id === selected.id}
													aria-label={`${j.type}: ${j.status}`}
													title={`${j.type} · ${j.status}`}
													style={{ left: `${left}%`, width: `${width}%` }}
													onClick={() => onSelect(j.id)}
												>
													<span>{j.type.replaceAll("_", " ")}</span>
												</button>
											);
										})}
									</div>
								))}
							</div>
						</div>
					))}
				</div>
			</section>
			<div className="pn-grid pn-split">
				<section
					className={`pn-parcel${selected.status === "failed" ? " pn-coral" : ""}`}
					aria-live="polite"
				>
					<h2 className="pn-mid">{selected.type.replaceAll("_", " ")}</h2>
					<p
						className={selected.status === "failed" ? "" : "pn-muted"}
						style={{ margin: "6px 0 14px" }}
					>
						{selected.error
							? selected.error
							: `Status ${selected.status} · attempt ${selected.attempts} of ${selected.max_attempts} · updated ${new Date(selected.updated_at).toLocaleString()}`}
					</p>
					<div className="pn-actions">
						<Button
							size="sm"
							variant={selected.status === "failed" ? "primary" : "default"}
							onClick={() => {
								navigator.clipboard?.writeText(selected.id).catch(() => {});
							}}
						>
							Copy job ID
						</Button>
					</div>
				</section>
				<section className="pn-parcel">
					<h2>Queue</h2>
					<dl className="pn-dl" style={{ marginTop: 8 }}>
						<div>
							<dt>Queued</dt>
							<dd className="pn-num">{queued.toLocaleString()}</dd>
						</div>
						<div>
							<dt>Running</dt>
							<dd className="pn-num">{running.toLocaleString()}</dd>
						</div>
						<div>
							<dt>Failed</dt>
							<dd className="pn-num">{failed.toLocaleString()}</dd>
						</div>
						<div>
							<dt>Finished</dt>
							<dd className="pn-num">{succeeded.toLocaleString()}</dd>
						</div>
					</dl>
				</section>
			</div>
		</div>
	);
}
