import { apiErrorMessage } from "../../lib/api";
import { shortSHA } from "../../lib/format";
import { ConfidenceFacts } from "../confidence-facts";
import { stateWords } from "../parcel";
import {
	Button,
	ButtonLink,
	Card,
	Disclosure,
	EmptyState,
	Notice,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../ui";
import { candidateRisk, updateStatusTone, type UpdateRequest } from "./model";
import type { UpdatesController } from "./controller";

export function UpdatesInbox({ controller }: { controller: UpdatesController }) {
	const {
		approveRequest,
		canAdmin,
		decided,
		detailQuery,
		inspectedRequest,
		inspectedRequestID,
		projectNames,
		proposed,
		rejectRequest,
		setInspectedRequestID,
	} = controller;
	return (
		<>
			{proposed.length === 0 ? (
				<section className="pn-parcel">
					<EmptyState
						title="All clear"
						hint="Every planned update has been decided. Plan an update from any fix and it will appear here."
						action={
							<ButtonLink to="/vulnerabilities" size="sm" variant="primary">
								Find more fixes
							</ButtonLink>
						}
					/>
				</section>
			) : (
				<div className="pn">
					{proposed.map((r, i) => {
						const candidates = r.plan_payload?.candidates ?? [];
						const diffLines = (r.plan_diff || "").split("\n").filter(Boolean).slice(0, 8);
						const repo = projectNames.get(r.project_id) ?? shortSHA(r.project_id, 8);
						const first = candidates[0];
						const title =
							candidates.length === 1 && first
								? `${first.package_name} ${first.from_version} to ${first.to_version}`
								: `${candidates.length || "A"} update${candidates.length === 1 ? "" : "s"} ready`;
						const risk =
							candidates.length === 1 && first
								? candidateRisk(first)
								: candidates.length > 1
									? `${candidates.length} packages in this group.`
									: "";
						return (
							<section key={r.id} className="pn-parcel" data-testid={`inbox-update-${r.id}`}>
								<div
									style={{
										display: "flex",
										flexWrap: "wrap",
										gap: 14,
										justifyContent: "space-between",
										alignItems: "flex-start",
									}}
								>
									<div style={{ flex: "1 1 300px" }}>
										<h2 className="pn-mid">{title}</h2>
										<p className="pn-muted" style={{ marginTop: 4 }}>
											{repo} ·{" "}
											{r.engine_name === "lockfile-regen" ? "MIT lockfile-regen" : "Renovate"} ·
											commit <code>{shortSHA(r.commit_sha, 8)}</code>
											{risk ? ` · ${risk}` : ""}
											{candidates.length > 1
												? ` · ${candidates
														.slice(0, 4)
														.map((c) => c.package_name)
														.join(
															", ",
														)}${candidates.length > 4 ? ` +${candidates.length - 4}` : ""}`
												: ""}
										</p>
									</div>
									<div className="pn-actions">
										<Button
											size="sm"
											variant="ghost"
											onClick={() =>
												setInspectedRequestID(inspectedRequestID === r.id ? null : r.id)
											}
										>
											Runs
										</Button>
										{canAdmin && (
											<>
												<Button
													disabled={rejectRequest.isPending || approveRequest.isPending}
													onClick={() => rejectRequest.mutate(r.id)}
												>
													Reject
												</Button>
												<Button
													variant="primary"
													className={i === 0 ? "btn-next" : ""}
													disabled={approveRequest.isPending || !r.plan_digest}
													onClick={() =>
														approveRequest.mutate({ id: r.id, planDigest: r.plan_digest })
													}
												>
													Approve
												</Button>
											</>
										)}
									</div>
								</div>
								{diffLines.length > 0 ? (
									<div className="pn-diff">
										{diffLines.map((line, idx) => (
											<div
												key={idx}
												className={
													line.startsWith("+")
														? "pn-add"
														: line.startsWith("-")
															? "pn-del"
															: undefined
												}
											>
												{line}
											</div>
										))}
									</div>
								) : candidates.length > 0 ? (
									<div className="pn-diff">
										{candidates.slice(0, 5).map((c, idx) => (
											<div key={idx}>
												<div className="pn-muted">{c.source_path}</div>
												<div className="pn-del">
													- {c.package_name} {c.from_version}
												</div>
												<div className="pn-add">
													+ {c.package_name} {c.to_version}
												</div>
											</div>
										))}
									</div>
								) : null}
								{candidates.length > 0 && (
									<div className="stack-xs" data-testid={`inbox-update-facts-${r.id}`}>
										{candidates.slice(0, 3).map((c, idx) => (
											<div key={idx}>
												<code className="mono text-[11.5px]">
													{c.package_name} {c.from_version} to {c.to_version}
												</code>
												<ConfidenceFacts
													ecosystem={c.ecosystem}
													packageName={c.package_name}
													fromVersion={c.from_version}
													toVersion={c.to_version}
													excludeProjectID={r.project_id}
												/>
											</div>
										))}
									</div>
								)}
							</section>
						);
					})}
				</div>
			)}

			{inspectedRequestID && (
				<Card
					title={`Update run attempts · ${shortSHA(inspectedRequestID, 8)}`}
					sub="Leased worker execution history (tokens and credentials omitted)"
					actions={
						<Button size="sm" onClick={() => setInspectedRequestID(null)}>
							Close
						</Button>
					}
				>
					{inspectedRequest && (
						<div className="pad stack-sm" data-testid="update-request-evidence">
							<div className="row-actions">
								<Tag tone="outline">grouping: {inspectedRequest.grouping ?? "none"}</Tag>
								{inspectedRequest.incremental && <Tag tone="live">incremental</Tag>}
								{inspectedRequest.target_paths && inspectedRequest.target_paths.length > 0 && (
									<Tag tone="outline">target_paths: {inspectedRequest.target_paths.join(", ")}</Tag>
								)}
								{inspectedRequest.update_schedule_id && (
									<Tag tone="live">schedule {shortSHA(inspectedRequest.update_schedule_id, 8)}</Tag>
								)}
								{typeof inspectedRequest.engine.version === "string" && (
									<Tag tone="outline">renovate {inspectedRequest.engine.version}</Tag>
								)}
								{inspectedRequest.approved_plan_digest && (
									<Tag tone="ok">
										approved {shortSHA(inspectedRequest.approved_plan_digest, 12)}
									</Tag>
								)}
							</div>
							<Tag tone={inspectedRequest.engine_name === "lockfile-regen" ? "ok" : "outline"}>
								{inspectedRequest.engine_name === "lockfile-regen"
									? "MIT lockfile-regen"
									: "Renovate"}
							</Tag>
							{inspectedRequest.plan_diff &&
								(inspectedRequest.status === "proposed" ||
									inspectedRequest.status === "approved") && (
									<Disclosure title="Proposed changes — unified diff">
										<pre className="pre">{inspectedRequest.plan_diff}</pre>
									</Disclosure>
								)}
							<pre className="mono text-[11.5px] overflow-x-auto max-w-full rounded border border-[var(--line)] bg-[var(--surface-2)] p-2">
								{JSON.stringify(inspectedRequest.policy, null, 2)}
							</pre>
						</div>
					)}
					{detailQuery.isLoading ? (
						<p className="pad note">Loading update runs…</p>
					) : detailQuery.error ? (
						<Notice tone="err">{apiErrorMessage(detailQuery.error)}</Notice>
					) : (detailQuery.data?.runs.length ?? 0) === 0 ? (
						<EmptyState
							title="No worker attempts claimed yet"
							hint="An external isolated update worker claims queued plan or approved apply runs."
						/>
					) : (
						<Table
							rows={detailQuery.data?.runs ?? []}
							rowKey={(run) => run.id}
							minWidth={0}
							columns={[
								{
									key: "phase",
									label: "Attempt",
									primary: true,
									render: (run) => (
										<div className="row-actions">
											<Tag tone="outline">{run.phase}</Tag>
											<span>#{run.attempt}</span>
										</div>
									),
								},
								{
									key: "status",
									label: "Status",
									nowrap: true,
									render: (run) => <StatusTag status={run.status} />,
								},
								{
									key: "worker",
									label: "Worker",
									render: (run) => <code className="mono">{shortSHA(run.worker_id, 8)}</code>,
								},
								{
									key: "started",
									label: "Started",
									nowrap: true,
									render: (run) => <Time value={run.started_at} />,
								},
								{
									key: "detail",
									label: "Errors / cancellation",
									render: (run) =>
										run.errors.length > 0 ? (
											<span className="muted">{run.errors.map((e) => e.message).join("; ")}</span>
										) : run.cancellation_reason ? (
											<span className="muted">{run.cancellation_reason}</span>
										) : (
											<span className="muted">—</span>
										),
								},
							]}
						/>
					)}
				</Card>
			)}

			{decided.length > 0 && (
				<Card title="Decided" sub="Approved, rejected, and opened pull requests">
					<Table<UpdateRequest>
						rows={decided}
						rowKey={(r) => r.id}
						minWidth={0}
						columns={[
							{
								key: "package",
								label: "Update",
								primary: true,
								render: (r) => {
									const candidates = r.plan_payload?.candidates ?? [];
									const first = candidates[0];
									return (
										<>
											<div className="cell-main">
												{first
													? `${first.package_name} ${first.from_version} → ${first.to_version}`
													: `${candidates.length} updates`}
											</div>
											<div className="cell-sub">
												{projectNames.get(r.project_id) ?? shortSHA(r.project_id, 8)}
											</div>
										</>
									);
								},
							},
							{
								key: "state",
								label: "Decision",
								nowrap: true,
								render: (r) => (
									<Tag tone={updateStatusTone(r.status)} dot>
										{stateWords(r.status)}
									</Tag>
								),
							},
							{
								key: "pr",
								label: "Pull request",
								render: (r) =>
									r.pr_url ? (
										<a className="link" href={r.pr_url} target="_blank" rel="noreferrer">
											{r.pr_number ? `PR #${r.pr_number}` : "Open PR"}
										</a>
									) : (
										<span className="muted">—</span>
									),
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
	);
}
