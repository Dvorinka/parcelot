import { Select } from "../controls";
import { GitPullRequest } from "lucide-react";
import { Link } from "react-router-dom";
import { shortSHA } from "../../lib/format";
import { Button, ButtonLink, Card, EmptyState, Table, Tag, Time } from "../ui";
import { updateStatusTone, type UpdateRequest } from "./model";
import type { UpdatesController } from "./controller";

export function UpdatesHistory({ controller }: { controller: UpdatesController }) {
	const {
		approveRequest,
		canAdmin,
		cancelRequest,
		inspectedRequestID,
		projectNames,
		rejectRequest,
		requests,
		setInspectedRequestID,
		setStatusFilter,
		statusFilter,
	} = controller;
	return (
		<>
			<Card
				title="Update requests"
				sub="Plan proposals, digest-pinned approvals, and PR apply outcomes"
				actions={
					<Select
						className="input"
						aria-label="Filter update requests by status"
						value={statusFilter}
						onChange={(event) => setStatusFilter(event.target.value)}
					>
						<option value="">All statuses</option>
						<option value="queued">queued</option>
						<option value="running">running</option>
						<option value="proposed">proposed</option>
						<option value="approved">approved</option>
						<option value="pr_opened">pr_opened</option>
						<option value="rejected">rejected</option>
						<option value="failed">failed</option>
						<option value="cancelled">cancelled</option>
					</Select>
				}
			>
				{requests.length === 0 ? (
					<EmptyState
						icon={<GitPullRequest size={20} strokeWidth={1.6} aria-hidden="true" />}
						title="No update requests yet"
						hint="Queue a dry-run update plan for an active repository or open a fix PR from Vulnerabilities."
						action={
							<ButtonLink to="/vulnerabilities" size="sm" variant="primary">
								Open Vulnerabilities
							</ButtonLink>
						}
					/>
				) : (
					<Table<UpdateRequest>
						rows={requests}
						rowKey={(r) => r.id}
						minWidth={0}
						columns={[
							{
								key: "project",
								label: "Repository",
								primary: true,
								render: (r) => (
									<>
										<Link className="link cell-main" to={`/projects/${r.project_id}`}>
											{projectNames.get(r.project_id) ?? shortSHA(r.project_id, 8)}
										</Link>
										<div className="cell-sub mono">
											commit {shortSHA(r.commit_sha, 10)} · {shortSHA(r.id, 8)}
										</div>
									</>
								),
							},
							{
								key: "state",
								label: "Phase & status",
								nowrap: true,
								render: (r) => (
									<div className="row-actions">
										<Tag tone="outline">{r.phase}</Tag>
										<Tag tone={updateStatusTone(r.status)} dot>
											{r.status.replaceAll("_", " ")}
										</Tag>
										<Tag tone="outline">group: {r.grouping ?? "none"}</Tag>
										<Tag tone={r.engine_name === "lockfile-regen" ? "ok" : "outline"}>
											{r.engine_name === "lockfile-regen" ? "MIT lockfile-regen" : "Renovate"}
										</Tag>
										{r.plan_diff && (r.status === "proposed" || r.status === "approved") && (
											<Tag tone="live">diff available</Tag>
										)}
										{r.incremental && <Tag tone="live">incremental</Tag>}
										{r.target_paths && r.target_paths.length > 0 && (
											<Tag tone="outline">paths: {r.target_paths.join(", ")}</Tag>
										)}
										{r.update_schedule_id && <Tag tone="live">scheduled</Tag>}
									</div>
								),
							},
							{
								key: "plan",
								label: "Plan & digest",
								render: (r) => {
									const candidates = r.plan_payload?.candidates ?? [];
									return (
										<div className="stack-xs">
											{candidates.length > 0 ? (
												candidates.slice(0, 3).map((c, idx) => (
													<div key={`${c.package_name}-${idx}`} className="cell-sub">
														<code>{c.package_name}</code> {c.from_version} →{" "}
														<code>{c.to_version}</code> <Tag tone="outline">{c.update_type}</Tag>
														{c.group_name && <Tag tone="outline">{c.group_name}</Tag>}
													</div>
												))
											) : (
												<span className="muted">
													{r.decision_note || r.cancellation_reason || "No candidates recorded"}
												</span>
											)}
											{candidates.length > 3 && (
												<div className="cell-sub muted">
													+{candidates.length - 3} more candidates
												</div>
											)}
											{r.plan_digest && (
												<div className="cell-sub mono" title={r.plan_digest}>
													digest {shortSHA(r.plan_digest, 12)}
												</div>
											)}
										</div>
									);
								},
							},
							{
								key: "pr",
								label: "Pull request",
								render: (r) =>
									r.pr_url ? (
										<>
											<a
												className="link cell-main"
												href={r.pr_url}
												target="_blank"
												rel="noreferrer"
											>
												{r.pr_number ? `PR #${r.pr_number}` : "Open PR"}
											</a>
											{r.pr_branch && <div className="cell-sub mono">{r.pr_branch}</div>}
										</>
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
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (r) => (
									<div className="row-actions">
										<Button
											size="sm"
											onClick={() =>
												setInspectedRequestID(inspectedRequestID === r.id ? null : r.id)
											}
										>
											{inspectedRequestID === r.id ? "Hide runs" : "Runs"}
										</Button>
										{canAdmin && r.status === "proposed" && r.plan_digest && (
											<>
												<Button
													size="sm"
													variant="primary"
													disabled={approveRequest.isPending}
													onClick={() =>
														approveRequest.mutate({ id: r.id, planDigest: r.plan_digest })
													}
												>
													Approve apply
												</Button>
												<Button
													size="sm"
													variant="danger"
													disabled={rejectRequest.isPending}
													onClick={() => rejectRequest.mutate(r.id)}
												>
													Reject
												</Button>
											</>
										)}
										{canAdmin &&
											(r.status === "queued" ||
												r.status === "running" ||
												r.status === "approved") && (
												<Button
													size="sm"
													disabled={cancelRequest.isPending}
													onClick={() => cancelRequest.mutate(r.id)}
												>
													Cancel
												</Button>
											)}
									</div>
								),
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
