import { Select } from "../controls";
import { Wrench } from "lucide-react";
import { apiErrorMessage } from "../../lib/api";
import { shortSHA } from "../../lib/format";
import { Button, Card, CopyButton, EmptyState, Notice, StatusTag, Table, Tag, Time } from "../ui";
import { workerPhases, type UpdateWorker, type CredentialGrant } from "./model";
import type { UpdatesController } from "./controller";

export function UpdatesWorkers({ controller }: { controller: UpdatesController }) {
	const {
		canAdmin,
		createWorker,
		credentialGrants,
		disableWorker,
		grantsQuery,
		issuedWorkerToken,
		setWorkerName,
		setWorkerScope,
		workerName,
		workerScope,
		workers,
	} = controller;
	return (
		<>
			<Card
				title="Isolated update workers"
				sub="External Renovate worker registrations authenticating via parcelot_updateworker_* bearer tokens"
				foot="Plan phases run credential-free; apply phases require exact plan_digest approval with automerge disabled."
			>
				{canAdmin && (
					<div className="pad stack-sm">
						<form
							className="inline-controls"
							onSubmit={(event) => {
								event.preventDefault();
								if (workerName.trim()) createWorker.mutate();
							}}
						>
							<input
								className="input w-64 max-w-full"
								type="text"
								value={workerName}
								onChange={(event) => setWorkerName(event.target.value)}
								placeholder="renovate-isolated-01"
								aria-label="Update worker name"
							/>
							<Select
								className="input"
								aria-label="Worker phase capabilities"
								value={workerScope}
								onChange={(event) => setWorkerScope(event.target.value as "plan" | "plan,apply")}
							>
								<option value="plan">plan only (no PR write)</option>
								<option value="plan,apply">plan + approved apply</option>
							</Select>
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={workerName.trim().length < 2 || createWorker.isPending}
							>
								<Wrench size={13} strokeWidth={1.8} aria-hidden="true" />
								{createWorker.isPending ? "Registering…" : "Register worker"}
							</Button>
						</form>
						{issuedWorkerToken && (
							<div className="secret">
								<div className="secret-row">
									<span>Worker token (shown once, store in external worker environment):</span>
									<CopyButton value={issuedWorkerToken} label="Copy token" />
								</div>
								<code data-testid="update-worker-token">{issuedWorkerToken}</code>
							</div>
						)}
					</div>
				)}

				{workers.length === 0 ? (
					<EmptyState
						title="No update workers registered"
						hint="Register an isolated worker above to let external Renovate containers claim dry-run plans."
					/>
				) : (
					<Table<UpdateWorker>
						rows={workers}
						rowKey={(w) => w.id}
						minWidth={0}
						columns={[
							{
								key: "name",
								label: "Worker",
								primary: true,
								render: (w) => (
									<>
										<div className="cell-main">{w.name}</div>
										<div className="cell-sub mono">{w.token_prefix}…</div>
									</>
								),
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (w) => <StatusTag status={w.status} />,
							},
							{
								key: "phases",
								label: "Phases",
								render: (w) => (
									<div className="row-actions">
										{workerPhases(w.capabilities).map((p) => (
											<Tag key={p} tone="outline">
												{p}
											</Tag>
										))}
									</div>
								),
							},
							{
								key: "seen",
								label: "Last heartbeat",
								nowrap: true,
								render: (w) => <Time value={w.last_seen_at} />,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (w) =>
									canAdmin && w.status !== "disabled" ? (
										<Button
											size="sm"
											variant="danger"
											disabled={disableWorker.isPending}
											onClick={() => disableWorker.mutate(w.id)}
										>
											Disable
										</Button>
									) : null,
							},
						]}
					/>
				)}
			</Card>

			<Card
				title="Brokered credential grants"
				sub="Secret-free audit log of per-attempt short-lived repository tokens (revoked automatically on completion, cancel, or expiry)"
				testId="credential-grants-card"
			>
				{grantsQuery.error ? (
					<div className="pad">
						<Notice tone="err">{apiErrorMessage(grantsQuery.error)}</Notice>
					</div>
				) : credentialGrants.length === 0 ? (
					<EmptyState
						title="No brokered credential grants yet"
						hint="Ephemeral GitHub installation tokens minted for approved apply runs or brokered scans appear here without token material."
					/>
				) : (
					<Table<CredentialGrant>
						rows={credentialGrants}
						rowKey={(g) => g.id}
						minWidth={0}
						columns={[
							{
								key: "repo",
								label: "Repository",
								primary: true,
								render: (g) => (
									<>
										<div className="cell-main">{g.repository}</div>
										<div className="cell-sub mono">
											{g.provider} · run {shortSHA(g.run_id, 8)}
										</div>
									</>
								),
							},
							{
								key: "mode",
								label: "Worker & mode",
								nowrap: true,
								render: (g) => (
									<div className="row-actions">
										<Tag tone="outline">{g.worker_kind}</Tag>
										<Tag tone="outline">{g.credential_mode}</Tag>
									</div>
								),
							},
							{
								key: "permissions",
								label: "Scoped permissions",
								render: (g) => (
									<div className="row-actions">
										{Object.entries(g.permissions).map(([scope, level]) => (
											<Tag key={scope} tone="outline">
												{scope}: {level}
											</Tag>
										))}
									</div>
								),
							},
							{
								key: "state",
								label: "Status",
								nowrap: true,
								render: (g) => (
									<Tag tone={g.revoked_at ? "outline" : "live"} dot>
										{g.revoked_at ? g.revoke_reason || "revoked" : "active"}
									</Tag>
								),
							},
							{
								key: "expires",
								label: "Expires",
								nowrap: true,
								render: (g) => <Time value={g.expires_at} />,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
