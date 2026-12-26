import { Card, KV, StatusTag, Table, Tag, Time } from "../ui";
import { ecosystemLabel } from "../telemetry";
import type { OSVMirror, Source } from "./model";
import { SourceCard } from "./source-card";

export type MirrorsTabProps = {
	osvMirror?: OSVMirror;
	osvLoading: boolean;
	osvError: boolean;
	allSources: Source[];
	canManage: boolean;
	syncPending: boolean;
	onSync: (key: string) => void;
	onBrowseFeed: (
		key: string,
		defaultKind: "advisories" | "all" | "kev" | "malware" | "scores",
	) => void;
};

export function MirrorsTab({
	osvMirror,
	osvLoading,
	osvError,
	allSources,
	canManage,
	syncPending,
	onSync,
	onBrowseFeed,
}: MirrorsTabProps) {
	void osvLoading;
	void osvError;
	return (
		<>
			{osvMirror && (
				<Card
					title="Local OSV Mirror"
					sub="Customer-local OSV index — records stay on this instance"
					testId="osv-mirror-card"
					actions={
						<Tag tone={osvMirror.enabled ? "ok" : "outline"}>
							{osvMirror.enabled ? "enabled" : "disabled"}
						</Tag>
					}
				>
					<div className="pad stack-sm">
						<KV
							rows={[
								["Export source", <code key="src">{osvMirror.source || "—"}</code>],
								[
									"Sync interval",
									`${Math.round(osvMirror.interval_seconds / 3600)}h (${osvMirror.interval_seconds.toLocaleString()}s) · full refresh ${Math.round(osvMirror.full_refresh_seconds / 86400)}d`,
								],
							]}
						/>
						{osvMirror.ecosystems.length === 0 ? (
							<p className="note">No OSV ecosystems mirrored yet.</p>
						) : (
							<Table<OSVMirror["ecosystems"][number]>
								rows={osvMirror.ecosystems}
								rowKey={(r) => r.ecosystem}
								minWidth={0}
								columns={[
									{
										key: "eco",
										label: "Ecosystem",
										primary: true,
										render: (r) => (
											<>
												<span className="cell-main">{ecosystemLabel(r.ecosystem)}</span>
												<div className="cell-sub">
													<code>{r.ecosystem}</code>
													{!r.configured ? " · not currently configured" : ""}
												</div>
											</>
										),
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (r) => (
											<StatusTag
												status={
													r.status === "ready"
														? "succeeded"
														: r.status === "running"
															? "running"
															: r.status === "failed"
																? "failed"
																: "pending"
												}
												label={r.status}
											/>
										),
									},
									{
										key: "records",
										label: "Records",
										nowrap: true,
										render: (r) => <span className="num">{r.record_count.toLocaleString()}</span>,
									},
									{
										key: "skipped",
										label: "Skipped",
										nowrap: true,
										render: (r) => <span className="num">{r.skipped_count.toLocaleString()}</span>,
									},
									{
										key: "cursor",
										label: "Cursor / last sync",
										render: (r) => (
											<>
												<div>
													cursor <Time value={r.cursor_modified} />
												</div>
												<div className="cell-sub">
													synced <Time value={r.last_synced_at} />
													{r.bootstrapped_at ? ` · bootstrapped ` : ""}
													{r.bootstrapped_at && <Time value={r.bootstrapped_at} />}
												</div>
												{r.last_error && (
													<div className="cell-sub wrap errtext">{r.last_error}</div>
												)}
											</>
										),
									},
								]}
							/>
						)}
					</div>
				</Card>
			)}
			<div className="grid-2" data-testid="intelligence-sources-grid">
				{allSources.map((source) => (
					<SourceCard
						key={source.key}
						source={source}
						canSync={canManage}
						pending={syncPending}
						onSync={(key) => onSync(key)}
						onBrowseFeed={(key, defaultKind) => onBrowseFeed(key, defaultKind)}
					/>
				))}
			</div>
		</>
	);
}
