import { ProjectDraft } from "../ai-draft";
import { confirmDialog } from "../controls";
import { APIError } from "../../lib/api";
import { Link } from "react-router-dom";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { compactVersion, shortSHA } from "../../lib/format";
import { ecosystemLabel } from "../telemetry";
import {
	Button,
	Card,
	Disclosure,
	EmptyState,
	Input,
	Notice,
	PageLoading,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../ui";
import { DependencyDiffPanel } from "../dependency-diff";
import { Severity } from "../findings";
import { Knight } from "../brand";
import type { PackageGroup } from "../board";
import type { SupplyChainSignal } from "./model";
import type { ProjectDetailView } from "./view";

export function ProjectFixesTab({ view }: { view: ProjectDetailView }) {
	const {
		canAdmin,
		gateError,
		gatePrNumber,
		gateResult,
		includeScorecard,
		na,
		policyEval,
		project,
		projectGroups,
		projectID,
		publishGate,
		refreshSignals,
		setGateError,
		setGatePrNumber,
		setGateResult,
		setIncludeScorecard,
		setSignalFeedback,
		signalFeedback,
		signalsQuery,
		snapshot,
	} = view;
	return (
		<>
			{canAdmin && projectGroups.length > 0 && (
				<ProjectDraft key={projectID} projectId={projectID} projectName={project.repo_full_name} />
			)}
			{projectGroups.length > 0 ? (
				<section className="pn-parcel pn-flush" style={{ marginTop: 10 }}>
					<Table<PackageGroup>
						testId="project-fixes"
						rows={projectGroups}
						rowKey={(g) => g.key}
						minWidth={0}
						columns={[
							{
								key: "pkg",
								label: "Package",
								primary: true,
								render: (g) => (
									<>
										<div className="cell-main">
											<Link
												className="link"
												to={`/vulnerabilities?project=${encodeURIComponent(projectID)}&q=${encodeURIComponent(g.package_name)}`}
											>
												{g.package_name}
											</Link>
										</div>
										<div className="cell-sub mono">
											{ecosystemLabel(g.ecosystem)} · {g.source_path}
										</div>
									</>
								),
							},
							{
								key: "version",
								label: "Version",
								nowrap: true,
								render: (g) => (
									<>
										<code>{compactVersion(g.package_version)}</code>
										{g.suggested_version && (
											<div className="cell-sub mono">→ {compactVersion(g.suggested_version)}</div>
										)}
									</>
								),
							},
							{
								key: "worst",
								label: "Worst",
								nowrap: true,
								render: (g) => (
									<Severity
										value={g.effective_severity || g.max_severity}
										baseSeverity={g.max_severity}
									/>
								),
							},
							{
								key: "advisories",
								label: "Advisories",
								nowrap: true,
								render: (g) => (
									<span className="pn-num">
										{g.finding_count}
										<span className="pn-muted"> · {g.fixable_count} fixable</span>
									</span>
								),
							},
							{
								key: "action",
								label: "Action",
								hideLabel: true,
								nowrap: true,
								render: (g) =>
									g.suggested_version ? (
										<Link
											className="pn-link"
											to={`/vulnerabilities?project=${encodeURIComponent(projectID)}&q=${encodeURIComponent(g.package_name)}`}
										>
											Review fix
										</Link>
									) : (
										<span className="pn-muted">No fix yet</span>
									),
							},
						]}
					/>
				</section>
			) : (
				<section className="pn-parcel" style={{ marginTop: 10 }}>
					<EmptyState
						icon={<Knight size={110} calm />}
						title="Nothing to fix"
						hint={
							snapshot
								? `All ${(snapshot.lockfile_count + snapshot.manifest_count).toLocaleString()} dependency files were checked and none has a known advisory.`
								: "No packages with known advisories were found in this repository."
						}
					/>
				</section>
			)}

			{policyEval && (
				<Card
					title="Org Policy verdict"
					sub={`Policy revision ${policyEval.policy_revision} · evaluated ${new Date(policyEval.evaluated_at).toLocaleString()}`}
					actions={<StatusTag status={policyEval.verdict} label={policyEval.verdict} />}
					className="mt-4"
				>
					<div className="pad stack-sm">
						<div className="figures">
							<div
								className="figure"
								data-tone={
									policyEval.verdict === "fail"
										? "err"
										: policyEval.verdict === "pass"
											? "ok"
											: undefined
								}
							>
								<span>Verdict</span>
								<strong className="figure-text">{policyEval.verdict}</strong>
							</div>
							<div className="figure">
								<span>Violations</span>
								<strong>{policyEval.violation_count}</strong>
							</div>
							<div className="figure">
								<span>Warnings</span>
								<strong>{policyEval.warning_count}</strong>
							</div>
							<div className="figure">
								<span>Revision</span>
								<strong>{policyEval.policy_revision}</strong>
							</div>
						</div>
						{policyEval.commit_sha && (
							<p className="note">
								Commit <code>{shortSHA(policyEval.commit_sha)}</code>{" "}
								<a className="link" href={`/gates/${policyEval.id}`}>
									Open gate page
								</a>
							</p>
						)}
						{(policyEval.pr_number ?? 0) > 0 && (
							<p className="note">
								Pull request{" "}
								{policyEval.pr_url ? (
									<a className="link" href={policyEval.pr_url} target="_blank" rel="noreferrer">
										#{policyEval.pr_number}
									</a>
								) : (
									<>#{policyEval.pr_number}</>
								)}
								{policyEval.pr_title ? ` — ${policyEval.pr_title}` : ""}
							</p>
						)}
						{canAdmin && (
							<div className="schedule-box" data-testid="publish-gate-control">
								<div className="section-label">Publish gate</div>
								<div className="schedule-actions">
									<Input
										type="number"
										min={1}
										className="input w-36"
										aria-label="Pull request number (optional)"
										placeholder="PR # (optional)"
										value={gatePrNumber}
										disabled={publishGate.isPending}
										onChange={(e) => setGatePrNumber(e.target.value)}
									/>
									<Button
										size="sm"
										data-testid="publish-gate-button"
										disabled={publishGate.isPending}
										onClick={async () => {
											if (
												!(await confirmDialog({
													title: "Publish policy verdict",
													message: `Publish the policy verdict for ${project.repo_full_name} as a check on the forge?`,
													confirmLabel: "Publish verdict",
													tone: "primary",
												}))
											)
												return;
											setGateResult(null);
											setGateError(null);
											publishGate.mutate();
										}}
									>
										{publishGate.isPending ? "Publishing…" : "Publish gate"}
									</Button>
								</div>
								{gateError && <Notice tone="err">{gateError}</Notice>}
								{gateResult && (
									<Notice tone="ok">
										Gate published: verdict <b>{gateResult.verdict}</b> ({gateResult.conclusion})
										{gateResult.check_run_url && (
											<>
												{" · "}
												<a
													className="link"
													href={gateResult.check_run_url}
													target="_blank"
													rel="noreferrer"
												>
													open check run
												</a>
											</>
										)}
										{gateResult.evaluation_id && (
											<>
												{" · "}
												<a className="link" href={`/gates/${gateResult.evaluation_id}`}>
													open gate page
												</a>
											</>
										)}
										{gateResult.comment_error &&
											` · PR comment failed: ${gateResult.comment_error}`}
									</Notice>
								)}
							</div>
						)}
						{policyEval.violations.length > 0 && (
							<details className="surface-well disclosure">
								<summary className="disclosure-summary disclosure-head">
									<span className="disclosure-title">
										Violations &amp; warnings ({policyEval.violations.length})
									</span>
									<span className="disclosure-chev" aria-hidden="true">
										▾
									</span>
								</summary>
								<div className="disclosure-body">
									{policyEval.violations.map((v, i) => {
										const rec = v as Record<string, unknown>;
										const text =
											(rec.message as string) ||
											(rec.detail as string) ||
											(rec.rule as string) ||
											(rec.code as string) ||
											JSON.stringify(v);
										return (
											<div className="policy-violation" key={i}>
												<span className="mono">
													{String(rec.kind ?? rec.type ?? rec.severity ?? "violation")}
												</span>{" "}
												{text.length > 300 ? `${text.slice(0, 297)}…` : text}
											</div>
										);
									})}
								</div>
							</details>
						)}
					</div>
				</Card>
			)}

			<DependencyDiffPanel projectId={projectID} />

			<Card
				title="Supply-chain signals"
				sub={
					signalsQuery.data?.summary.latest_observed_at
						? `Observed ${new Date(signalsQuery.data.summary.latest_observed_at).toLocaleString()}`
						: "Runtime EOL, lifecycle install scripts, typosquat suspects, and opt-in OpenSSF Scorecard"
				}
				actions={
					canAdmin && (
						<div className="row-actions">
							<label className="check">
								<input
									type="checkbox"
									checked={includeScorecard}
									onChange={(e) => setIncludeScorecard(e.target.checked)}
								/>
								Include OpenSSF Scorecard
							</label>
							<Button
								size="sm"
								disabled={refreshSignals.isPending}
								onClick={() => {
									setSignalFeedback(null);
									refreshSignals.mutate();
								}}
							>
								<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
								{refreshSignals.isPending ? "Refreshing…" : "Refresh signals"}
							</Button>
						</div>
					)
				}
				className="mt-4"
			>
				<div className="pad stack-sm">
					{refreshSignals.isError && (
						<Notice tone="err">
							{refreshSignals.error instanceof APIError
								? refreshSignals.error.message
								: "Could not refresh supply-chain signals."}
						</Notice>
					)}
					{signalFeedback && <Notice tone="ok">{signalFeedback}</Notice>}
					{signalsQuery.isError ? (
						<Notice tone="err">Could not load supply-chain signals.</Notice>
					) : signalsQuery.isLoading && !signalsQuery.data ? (
						<PageLoading />
					) : (
						(() => {
							const summary = signalsQuery.data?.summary;
							const signals = signalsQuery.data?.signals ?? [];
							const scorecardVal =
								summary?.scorecard_score !== undefined
									? summary.scorecard_score.toFixed(1)
									: (summary?.scorecard ?? 0);
							return (
								<>
									<div className="figures">
										<div
											className="figure"
											data-tone={(summary?.eol_runtime ?? 0) > 0 ? "warn" : undefined}
										>
											<span>EOL runtimes</span>
											<strong>{(summary?.eol_runtime ?? 0).toLocaleString()}</strong>
										</div>
										<div
											className="figure"
											data-tone={(summary?.install_script ?? 0) > 0 ? "warn" : undefined}
										>
											<span>Install scripts</span>
											<strong>{(summary?.install_script ?? 0).toLocaleString()}</strong>
										</div>
										<div
											className="figure"
											data-tone={(summary?.typosquat_suspect ?? 0) > 0 ? "err" : undefined}
										>
											<span>Typosquat suspects</span>
											<strong>{(summary?.typosquat_suspect ?? 0).toLocaleString()}</strong>
										</div>
										<div className="figure">
											<span>OpenSSF Scorecard</span>
											<strong>{scorecardVal}</strong>
										</div>
									</div>
									{signals.length === 0 ? (
										<EmptyState
											icon={<ShieldCheck size={18} strokeWidth={1.6} />}
											title="No supply-chain signals recorded yet"
											hint="Run Refresh signals to check runtime EOL status, npm/PyPI lifecycle scripts, typosquat suspects, or opt-in OpenSSF Scorecard."
										/>
									) : (
										<Table<SupplyChainSignal>
											rows={signals}
											rowKey={(s) => s.id}
											columns={[
												{
													key: "kind",
													label: "Signal",
													render: (s) => (
														<div className="row-actions">
															<Tag tone="outline">{s.signal_kind.replaceAll("_", " ")}</Tag>
															<Tag
																tone={
																	s.severity === "critical" || s.severity === "high"
																		? "err"
																		: s.severity === "medium" || s.severity === "low"
																			? "warn"
																			: "outline"
																}
															>
																{s.severity}
															</Tag>
														</div>
													),
												},
												{
													key: "title",
													label: "Detail",
													primary: true,
													render: (s) => (
														<>
															<div className="cell-main">{s.title}</div>
															{(s.package_name || s.ecosystem) && (
																<div className="cell-sub mono">
																	{s.package_name}
																	{s.ecosystem ? ` · ${ecosystemLabel(s.ecosystem)}` : ""}
																</div>
															)}
															{Object.keys(s.detail ?? {}).length > 0 && (
																<Disclosure title="Metadata" className="mt-1">
																	<pre className="pre">{JSON.stringify(s.detail, null, 2)}</pre>
																</Disclosure>
															)}
														</>
													),
												},
												{
													key: "source",
													label: "Source",
													render: (s) => (s.source ? <code>{s.source}</code> : na),
												},
												{
													key: "observed",
													label: "Observed",
													render: (s) => <Time value={s.observed_at} />,
												},
											]}
										/>
									)}
								</>
							);
						})()
					)}
				</div>
			</Card>
		</>
	);
}
