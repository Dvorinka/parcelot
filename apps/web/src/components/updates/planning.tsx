import { Select } from "../controls";
import { Layers, ShieldCheck } from "lucide-react";
import { apiErrorMessage } from "../../lib/api";
import { shortSHA } from "../../lib/format";
import { PortfolioAutomationCard } from "../automation-panel";
import { Button, ButtonLink, Card, EmptyState, Notice, StatusTag, Table, Tag, Time } from "../ui";
import {
	GROUPING_OPTIONS,
	parsePolicyObject,
	type GroupingPolicy,
	type PortfolioCampaignView,
} from "./model";
import type { UpdatesController } from "./controller";

export function UpdatesPlanning({ controller }: { controller: UpdatesController }) {
	const {
		activeProjects,
		campaigns,
		canAdmin,
		createPortfolioSweep,
		effectiveProjectID,
		fixEcosystem,
		fixPackage,
		fixSourcePath,
		fixTargetVersion,
		intervalChoices,
		lastDecisions,
		planGrouping,
		planIncremental,
		planPolicyText,
		portfolioGrouping,
		portfolioIncremental,
		portfolioMaxProjects,
		portfolioName,
		projectNames,
		queuePlan,
		queueSecurityFix,
		saveSchedule,
		savedSchedule,
		scheduleQuery,
		selectedTargetPaths,
		setActionFeedback,
		setFixEcosystem,
		setFixPackage,
		setFixSourcePath,
		setFixTargetVersion,
		setInspectedRequestID,
		setPlanGrouping,
		setPlanIncremental,
		setPlanPolicyText,
		setPortfolioGrouping,
		setPortfolioIncremental,
		setPortfolioMaxProjects,
		setPortfolioName,
		setScheduleEngineDraft,
		setScheduleGroupingChoice,
		setScheduleIntervalChoice,
		setSchedulePolicyDraft,
		setSelectedProjectID,
		setSelectedTargetPaths,
		shownEngine,
		shownGrouping,
		shownInterval,
		shownPolicyText,
		workspaces,
	} = controller;
	return (
		<>
			<Card
				title="Queue dry-run update plan"
				sub="Queues a credential-free Renovate dry-run plan with explicit grouping and sanitized policy"
			>
				<form
					className="pad stack-sm"
					onSubmit={(event) => {
						event.preventDefault();
						if (!effectiveProjectID) return;
						const parsed = parsePolicyObject(planPolicyText);
						if (!parsed.ok) {
							setActionFeedback({ tone: "err", message: parsed.error });
							return;
						}
						queuePlan.mutate({
							projectID: effectiveProjectID,
							grouping: planGrouping,
							incremental: planIncremental,
							targetPaths: planIncremental ? [] : selectedTargetPaths,
							policy: parsed.value,
						});
					}}
				>
					<div className="inline-controls">
						<Select
							className="input w-72 max-w-full"
							aria-label="Target project for update plan"
							value={effectiveProjectID}
							onChange={(event) => setSelectedProjectID(event.target.value)}
						>
							{activeProjects.length === 0 && <option value="">No active projects</option>}
							{activeProjects.map((p) => (
								<option key={p.id} value={p.id}>
									{p.repo_full_name}
								</option>
							))}
						</Select>
						<Select
							className="input"
							aria-label="Update grouping policy"
							data-testid="update-plan-grouping"
							value={planGrouping}
							onChange={(event) => setPlanGrouping(event.target.value as GroupingPolicy)}
						>
							{GROUPING_OPTIONS.map((option) => (
								<option key={option.value} value={option.value}>
									grouping: {option.label}
								</option>
							))}
						</Select>
						<label className="inline-flex items-center gap-2 text-[12.5px]">
							<input
								type="checkbox"
								data-testid="update-plan-incremental"
								checked={planIncremental}
								onChange={(event) => setPlanIncremental(event.target.checked)}
							/>
							<span>Incremental (changed workspaces only)</span>
						</label>
						<Button
							type="submit"
							variant="primary"
							size="sm"
							disabled={!effectiveProjectID || queuePlan.isPending}
						>
							<ShieldCheck size={13} strokeWidth={1.8} aria-hidden="true" />
							{queuePlan.isPending ? "Queueing…" : "Queue dry-run plan"}
						</Button>
					</div>
					{workspaces.length > 0 && (
						<div className="stack-xs" data-testid="project-workspaces-selector">
							<span className="note">
								Monorepo workspaces detected ({workspaces.length}): leave unchecked for whole repo
								or select paths when incremental mode is off.
							</span>
							<div className="row-actions flex-wrap">
								{workspaces.map((ws) => {
									const checked = selectedTargetPaths.includes(ws.path);
									return (
										<label
											key={ws.path}
											className="inline-flex items-center gap-1.5 rounded border border-[var(--line)] bg-[var(--surface-2)] px-2 py-1 text-[12px]"
										>
											<input
												type="checkbox"
												disabled={planIncremental}
												checked={checked}
												onChange={(event) => {
													setSelectedTargetPaths((prev) =>
														event.target.checked
															? [...prev, ws.path]
															: prev.filter((p) => p !== ws.path),
													);
												}}
											/>
											<code className="mono">{ws.path}</code>
											<span className="muted">({ws.manifest_count})</span>
											<Tag tone={ws.changed_since_last_plan ? "warn" : "outline"}>
												{ws.changed_since_last_plan ? "changed" : "unchanged"}
											</Tag>
										</label>
									);
								})}
							</div>
						</div>
					)}
					<label className="stack-xs">
						<span className="note">
							Sanitized Renovate policy JSON (automerge and lifecycle hooks are forced off)
						</span>
						<textarea
							className="input mono text-[12px]"
							rows={3}
							aria-label="Update plan policy JSON"
							data-testid="update-plan-policy"
							value={planPolicyText}
							onChange={(event) => setPlanPolicyText(event.target.value)}
							placeholder="{}"
						/>
					</label>
				</form>
			</Card>

			<Card
				title="Queue MIT lockfile-regen security fix"
				sub="Dependency-free lockfile regeneration (scripts disabled) for one explicit package bump"
			>
				<form
					className="pad stack-sm"
					data-testid="security-fix-form"
					onSubmit={(event) => {
						event.preventDefault();
						if (!effectiveProjectID) return;
						queueSecurityFix.mutate();
					}}
				>
					<div className="inline-controls">
						<input
							className="input w-56 max-w-full"
							type="text"
							aria-label="Security fix package name"
							data-testid="security-fix-package"
							value={fixPackage}
							onChange={(event) => setFixPackage(event.target.value)}
							placeholder="package name (e.g. express)"
						/>
						<Select
							className="input"
							aria-label="Security fix ecosystem"
							data-testid="security-fix-ecosystem"
							value={fixEcosystem}
							onChange={(event) => setFixEcosystem(event.target.value)}
						>
							{["npm", "pnpm", "yarn", "bun", "golang", "cargo", "uv", "poetry"].map((eco) => (
								<option key={eco} value={eco}>
									{eco}
								</option>
							))}
						</Select>
						<input
							className="input w-40"
							type="text"
							aria-label="Security fix target version"
							data-testid="security-fix-target-version"
							value={fixTargetVersion}
							onChange={(event) => setFixTargetVersion(event.target.value)}
							placeholder="target version"
						/>
						<input
							className="input w-64 max-w-full"
							type="text"
							aria-label="Security fix source path"
							data-testid="security-fix-source-path"
							value={fixSourcePath}
							onChange={(event) => setFixSourcePath(event.target.value)}
							placeholder="source path (e.g. package-lock.json)"
						/>
						<Button
							type="submit"
							variant="primary"
							size="sm"
							data-testid="security-fix-submit"
							disabled={
								!effectiveProjectID ||
								queueSecurityFix.isPending ||
								!fixPackage.trim() ||
								!fixTargetVersion.trim() ||
								!fixSourcePath.trim()
							}
						>
							<ShieldCheck size={13} strokeWidth={1.8} aria-hidden="true" />
							{queueSecurityFix.isPending ? "Queueing…" : "Queue MIT lockfile-regen security fix"}
						</Button>
					</div>
					<span className="note">
						Queues a credential-free dry-run plan; review the unified diff before approving apply.
					</span>
				</form>
			</Card>

			{effectiveProjectID && (
				<Card
					title="Recurring update schedule & policy"
					sub={`Automated dry-run policy for ${projectNames.get(effectiveProjectID) ?? shortSHA(effectiveProjectID, 8)}`}
					testId="update-schedule-control"
				>
					<div className="pad stack-sm">
						{scheduleQuery.isLoading ? (
							<p className="note">Loading schedule…</p>
						) : scheduleQuery.error ? (
							<Notice tone="err">{apiErrorMessage(scheduleQuery.error)}</Notice>
						) : savedSchedule ? (
							<div className="schedule-state">
								<StatusTag
									status={savedSchedule.enabled ? "active" : "removed"}
									label={savedSchedule.enabled ? "recurring on" : "recurring off"}
								/>
								<Tag tone="outline">grouping: {savedSchedule.grouping}</Tag>
								<Tag tone="outline">renovate {savedSchedule.engine_version}</Tag>
								<span>
									next <Time value={savedSchedule.next_run_at} />
								</span>
								{savedSchedule.last_enqueued_at && (
									<span className="muted">
										last enqueued <Time value={savedSchedule.last_enqueued_at} />
									</span>
								)}
								{savedSchedule.last_update_request_id && (
									<Button
										size="sm"
										variant="ghost"
										onClick={() =>
											setInspectedRequestID(savedSchedule.last_update_request_id ?? null)
										}
									>
										Last request {shortSHA(savedSchedule.last_update_request_id, 8)}
									</Button>
								)}
							</div>
						) : (
							<p className="note">
								No recurring update schedule configured for this project. Manual dry-run plans
								remain available.
							</p>
						)}
						{savedSchedule?.last_error && <Notice tone="warn">{savedSchedule.last_error}</Notice>}
						{canAdmin && (
							<div className="stack-sm">
								<div className="schedule-actions">
									<Select
										className="input"
										aria-label="Recurring update interval"
										value={shownInterval}
										onChange={(event) => setScheduleIntervalChoice(Number(event.target.value))}
									>
										{intervalChoices.map((option) => (
											<option key={option.value} value={option.value}>
												{option.label}
											</option>
										))}
									</Select>
									<Select
										className="input"
										aria-label="Recurring update grouping"
										data-testid="update-schedule-grouping"
										value={shownGrouping}
										onChange={(event) =>
											setScheduleGroupingChoice(event.target.value as GroupingPolicy)
										}
									>
										{GROUPING_OPTIONS.map((option) => (
											<option key={option.value} value={option.value}>
												grouping: {option.label}
											</option>
										))}
									</Select>
									<input
										className="input w-32"
										type="text"
										aria-label="Renovate engine version"
										value={shownEngine}
										onChange={(event) => setScheduleEngineDraft(event.target.value)}
										placeholder="39.0.0"
									/>
									<Button
										size="sm"
										variant="primary"
										data-testid="update-schedule-save"
										disabled={saveSchedule.isPending}
										onClick={() => {
											const parsed = parsePolicyObject(shownPolicyText);
											if (!parsed.ok) {
												setActionFeedback({ tone: "err", message: parsed.error });
												return;
											}
											saveSchedule.mutate({
												projectID: effectiveProjectID,
												enabled: savedSchedule?.enabled ?? true,
												intervalSeconds: shownInterval,
												engineVersion: shownEngine.trim() || "39.0.0",
												grouping: shownGrouping,
												policy: parsed.value,
											});
										}}
									>
										{saveSchedule.isPending ? "Saving…" : "Save schedule & policy"}
									</Button>
									{savedSchedule && (
										<Button
											size="sm"
											data-testid="update-schedule-toggle"
											disabled={saveSchedule.isPending}
											onClick={() => {
												const parsed = parsePolicyObject(shownPolicyText);
												if (!parsed.ok) {
													setActionFeedback({ tone: "err", message: parsed.error });
													return;
												}
												saveSchedule.mutate({
													projectID: effectiveProjectID,
													enabled: !savedSchedule.enabled,
													intervalSeconds: shownInterval,
													engineVersion: shownEngine.trim() || "39.0.0",
													grouping: shownGrouping,
													policy: parsed.value,
												});
											}}
										>
											{savedSchedule.enabled ? "Disable recurring" : "Enable recurring"}
										</Button>
									)}
								</div>
								<label className="stack-xs">
									<span className="note">Schedule policy JSON (sanitized before persistence)</span>
									<textarea
										className="input mono text-[12px]"
										rows={3}
										aria-label="Recurring update policy JSON"
										data-testid="update-schedule-policy"
										value={shownPolicyText}
										onChange={(event) => setSchedulePolicyDraft(event.target.value)}
									/>
								</label>
							</div>
						)}
					</div>
				</Card>
			)}

			<Card
				title="Portfolio incremental monorepo sweeps"
				sub="Queue dry-run plans only for repositories and monorepo workspaces whose manifests changed since their last approved or proposed plan"
				testId="portfolio-update-card"
			>
				{canAdmin && (
					<div className="pad stack-sm">
						<form
							className="inline-controls"
							onSubmit={(event) => {
								event.preventDefault();
								createPortfolioSweep.mutate();
							}}
						>
							<input
								className="input w-64 max-w-full"
								type="text"
								aria-label="Portfolio campaign name"
								data-testid="portfolio-campaign-name"
								value={portfolioName}
								onChange={(event) => setPortfolioName(event.target.value)}
								placeholder="portfolio-incremental-sweep"
							/>
							<Select
								className="input"
								aria-label="Portfolio grouping policy"
								value={portfolioGrouping}
								onChange={(event) => setPortfolioGrouping(event.target.value as GroupingPolicy)}
							>
								{GROUPING_OPTIONS.map((option) => (
									<option key={option.value} value={option.value}>
										grouping: {option.label}
									</option>
								))}
							</Select>
							<input
								className="input w-24"
								type="number"
								min={1}
								max={100}
								aria-label="Max repositories"
								value={portfolioMaxProjects}
								onChange={(event) =>
									setPortfolioMaxProjects(
										Math.min(100, Math.max(1, Number(event.target.value) || 50)),
									)
								}
							/>
							<label className="inline-flex items-center gap-2 text-[12.5px]">
								<input
									type="checkbox"
									data-testid="portfolio-incremental-toggle"
									checked={portfolioIncremental}
									onChange={(event) => setPortfolioIncremental(event.target.checked)}
								/>
								<span>Changed workspaces only</span>
							</label>
							<Button
								type="submit"
								variant="primary"
								size="sm"
								data-testid="portfolio-sweep-submit"
								disabled={createPortfolioSweep.isPending || activeProjects.length === 0}
							>
								<Layers size={13} strokeWidth={1.8} aria-hidden="true" />
								{createPortfolioSweep.isPending ? "Planning…" : "Run portfolio sweep"}
							</Button>
						</form>
						{lastDecisions && lastDecisions.length > 0 && (
							<div className="row-actions flex-wrap" data-testid="portfolio-decisions-list">
								{lastDecisions.slice(0, 12).map((d) => (
									<Tag
										key={d.project_id}
										tone={
											d.outcome === "queued"
												? "ok"
												: d.outcome === "skipped_unchanged"
													? "outline"
													: "warn"
										}
									>
										{d.repo_full_name}: {d.outcome}
										{d.target_paths.length > 0 ? ` (${d.target_paths.join(", ")})` : ""}
									</Tag>
								))}
							</div>
						)}
					</div>
				)}
				{campaigns.length === 0 ? (
					<EmptyState
						icon={<Layers size={20} strokeWidth={1.6} aria-hidden="true" />}
						title="No portfolio update campaigns yet"
						hint="Launch an incremental sweep above to queue changed monorepo workspaces across active repositories."
						action={
							<ButtonLink to="/projects" size="sm">
								Open Projects
							</ButtonLink>
						}
					/>
				) : (
					<Table<PortfolioCampaignView>
						rows={campaigns}
						rowKey={(c) => c.id}
						minWidth={0}
						columns={[
							{
								key: "name",
								label: "Campaign",
								primary: true,
								render: (c) => (
									<>
										<div className="cell-main">{c.name}</div>
										<div className="cell-sub mono">
											{shortSHA(c.id, 8)} · grouping: {c.grouping} ·{" "}
											{c.incremental ? "incremental" : "full"}
										</div>
									</>
								),
							},
							{
								key: "counts",
								label: "Evaluation",
								render: (c) => (
									<div className="row-actions">
										<Tag tone={c.queued_count > 0 ? "ok" : "outline"}>queued {c.queued_count}</Tag>
										<Tag tone="outline">unchanged {c.skipped_unchanged_count}</Tag>
										{c.skipped_active_count > 0 && (
											<Tag tone="warn">active {c.skipped_active_count}</Tag>
										)}
										{c.skipped_ineligible_count > 0 && (
											<Tag tone="outline">ineligible {c.skipped_ineligible_count}</Tag>
										)}
									</div>
								),
							},
							{
								key: "progress",
								label: "Linked requests",
								render: (c) => (
									<div className="row-actions">
										<Tag tone="live">running/queued {c.active_requests}</Tag>
										<Tag tone="warn">proposed {c.proposed_requests}</Tag>
										<Tag tone="ok">PRs {c.pr_opened_requests}</Tag>
										{c.failed_requests > 0 && <Tag tone="err">failed {c.failed_requests}</Tag>}
									</div>
								),
							},
							{
								key: "created",
								label: "Created",
								nowrap: true,
								render: (c) => <Time value={c.created_at} />,
							},
						]}
					/>
				)}
			</Card>

			<PortfolioAutomationCard />
		</>
	);
}
