import { shortSHA } from "../../lib/format";
import { DeleteProjectDialog } from "../projects/delete-project-dialog";
import { Button, ButtonLink, Card, EmptyState, KV, Notice, Time } from "../ui";
import type { ProjectDetailView } from "./view";
import { PublicViewsPanel } from "../settings/public-views-panel";

export function ProjectSettingsTab({ view }: { view: ProjectDetailView }) {
	const {
		canAdmin,
		deleteDialogOpen,
		deleteError,
		deleteProject,
		entries,
		mgmtError,
		project,
		setDeleteDialogOpen,
		setDeleteError,
		snapshot,
		updateProject,
	} = view;
	return (
		<>
			<div className="pn-grid pn-g2" style={{ marginTop: 10 }}>
				<Card
					title={
						snapshot
							? "Latest inventory snapshot"
							: entries.length > 0
								? "Scan input files"
								: "Latest inventory snapshot"
					}
					sub={
						snapshot
							? "Observed repository tree"
							: entries.length > 0
								? "Derived from the latest CI upload"
								: "Not ingested yet"
					}
				>
					{snapshot ? (
						<div className="pad">
							<KV
								rows={[
									["Observed", <Time value={snapshot.updated_at} />],
									[
										"Commit",
										<code title={snapshot.commit_sha}>{shortSHA(snapshot.commit_sha)}</code>,
									],
									["Tree", <code title={snapshot.tree_sha}>{shortSHA(snapshot.tree_sha)}</code>],
									["Branch", <code>{snapshot.default_branch}</code>],
									[
										"Evidence",
										snapshot.error ? (
											<span className="errtext">{snapshot.error}</span>
										) : snapshot.truncated ? (
											<span className="errtext">GitHub truncated the recursive tree</span>
										) : (
											"Complete tree response"
										),
									],
								]}
							/>
						</div>
					) : (
						<EmptyState
							title={
								entries.length > 0 ? "Shown from the latest CI upload" : "No inventory snapshot yet"
							}
							hint={
								entries.length > 0
									? "This project has no repository snapshot. Files and packages below come from its latest default-branch CI scan. Connect a provider to get the full repository tree."
									: "Parcelot creates one after repository synchronization. Inventory reads repository metadata only; no package-manager or repository code runs in the API."
							}
							action={<ButtonLink to="/integrations">Open integrations</ButtonLink>}
						/>
					)}
				</Card>
				<Card title="Synchronization" sub="Provider metadata">
					<div className="pad">
						<KV
							rows={[
								["Repository", <code>{project.repo_full_name}</code>],
								["Default branch", <code>{project.default_branch}</code>],
								["Status", project.status],
								["Portfolio visibility", project.hidden ? "Hidden" : "Visible"],
								["Last seen", <Time value={project.last_seen_at} />],
								["Connection", <code>{project.connection_id ?? "not recorded"}</code>],
							]}
						/>
					</div>
				</Card>
			</div>
			{canAdmin && (
				<Card
					title="Project management"
					sub="Visibility, scanning state, and permanent deletion"
					className="mt-4"
					testId="project-management-card"
				>
					<div className="pad stack-sm">
						{mgmtError && <Notice tone="err">{mgmtError}</Notice>}
						<div className="proj-mgmt-row">
							<div>
								<strong>Portfolio visibility</strong>
								<p className="note">
									Hidden projects stay out of the Board, Overview, Vulnerabilities, and portfolio
									counts. Direct links and scan history remain accessible, and provider sync will
									not unhide them.
								</p>
							</div>
							<Button
								size="sm"
								disabled={updateProject.isPending}
								data-testid="toggle-hide-project"
								onClick={() => updateProject.mutate({ hidden: !project.hidden })}
							>
								{project.hidden ? "Unhide project" : "Hide project"}
							</Button>
						</div>
						{project.status !== "removed" && (
							<div className="proj-mgmt-row">
								<div>
									<strong>Scanning &amp; automation</strong>
									<p className="note">
										Disabled projects pause sync inventory, push webhooks, scheduled scans, quick
										scans, and automation PRs while keeping history readable. Provider sync will not
										re-enable them.
									</p>
								</div>
								<Button
									size="sm"
									disabled={updateProject.isPending}
									data-testid="toggle-disable-project"
									onClick={() =>
										updateProject.mutate({
											status: project.status === "disabled" ? "active" : "disabled",
										})
									}
								>
									{project.status === "disabled" ? "Enable project" : "Disable project"}
								</Button>
							</div>
						)}
						<div className="proj-mgmt-row">
							<div>
								<strong>Delete project</strong>
								<p className="note">
									Permanently delete this project and its scans, findings, and schedules. Sync
									exclusion is enabled by default so GitHub All repositories sync will not re-import
									it.
								</p>
							</div>
							<Button
								size="sm"
								variant="danger"
								data-testid="open-delete-project"
								onClick={() => {
									setDeleteError(null);
									setDeleteDialogOpen(true);
								}}
							>
								Delete project…
							</Button>
						</div>
					</div>
				</Card>
			)}
			{canAdmin && (
				<section className="mt-4" aria-label="Public view">
					<PublicViewsPanel projectId={project.id} compact />
				</section>
			)}
			<DeleteProjectDialog
				open={deleteDialogOpen}
				targetLabel={project.repo_full_name}
				pending={deleteProject.isPending}
				error={deleteError}
				onCancel={() => {
					setDeleteDialogOpen(false);
					setDeleteError(null);
				}}
				onConfirm={(opts) => deleteProject.mutate(opts)}
			/>
		</>
	);
}
