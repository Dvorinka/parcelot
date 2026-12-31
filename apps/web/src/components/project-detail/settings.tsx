import { shortSHA } from "../../lib/format";
import { ButtonLink, Card, EmptyState, KV, Time } from "../ui";
import type { ProjectDetailView } from "./view";
import { PublicViewsPanel } from "../settings/public-views-panel";

export function ProjectSettingsTab({ view }: { view: ProjectDetailView }) {
	const { entries, project, snapshot } = view;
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
								["Last seen", <Time value={project.last_seen_at} />],
								["Connection", <code>{project.connection_id ?? "not recorded"}</code>],
							]}
						/>
					</div>
				</Card>
			</div>
			{view.canAdmin && (
				<section className="mt-4" aria-label="Public view">
					<PublicViewsPanel projectId={project.id} compact />
				</section>
			)}
		</>
	);
}
