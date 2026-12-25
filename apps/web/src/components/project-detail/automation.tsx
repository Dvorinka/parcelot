import { ProjectAutomationPanel } from "../automation-panel";
import type { ProjectDetailView } from "./view";

export function ProjectAutomationTab({ view }: { view: ProjectDetailView }) {
	const { project, projectID } = view;
	return (
		<>
			<div style={{ marginTop: 10 }}>
				<ProjectAutomationPanel
					projectId={projectID}
					repoFullName={project.repo_full_name}
					archived={project.archived}
				/>
			</div>
		</>
	);
}
