import { Link } from "react-router-dom";
import { scanTypeLabel, targetRef } from "../../lib/format";
import { Card, StatusTag, Table, Time } from "../ui";
import { ProjectScanPanel } from "../project-scan";
import type { ProjectDetailView } from "./view";

export function ProjectScansTab({ view }: { view: ProjectDetailView }) {
	const { projectID, scanHistory, snapshot } = view;
	return (
		<>
			<ProjectScanPanel
				projectId={projectID}
				snapshotReady={
					!!snapshot &&
					!snapshot.truncated &&
					!snapshot.error &&
					snapshot.manifest_count + snapshot.lockfile_count > 0
				}
			/>
			{scanHistory.length > 0 && (
				<Card title="Scan history" sub="Every scan recorded for this repository" className="mt-4">
					<Table
						rows={scanHistory}
						rowKey={(r) => r.id}
						minWidth={0}
						columns={[
							{
								key: "type",
								label: "Scan",
								primary: true,
								render: (r) => (
									<>
										<div className="cell-main">
											<Link className="link" to={`/scans/${r.id}`}>
												{scanTypeLabel(r.scan_type)}
											</Link>
										</div>
										<div className="cell-sub mono">{targetRef(r.target)}</div>
									</>
								),
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (r) => <StatusTag status={r.status} />,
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
