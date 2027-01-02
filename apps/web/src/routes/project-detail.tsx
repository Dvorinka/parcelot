import { Link, useParams } from "react-router-dom";
import { ExternalLink } from "lucide-react";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
} from "../components/ui";
import { IncompleteScanNotice } from "../components/findings";
import { Knight } from "../components/brand";
import { MiniMap, Tabs as ParcelTabs } from "../components/parcel";
import { useProjectDetailController } from "../components/project-detail/controller";
import { buildProjectDetailView } from "../components/project-detail/view";
import { ProjectFixesTab } from "../components/project-detail/fixes";
import { ProjectPackagesTab } from "../components/project-detail/packages";
import { ProjectScansTab } from "../components/project-detail/scans";
import { ProjectAutomationTab } from "../components/project-detail/automation";
import { ProjectSettingsTab } from "../components/project-detail/settings";
import { countLabel, scanTypeLabel, shortSHA, targetRef } from "../lib/format";
import { StatusTag } from "../components/ui";
import type { ProjectTab } from "../components/project-detail/model";

export function ProjectDetailPage() {
	const projectID = useParams().id ?? "";
	const controller = useProjectDetailController(projectID);
	if (controller.loading) return <PageLoading />;
	const project = controller.projectQuery.data;
	if (!project) {
		return (
			<>
				<PageHeader title="Project not found" crumbs={[{ to: "/projects", label: "Projects" }]} />
				<Card>
					<EmptyState
						title="Project not found"
						hint="The repository is not imported in this organization, or the provider removed it."
						action={
							<ButtonLink to="/projects" variant="primary">
								Back to projects
							</ButtonLink>
						}
					/>
				</Card>
			</>
		);
	}
	const view = buildProjectDetailView(controller, projectID, project);
	const {
		activeTab,
		dependencyCounts,
		faults,
		headerTitle,
		incompleteFiles,
		latestEvidence,
		latestScan,
		na,
		nextGroup,
		packagesQuery,
		pkgSummary,
		policyEval,
		posture,
		postureOffBranch,
		projectGroups,
		scanHistory,
		setActiveTab,
		snapshot,
	} = view;
	return (
		<>
			<PageHeader
				crumbs={[{ to: "/projects", label: "Projects" }]}
				title={headerTitle}
				desc={
					<>
						{project.repo_full_name} · {project.provider} · <code>{project.default_branch}</code>
						{project.archived && " · archived"}
						{project.hidden && " · hidden"}
						{project.status === "disabled" && " · disabled"}
						{project.status === "removed" && " · removed"}
					</>
				}
				actions={
					<a className="btn btn-sm" href={project.repo_url} target="_blank" rel="noreferrer">
						<ExternalLink size={14} strokeWidth={1.8} />
						Repository
					</a>
				}
			/>
			{project.status === "disabled" && (
				<Notice tone="warn">
					<div className="proj-banner-row">
						<span>
							<b>Scanning is disabled for this project.</b> Sync inventory, webhooks, scheduled
							scans, quick scans, and automation PRs are paused.
						</span>
						{controller.canAdmin && (
							<Button
								size="sm"
								disabled={controller.updateProject.isPending}
								onClick={() => controller.updateProject.mutate({ status: "active" })}
							>
								Enable project
							</Button>
						)}
					</div>
				</Notice>
			)}
			{project.hidden && (
				<Notice tone="warn">
					<div className="proj-banner-row">
						<span>
							<b>This project is hidden from portfolio views.</b> It is excluded from Board,
							Overview, Vulnerabilities, and portfolio counts.
						</span>
						{controller.canAdmin && (
							<Button
								size="sm"
								disabled={controller.updateProject.isPending}
								onClick={() => controller.updateProject.mutate({ hidden: false })}
							>
								Unhide project
							</Button>
						)}
					</div>
				</Notice>
			)}
			{project.status === "removed" && (
				<Notice tone="warn">
					<b>This repository was removed on the provider.</b> History remains readable; delete it in
					Settings if it is no longer needed.
				</Notice>
			)}
			{postureOffBranch && posture?.notice && (
				<Notice tone="warn">
					<b>{posture.notice}</b>
				</Notice>
			)}
			{incompleteFiles > 0 && (
				<IncompleteScanNotice coverage={latestEvidence?.coverage} count={incompleteFiles} />
			)}

			{/* The project's own board, zoomed, beside the latest scan verdict. */}
			<div className="pn-grid pn-split">
				{projectGroups.length > 0 ? (
					<Link
						to={`/vulnerabilities?project=${encodeURIComponent(projectID)}`}
						className="pn-parcel"
						style={{ display: "flex", flexDirection: "column", gap: 12, padding: 12 }}
					>
						<div style={{ height: 360, position: "relative" }}>
							<MiniMap groups={projectGroups} hot={nextGroup?.package_name} showLabels />
						</div>
						<div
							style={{
								padding: "0 8px 6px",
								display: "flex",
								justifyContent: "space-between",
								gap: 12,
								flexWrap: "wrap",
							}}
						>
							<span>
								<b style={{ fontSize: 18 }}>
									{nextGroup ? nextGroup.package_name : "All packages"}
								</b>
								{nextGroup && (
									<span className="pn-muted">
										{" "}
										clears {nextGroup.fixable_count} of{" "}
										{countLabel(nextGroup.finding_count, "advisory", "advisories")}
									</span>
								)}
							</span>
							<span className="pn-link">
								{countLabel(pkgSummary?.total ?? projectGroups.length, "advisory", "advisories")} ·
								open in Vulnerabilities
							</span>
						</div>
					</Link>
				) : (
					<div
						className="pn-parcel pn-empty"
						data-knight-field
						style={{ minHeight: 320, alignContent: "center" }}
					>
						<Knight size={120} calm />
						<p className="pn-muted">
							{packagesQuery.isLoading
								? "Loading this repository's map…"
								: "No vulnerable packages found in this repository."}
						</p>
					</div>
				)}
				<section className="pn-parcel">
					<h2>Latest scan</h2>
					<dl className="pn-dl" style={{ marginTop: 8 }}>
						<div>
							<dt>Last scan</dt>
							<dd>
								{latestScan ? (
									<>
										{scanTypeLabel(latestScan.scan_type)} · <StatusTag status={latestScan.status} />
									</>
								) : (
									"No scan recorded"
								)}
							</dd>
						</div>
						<div>
							<dt>Branch</dt>
							<dd className="pn-mono">
								{snapshot?.commit_sha
									? shortSHA(snapshot.commit_sha, 8)
									: latestScan
										? targetRef(latestScan.target)
										: project.default_branch}
							</dd>
						</div>
						<div>
							<dt>Coverage</dt>
							<dd>
								{incompleteFiles > 0
									? `Incomplete · ${incompleteFiles} file${incompleteFiles === 1 ? "" : "s"} could not be read`
									: postureOffBranch && posture
										? `Not counted · posture follows ${posture.default_branch}`
										: faults > 0
											? `Partial · ${faults} file${faults === 1 ? "" : "s"} failed`
											: snapshot
												? "Full inventory read"
												: latestScan?.status === "succeeded"
													? "Read from the latest upload"
													: "Not read yet"}
							</dd>
						</div>
						<div>
							<dt>Critical / High</dt>
							<dd className="pn-num">
								{pkgSummary
									? `${pkgSummary.critical.toLocaleString()} / ${pkgSummary.high.toLocaleString()}`
									: na}
							</dd>
						</div>
						<div>
							<dt>Policy</dt>
							<dd>
								{policyEval ? (
									<StatusTag status={policyEval.verdict} label={policyEval.verdict} />
								) : (
									"Not evaluated"
								)}
							</dd>
						</div>
					</dl>
					<div className="pn-actions" style={{ marginTop: 14 }}>
						{nextGroup && (
							<ButtonLink
								to={`/vulnerabilities?project=${encodeURIComponent(projectID)}&q=${encodeURIComponent(nextGroup.package_name)}`}
								variant="primary"
								size="sm"
							>
								Fix {nextGroup.package_name}
							</ButtonLink>
						)}
						<ButtonLink to={`/updates?project=${encodeURIComponent(projectID)}`} size="sm">
							Updates
						</ButtonLink>
					</div>
				</section>
			</div>

			<div style={{ marginTop: 10 }}>
				<ParcelTabs<ProjectTab>
					label="Project sections"
					value={activeTab}
					onChange={setActiveTab}
					options={[
						{ id: "fixes", label: "Fixes", count: projectGroups.length },
						{ id: "packages", label: "Packages", count: dependencyCounts?.total },
						{ id: "scans", label: "Scans", count: scanHistory.length },
						{ id: "automation", label: "Automation" },
						{ id: "settings", label: "Settings" },
					]}
				/>
			</div>

			{activeTab === "fixes" && <ProjectFixesTab view={view} />}

			{activeTab === "packages" && <ProjectPackagesTab view={view} />}

			{activeTab === "scans" && <ProjectScansTab view={view} />}

			{activeTab === "automation" && <ProjectAutomationTab view={view} />}

			{activeTab === "settings" && <ProjectSettingsTab view={view} />}
		</>
	);
}
