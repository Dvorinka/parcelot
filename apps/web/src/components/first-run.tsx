import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check } from "lucide-react";
import { APIError, api, type ResponseOf } from "../lib/api";
import { shortSHA } from "../lib/format";
import { Button, ButtonLink, Notice } from "./ui";
import { Knight } from "./brand";

type Connections = ResponseOf<"/connections", "get">;
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;
type IntelSources = ResponseOf<"/intelligence/sources", "get">;
type QuickScanResponse = ResponseOf<"/projects/{id}/scans/quick", "post">;

const CORE_FEEDS = ["cisa-kev", "first-epss", "osv", "openssf-malicious"];

/** The calm guided first-run flow: four live steps from provider to findings. */
export function FirstRunFlow({
	connections,
	projects,
	summary,
	canAdmin,
	hasFindings,
	onDismiss,
}: {
	connections: Connections["connections"];
	projects: PortfolioReport["projects"];
	summary: PortfolioReport["summary"] | undefined;
	canAdmin: boolean;
	hasFindings: boolean;
	onDismiss: () => void;
}) {
	const qc = useQueryClient();
	const [feedback, setFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		text: string;
	} | null>(null);

	const sourcesQuery = useQuery({
		queryKey: ["intelligence-sources", "overview"],
		queryFn: () => api.get<IntelSources>("/intelligence/sources"),
		refetchInterval: (q) => {
			const rows = q.state.data?.sources ?? [];
			return rows.some((s) => s.status === "queued" || s.status === "running") ? 3000 : 30000;
		},
	});

	const refresh = () => {
		for (const key of [
			["connections"],
			["projects"],
			["portfolio-report"],
			["portfolio-packages", "board"],
			["portfolio-packages", "projects"],
			["scans", "overview"],
			["overview"],
			["intelligence-sources", "overview"],
			["intelligence-matches", "overview"],
		]) {
			void qc.invalidateQueries({ queryKey: key });
		}
	};

	const quickScan = useMutation({
		mutationFn: (projectId: string) =>
			api.post<QuickScanResponse>(`/projects/${encodeURIComponent(projectId)}/scans/quick`),
		onSuccess: (res, projectId) => {
			const name =
				projects.find((p) => p.project_id === projectId)?.repo_full_name ?? "the repository";
			setFeedback({
				tone: "ok",
				text: `Quick OSV Scan queued for ${name} (job ${shortSHA(res.job.id, 8)}). It runs inside Parcelot with no worker; findings appear automatically.`,
			});
			refresh();
		},
		onError: (err) =>
			setFeedback({
				tone: "err",
				text:
					err instanceof APIError
						? err.message
						: "Could not queue the Quick OSV Scan. Try again in a moment.",
			}),
	});

	const syncProvider = useMutation({
		mutationFn: (connectionId: string) =>
			api.post(`/connections/${encodeURIComponent(connectionId)}/sync`),
		onSuccess: () => {
			setFeedback({
				tone: "ok",
				text: "Provider sync queued. Repositories appear as Parcelot inventories them.",
			});
			refresh();
		},
		onError: (err) =>
			setFeedback({
				tone: "err",
				text: err instanceof APIError ? err.message : "Could not queue the provider sync.",
			}),
	});

	const sources = sourcesQuery.data?.sources ?? [];
	const syncFeeds = useMutation({
		mutationFn: async () => {
			const byKey = new Map(sources.map((s) => [s.key, s.status]));
			const idle = CORE_FEEDS.filter((key) => {
				const status = byKey.get(key);
				return status === undefined || status === "idle" || status === "failed";
			});
			const targets = idle.length > 0 ? idle : CORE_FEEDS;
			for (const key of targets) {
				// One request per feed; jobs run in the control plane.
				// eslint-disable-next-line no-await-in-loop
				await api.post(`/intelligence/sources/${encodeURIComponent(key)}/sync`);
			}
			return targets.length;
		},
		onSuccess: (count) => {
			setFeedback({
				tone: "ok",
				text: `Queued ${count} feed${count === 1 ? "" : "s"} to sync. Matches update when the jobs finish.`,
			});
			refresh();
		},
		onError: (err) =>
			setFeedback({
				tone: "err",
				text: err instanceof APIError ? err.message : "Could not queue the feed sync.",
			}),
	});

	const connectedConns = connections.filter((c) => c.status === "connected");
	const liveConns = connections.filter((c) => c.status !== "disconnected");
	const pendingConns = liveConns.length - connectedConns.length;
	const projectCount = projects.length;
	const scannedProjects = summary?.scanned_projects ?? 0;
	const findings = summary?.total_findings ?? 0;
	const syncedSources = sources.filter((s) => s.status === "succeeded").length;
	const activeSources = sources.filter(
		(s) => s.status === "queued" || s.status === "running",
	).length;
	const failedSources = sources.filter((s) => s.status === "failed").length;
	const quickScanTarget =
		scannedProjects > 0
			? (projects.find((p) => p.scanned) ?? projects[0])
			: (projects.find((p) => !p.scanned) ?? projects[0]);

	const providerDone = connectedConns.length > 0;
	const reposDone = projectCount > 0;
	const scanDone = scannedProjects > 0;
	const feedsDone = syncedSources > 0;

	const steps = [
		{
			id: "provider",
			title: "Connect a provider",
			done: providerDone,
			body: "GitHub, GitLab, Gitea, Forgejo, Bitbucket, Azure DevOps, or generic Git.",
			state: providerDone
				? `${connectedConns.length} provider${connectedConns.length === 1 ? "" : "s"} connected`
				: pendingConns > 0
					? `${pendingConns} provider${pendingConns === 1 ? "" : "s"} awaiting setup`
					: "No provider connected yet",
			action: providerDone ? (
				<ButtonLink to="/integrations" size="sm">
					Manage providers
				</ButtonLink>
			) : (
				<ButtonLink to="/integrations" size="sm" variant="primary">
					Connect a provider
				</ButtonLink>
			),
		},
		{
			id: "repositories",
			title: "Choose repositories",
			done: reposDone,
			body: "Parcelot reads the supported lockfiles in the repositories you import.",
			state: reposDone
				? `${projectCount} repositor${projectCount === 1 ? "y" : "ies"} tracked`
				: connectedConns.length > 0
					? "No repositories imported yet; sync the provider to choose them"
					: "Waiting for a provider connection",
			action: reposDone ? (
				<ButtonLink to="/projects" size="sm">
					Review repositories
				</ButtonLink>
			) : connectedConns.length > 0 && canAdmin ? (
				<Button
					size="sm"
					variant="primary"
					disabled={syncProvider.isPending}
					onClick={() => syncProvider.mutate(connectedConns[0]!.id)}
				>
					{syncProvider.isPending ? "Queuing sync…" : "Sync repositories"}
				</Button>
			) : (
				<ButtonLink to="/integrations" size="sm">
					Connect a provider first
				</ButtonLink>
			),
		},
		{
			id: "first-scan",
			title: "Run the first scan",
			done: scanDone,
			body: "Quick OSV Scan runs inside Parcelot and needs no worker. It matches lockfile packages against OSV.",
			state: scanDone
				? `${scannedProjects} of ${projectCount} repositor${projectCount === 1 ? "y" : "ies"} scanned${findings > 0 ? ` · ${findings.toLocaleString()} findings` : ""}`
				: quickScan.isPending
					? "Quick OSV Scan queued; matching packages against OSV"
					: projectCount > 0
						? "No scan finished yet; Quick OSV Scan is the default first scan"
						: "Import a repository first",
			action:
				projectCount === 0 || !quickScanTarget ? (
					<ButtonLink to="/integrations" size="sm">
						Add a repository
					</ButtonLink>
				) : (
					<Button
						size="sm"
						variant="primary"
						disabled={!canAdmin || quickScan.isPending}
						onClick={() => quickScan.mutate(quickScanTarget.project_id)}
					>
						{quickScan.isPending
							? "Queuing Quick scan…"
							: scanDone
								? "Quick OSV Scan again"
								: "Quick OSV Scan"}
					</Button>
				),
		},
		{
			id: "feeds",
			title: "Sync feeds",
			done: feedsDone,
			body: "KEV, EPSS, and OSV mirrors add exploitation and fix context to findings.",
			state:
				sources.length === 0
					? sourcesQuery.isLoading
						? "Loading feeds…"
						: "Feeds not loaded yet"
					: `${syncedSources} of ${sources.length} feeds synced${activeSources > 0 ? ` · ${activeSources} syncing` : ""}${failedSources > 0 ? ` · ${failedSources} failed` : ""}`,
			action:
				canAdmin && sources.length > 0 ? (
					<Button
						size="sm"
						variant="primary"
						disabled={syncFeeds.isPending || activeSources > 0}
						onClick={() => syncFeeds.mutate()}
					>
						{syncFeeds.isPending
							? "Queuing feeds…"
							: activeSources > 0
								? "Syncing feeds…"
								: feedsDone
									? "Sync feeds again"
									: "Sync feeds"}
					</Button>
				) : (
					<ButtonLink to="/intelligence" size="sm">
						Open feeds
					</ButtonLink>
				),
		},
	];

	const firstIncomplete = steps.findIndex((s) => !s.done);
	const allComplete = steps.every((s) => s.done);
	if (allComplete) return null;
	const currentStep = firstIncomplete >= 0 ? steps[firstIncomplete] : undefined;

	return (
		<section className="setup" data-testid="first-run-flow" aria-label="Set up Parcelot">
			<div className="setup-main">
				<header className="setup-head">
					<div>
						<h2>Get Parcelot running</h2>
						<p className="pn-muted">
							Four steps to your first real findings. Each one checks itself off from live state.
						</p>
					</div>
					<button type="button" className="setup-dismiss" onClick={onDismiss}>
						Dismiss
					</button>
				</header>
				<ol className="setup-steps">
					{steps.map((step, index) => {
						const isNext = step === currentStep;
						return (
							<li
								key={step.id}
								className={`setup-step${step.done ? " is-done" : ""}${isNext ? " is-next" : ""}`}
								data-step={step.id}
								data-complete={step.done ? "true" : "false"}
							>
								<span className="setup-mark" aria-hidden="true">
									{step.done ? <Check size={13} strokeWidth={2.2} /> : index + 1}
								</span>
								<div className="setup-copy">
									<div className="setup-title-row">
										<h3>{step.title}</h3>
										<span className="setup-state">
											{step.done ? "Done" : isNext ? "Next" : "Waiting"}
										</span>
									</div>
									<p className="setup-body">{step.body}</p>
									<p className="setup-live" aria-live="polite">
										{step.state}
									</p>
								</div>
								<div className="setup-action">
									{isNext && !hasFindings && !step.done ? (
										<span className="setup-next-wrap">{step.action}</span>
									) : (
										step.action
									)}
								</div>
							</li>
						);
					})}
				</ol>
				{feedback && <Notice tone={feedback.tone}>{feedback.text}</Notice>}
			</div>
			<div className="setup-knight" aria-hidden="true">
				<Knight size={210} calm />
			</div>
		</section>
	);
}
