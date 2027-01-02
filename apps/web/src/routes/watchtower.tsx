import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ExternalLink } from "lucide-react";
import { api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { InlineAIActionCard } from "../components/ai-draft";
import { Select } from "../components/controls";
import {
	Button,
	Card,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	Tag,
	Time,
} from "../components/ui";

type Brief = ResponseOf<"/watchtower", "get">;
type Entry = Brief["timeline"][number];
type Digest = Brief["digests"][number];
type Projects = ResponseOf<"/projects", "get">;
type Days = "7" | "30" | "90";

const KIND_LABEL: Record<string, string> = {
	advisory_delta: "Advisory",
	kev_move: "KEV move",
	epss_move: "EPSS move",
	matched_news: "Matched news",
	unverified_news: "Unverified news",
};

function kindTone(kind: string): "ok" | "warn" | "err" | "outline" {
	if (kind === "unverified_news") return "warn";
	if (kind === "kev_move") return "err";
	if (kind === "matched_news") return "ok";
	return "outline";
}

function confidenceTone(confidence: string): "ok" | "warn" | "err" | "outline" {
	switch (confidence.toLowerCase()) {
		case "confirmed":
			return "ok";
		case "high":
			return "ok";
		case "medium":
			return "outline";
		case "unverified":
			return "warn";
		default:
			return "outline";
	}
}

function dateLabel(value: string): string {
	const date = new Date(`${value}T00:00:00Z`);
	if (Number.isNaN(date.getTime())) return value;
	return date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

function entryDate(entry: Entry): string {
	return entry.occurred_at.slice(0, 10);
}

export function WatchtowerPage() {
	const [days, setDays] = useState<Days>("30");
	const [projectId, setProjectId] = useState("");
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const params = new URLSearchParams({ days });
	if (projectId) params.set("project_id", projectId);
	const brief = useQuery({
		queryKey: ["watchtower", days, projectId],
		queryFn: () => api.get<Brief>(`/watchtower?${params.toString()}`),
	});

	const data = brief.data;
	const summary = data?.summary;
	const timeline = data?.timeline ?? [];
	const digests = data?.digests ?? [];
	const projectsList = projects.data?.projects ?? [];
	const grouped = new Map<string, Entry[]>();
	for (const entry of timeline) {
		const day = entryDate(entry);
		grouped.set(day, [...(grouped.get(day) ?? []), entry]);
	}

	const title = summary
		? summary.relevant_changes === 0
			? `No relevant changes in the last ${days} days.`
			: `${summary.relevant_changes.toLocaleString()} relevant ${summary.relevant_changes === 1 ? "change" : "changes"} in the last ${days} days: ${summary.advisory_changes} ${summary.advisory_changes === 1 ? "advisory" : "advisories"}, ${summary.kev_changes} KEV, ${summary.epss_changes} EPSS and ${summary.matched_news} matched news.`
		: "Watchtower threat watch.";

	return (
		<>
			<PageHeader
				title={title}
				desc={
					summary
						? `Changes are matched by explicit identifier against ${summary.affected_projects} scanned ${summary.affected_projects === 1 ? "repository" : "repositories"}. ${summary.unverified_news} ${summary.unverified_news === 1 ? "news item" : "news items"} without an identifier stay unverified and never create findings.`
						: "Per-tenant brief of relevant advisory deltas, KEV/EPSS moves and matched news."
				}
			/>
			<div className="stack-sm">
				<Card>
					<div className="row-actions watchtower-controls">
						<Segmented<Days>
							label="Time window"
							value={days}
							onChange={setDays}
							options={[
								{ id: "7", label: "7 days" },
								{ id: "30", label: "30 days" },
								{ id: "90", label: "90 days" },
							]}
						/>
						<label className="stack-xs watchtower-project">
							<span className="sr-only">Repository filter</span>
							<Select
								aria-label="Repository filter"
								value={projectId}
								onChange={(event) => setProjectId(event.target.value)}
							>
								<option value="">All repositories</option>
								{projectsList.map((project) => (
									<option key={project.id} value={project.id}>
										{project.repo_full_name || project.name}
									</option>
								))}
							</Select>
						</label>
					</div>
				</Card>

				{brief.isLoading ? (
					<PageLoading />
				) : brief.isError ? (
					<Notice tone="err">
						{apiErrorMessage(brief.error, "Could not load the Watchtower brief.")}{" "}
						<Button size="sm" onClick={() => void brief.refetch()}>
							Retry
						</Button>
					</Notice>
				) : (
					<>
						{digests.length > 0 && (
							<Card title="Digests" sub="Daily grouped summary of relevant changes in this window.">
								<div className="watchtower-digests">
									{digests.slice(0, 6).map((digest: Digest) => (
										<article key={digest.date} className="watchtower-digest">
											<header>
												<strong>{digest.headline}</strong>
												<span className="muted">{dateLabel(digest.date)}</span>
											</header>
											<p>{digest.summary || "No grouped change details."}</p>
										</article>
									))}
								</div>
							</Card>
						)}

						{timeline.length === 0 ? (
							<EmptyState
								title="No watchtower entries in this window."
								hint="Sync intelligence feeds or widen the window. News without an explicit CVE/GHSA identifier is never linked to findings."
							/>
						) : (
							<div className="watchtower-timeline">
								{[...grouped.entries()].map(([day, entries]) => (
									<section key={day} className="watchtower-day" aria-label={`Changes on ${day}`}>
										<h2>{dateLabel(day)}</h2>
										<div className="watchtower-entries">
											{entries.map((entry) => (
												<article
													key={`${entry.kind}:${entry.id}`}
													className="watchtower-entry"
													data-testid={`watchtower-entry-${entry.kind}`}
												>
													<header className="watchtower-entry-head">
														<div className="row-actions">
															<Tag tone={kindTone(entry.kind)}>
																{KIND_LABEL[entry.kind] ?? entry.kind}
															</Tag>
															<Tag tone={confidenceTone(entry.confidence)}>{entry.confidence}</Tag>
															{entry.kind === "unverified_news" && (
																<Tag
																	tone="warn"
																	title="No explicit identifier match to any finding"
																>
																	Unverified
																</Tag>
															)}
														</div>
														<Time value={entry.occurred_at} />
													</header>
													<h3>{entry.title}</h3>
													<p>{entry.summary}</p>
													<div className="row-actions watchtower-entry-meta">
														{entry.identifiers.map((identifier) => (
															<code key={identifier}>{identifier}</code>
														))}
														{entry.projects.map((project) => (
															<Link
																key={project.id}
																className="link"
																to={`/projects/${project.id}`}
															>
																{project.name}
															</Link>
														))}
														<Tag tone="outline">{entry.source_key}</Tag>
														{entry.match_basis && (
															<span className="muted">
																basis: {entry.match_basis.replaceAll("_", " ")}
															</span>
														)}
														{entry.evidence_url && /^https?:\/\//i.test(entry.evidence_url) && (
															<a
																className="link"
																href={entry.evidence_url}
																target="_blank"
																rel="noreferrer"
															>
																Evidence <ExternalLink size={12} aria-hidden="true" />
															</a>
														)}
													</div>
												</article>
											))}
										</div>
									</section>
								))}
							</div>
						)}
					</>
				)}
				<InlineAIActionCard
					surface="Watchtower"
					defaultQuestion="Summarize recent matched advisory changes"
				/>
			</div>
		</>
	);
}
