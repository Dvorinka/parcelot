import { useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink, Moon, Sun } from "lucide-react";
import { BRAND, BrandMark, Knight } from "../components/brand";
import { Button, Card, Notice, PageLoading, Tag, useTheme } from "../components/ui";
import { APIError, api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";

type PublicViewResponse = ResponseOf<"/public/views/{public_id}", "get">;
type ViewInfo = PublicViewResponse["view"];
type Project = PublicViewResponse["projects"][number];
type Gate = Project["gates"][number];

function shortSHA(sha: string): string {
	return sha.length > 10 ? sha.slice(0, 10) : sha;
}

function verdictTone(verdict: string): "ok" | "warn" | "err" {
	if (verdict === "pass") return "ok";
	if (verdict === "warn") return "warn";
	return "err";
}

function scopeLabel(scope: string): string {
	switch (scope) {
		case "project":
			return "Project public view";
		case "repository":
			return "Repository public view";
		case "github_account":
			return "GitHub account public view";
		default:
			return "Public view";
	}
}

type ViewSection = ViewInfo["sections"][number];

function hasSection(view: ViewInfo, section: ViewSection): boolean {
	return view.sections.includes(section);
}

function GateRow({ gate, showPr }: { gate: Gate; showPr: boolean }) {
	return (
		<li className="public-gate-row" data-testid={`public-gate-${gate.id}`}>
			<div className="public-gate-row-main">
				<Tag tone={verdictTone(gate.verdict)} dot>
					{gate.verdict}
				</Tag>
				<span className="mono">commit {shortSHA(gate.commit_sha) || "—"}</span>
				{showPr && gate.pr && (
					<span className="public-gate-pr">
						#{gate.pr.number} {gate.pr.title}
					</span>
				)}
				<span className="muted">{new Date(gate.evaluated_at).toLocaleString()}</span>
			</div>
			<Link className="link" to={`/gates/${gate.id}`}>
				Open gate
			</Link>
		</li>
	);
}

function ProjectCard({ project, view }: { project: Project; view: ViewInfo }) {
	const showHistory = hasSection(view, "history");
	const showPr = hasSection(view, "pull_request");
	const gates = project.gates ?? [];
	const latest = project.latest_gate ?? gates[0];
	return (
		<Card
			title={project.repo_full_name || project.name}
			sub={
				project.provider
					? `${project.provider}${project.default_branch ? ` · ${project.default_branch}` : ""}`
					: "Repository gate history"
			}
			actions={
				latest ? (
					<Tag tone={verdictTone(latest.verdict)}>{latest.verdict}</Tag>
				) : (
					<Tag>no gates</Tag>
				)
			}
		>
			<div className="pad stack-sm">
				<div className="row-actions public-repo-actions">
					{project.repo_url && (
						<a className="link public-ext" href={project.repo_url} target="_blank" rel="noreferrer">
							Repository
							<ExternalLink size={13} strokeWidth={1.8} aria-hidden="true" />
						</a>
					)}
					{latest && (
						<Link className="btn btn-sm" to={`/gates/${latest.id}`}>
							Latest gate: {latest.verdict}
						</Link>
					)}
				</div>
				{gates.length === 0 ? (
					<p className="note">
						No policy gate evaluations have been recorded for this repository yet.
					</p>
				) : showHistory ? (
					<ul className="public-gate-list">
						{gates.map((gate) => (
							<GateRow key={gate.id} gate={gate} showPr={showPr} />
						))}
					</ul>
				) : latest ? (
					<ul className="public-gate-list">
						<GateRow gate={latest} showPr={showPr} />
					</ul>
				) : null}
			</div>
		</Card>
	);
}

export function PublicViewPage() {
	const { publicId = "" } = useParams();
	const { user } = useAuth();
	const location = useLocation();
	const [theme, toggleTheme] = useTheme();
	const [retryKey, setRetryKey] = useState(0);
	const query = useQuery({
		queryKey: ["public-view", publicId, retryKey],
		queryFn: () => api.get<PublicViewResponse>(`/public/views/${encodeURIComponent(publicId)}`),
		enabled: publicId.length > 0,
		retry: false,
	});
	const data = query.data;
	const view = data?.view;
	const summary = data?.summary;
	const projects = data?.projects ?? [];
	const missing = query.error instanceof APIError && query.error.status === 404;
	return (
		<div className="public-shell">
			<header className="public-top">
				<a className="public-brand" href="/welcome">
					<BrandMark size={28} />
					<span>{BRAND}</span>
				</a>
				<div className="public-top-actions">
					<button
						type="button"
						className="iconbtn"
						aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
						title={theme === "paper" ? "Dark theme" : "Light theme"}
						onClick={toggleTheme}
					>
						{theme === "paper" ? (
							<Moon size={16} strokeWidth={1.8} aria-hidden="true" />
						) : (
							<Sun size={16} strokeWidth={1.8} aria-hidden="true" />
						)}
					</button>
					{user ? (
						<Link className="btn btn-sm" to="/">
							Open console
						</Link>
					) : (
						<Link
							className="btn btn-sm"
							to={`/login?next=${encodeURIComponent(location.pathname)}`}
						>
							Sign in
						</Link>
					)}
				</div>
			</header>
			<main className="public-main" id="main-content">
				{query.isLoading ? (
					<PageLoading />
				) : missing ? (
					<section className="public-missing" data-testid="public-view-missing">
						<Knight size={96} calm />
						<h1>This public view is not available.</h1>
						<p>The link may have been disabled, expired, or deleted by the workspace owner.</p>
						{user ? (
							<Link className="btn" to="/">
								Back to console
							</Link>
						) : (
							<Link className="btn" to="/login">
								Sign in to {BRAND}
							</Link>
						)}
					</section>
				) : query.isError || !data || !view || !summary ? (
					<Notice tone="err">
						{apiErrorMessage(query.error, "Could not load this public view.")}{" "}
						<Button size="sm" onClick={() => setRetryKey((n) => n + 1)}>
							Retry
						</Button>
					</Notice>
				) : (
					<article className="public-article" data-testid="public-view-page">
						<header className="public-hero">
							<p className="public-eyebrow">{scopeLabel(view.scope)}</p>
							<h1>{view.title || "Parcelot policy gates"}</h1>
							<p className="public-lede">
								{view.subtitle || "Shared policy gate results from Parcelot."}
							</p>
							{view.expires_at && (
								<p className="muted public-expiry">
									This shared view expires {new Date(view.expires_at).toLocaleString()}.
								</p>
							)}
						</header>

						<div className="public-summary-grid" role="group" aria-label="Public view summary">
							<div className="public-summary-card">
								<span>Repositories</span>
								<strong>{summary.projects.toLocaleString()}</strong>
							</div>
							<div className="public-summary-card">
								<span>Gate evaluations</span>
								<strong>{summary.gates.toLocaleString()}</strong>
							</div>
							<div className="public-summary-card">
								<span>Passing</span>
								<strong>{summary.passing.toLocaleString()}</strong>
							</div>
							<div className="public-summary-card">
								<span>Failing</span>
								<strong>{summary.failing.toLocaleString()}</strong>
							</div>
						</div>

						{projects.length === 0 ? (
							<Card>
								<EmptyProjects />
							</Card>
						) : (
							<div className="public-projects">
								{projects.map((project) => (
									<ProjectCard
										key={project.repo_full_name || project.name}
										project={project}
										view={view}
									/>
								))}
							</div>
						)}

						<p className="public-footnote">
							Shared by {BRAND} with an opt-in public view. Evidence follows the repository
							disclosure policy; confidential repositories hide violation detail.
						</p>
					</article>
				)}
			</main>
			<footer className="public-foot">
				<span>
					{BRAND} policy gate results. Shared links are opt-in and can be disabled or expired at any
					time.
				</span>
				<a href="/welcome">About {BRAND}</a>
			</footer>
		</div>
	);
}

function EmptyProjects() {
	return (
		<div className="pad public-empty">
			<Knight size={72} calm />
			<h2>No repositories in this view yet.</h2>
			<p className="note">
				Repository gate results appear here after a policy evaluation is recorded.
			</p>
		</div>
	);
}
