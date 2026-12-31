import { useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink, Moon, Sun } from "lucide-react";
import { BRAND, BrandMark, Knight } from "../components/brand";
import { Button, Card, Notice, PageLoading, Tag, useTheme } from "../components/ui";
import { APIError, api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";

type PublicGateResponse = ResponseOf<"/public/gates/{id}", "get">;
type GateDetailResponse = ResponseOf<"/gates/{id}", "get">;
type GatePayload = PublicGateResponse | GateDetailResponse;
type Gate = GatePayload["gate"];
type Project = GatePayload["project"];

function shortSHA(sha: string): string {
	return sha.length > 12 ? sha.slice(0, 12) : sha;
}

function verdictTone(verdict: string): "ok" | "warn" | "err" {
	if (verdict === "pass") return "ok";
	if (verdict === "warn") return "warn";
	return "err";
}

function verdictHeadline(verdict: string): string {
	if (verdict === "pass") return "Policy gate passed.";
	if (verdict === "warn") return "Policy gate warned.";
	return "Policy gate failed.";
}

function sectionLabel(scope: string): string {
	switch (scope) {
		case "project":
			return "Project public view";
		case "repository":
			return "Repository public view";
		case "github_account":
			return "GitHub account public view";
		default:
			return "Policy gate";
	}
}

function violationText(v: Record<string, unknown>): string {
	const text =
		(v.message as string) ||
		(v.detail as string) ||
		(v.rule as string) ||
		(v.code as string) ||
		JSON.stringify(v);
	return text.length > 320 ? `${text.slice(0, 317)}…` : text;
}

function PublicTopBar({ publicId }: { publicId?: string }) {
	const { user } = useAuth();
	const location = useLocation();
	const [theme, toggleTheme] = useTheme();
	return (
		<header className="public-top">
			<a className="public-brand" href="/welcome">
				<BrandMark size={28} />
				<span>{BRAND}</span>
			</a>
			<div className="public-top-actions">
				{publicId && (
					<Link className="btn btn-sm" to={`/public/${publicId}`}>
						All shared gates
					</Link>
				)}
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
					<Link className="btn btn-sm" to={`/login?next=${encodeURIComponent(location.pathname)}`}>
						Sign in
					</Link>
				)}
			</div>
		</header>
	);
}

function PullRequestCard({ gate }: { gate: Gate }) {
	const pr = gate.pr;
	return (
		<Card
			title="Pull request"
			sub={pr ? `Reference for this gate evaluation` : "No pull request reference recorded"}
		>
			<div className="pad stack-sm">
				{pr ? (
					<>
						<div className="row-actions public-pr-head">
							<strong className="public-pr-number">#{pr.number}</strong>
							<Tag tone={pr.merged ? "ok" : pr.state === "open" ? "live" : "outline"}>
								{pr.merged ? "merged" : pr.state || "unknown"}
							</Tag>
						</div>
						<h2 className="public-pr-title">{pr.title || `Pull request #${pr.number}`}</h2>
						<dl className="public-kv">
							{pr.author && (
								<>
									<dt>Author</dt>
									<dd>@{pr.author}</dd>
								</>
							)}
							{pr.base_ref && (
								<>
									<dt>Base</dt>
									<dd>
										<code>{pr.base_ref}</code>
									</dd>
								</>
							)}
							{pr.head_ref && (
								<>
									<dt>Head</dt>
									<dd>
										<code>{pr.head_ref}</code>
									</dd>
								</>
							)}
						</dl>
						{pr.url && (
							<a className="link public-ext" href={pr.url} target="_blank" rel="noreferrer">
								Open pull request #{pr.number} on the forge
								<ExternalLink size={13} strokeWidth={1.8} aria-hidden="true" />
							</a>
						)}
					</>
				) : (
					<p className="note">
						This evaluation was linked to commit{" "}
						<code>{shortSHA(gate.commit_sha) || "unknown"}</code> without a pull request number. The
						gate result is still specific to this evaluation.
					</p>
				)}
			</div>
		</Card>
	);
}

function ProjectCard({ project }: { project: Project }) {
	return (
		<Card title="Repository" sub="Project identity for this gate">
			<div className="pad stack-sm">
				<p className="public-repo-name">
					<strong>{project.repo_full_name || project.name}</strong>
				</p>
				<dl className="public-kv">
					{project.provider && (
						<>
							<dt>Provider</dt>
							<dd>{project.provider}</dd>
						</>
					)}
					{project.default_branch && (
						<>
							<dt>Default branch</dt>
							<dd>
								<code>{project.default_branch}</code>
							</dd>
						</>
					)}
				</dl>
				{project.repo_url && (
					<a className="link public-ext" href={project.repo_url} target="_blank" rel="noreferrer">
						Open repository
						<ExternalLink size={13} strokeWidth={1.8} aria-hidden="true" />
					</a>
				)}
			</div>
		</Card>
	);
}

function EvidenceCard({ gate }: { gate: Gate }) {
	const violations = gate.violations ?? [];
	return (
		<Card
			title="Evidence"
			sub={
				gate.evidence_redacted
					? gate.evidence_reason === "confidential"
						? "Redacted by confidential disclosure policy"
						: "Not included in this public view"
					: `${violations.length} recorded ${violations.length === 1 ? "item" : "items"}`
			}
		>
			<div className="pad stack-sm">
				{gate.evidence_redacted ? (
					<Notice tone="warn">
						{gate.evidence_reason === "confidential"
							? "Confidential disclosure keeps package names, advisory IDs and violation details out of this public share. The verdict and reference metadata remain visible."
							: "The owner of this public view chose not to include violation evidence."}
					</Notice>
				) : violations.length === 0 ? (
					<p className="note">No violations or warnings were recorded for this evaluation.</p>
				) : (
					<ul className="public-evidence-list">
						{violations.map((raw, index) => {
							const v = raw as Record<string, unknown>;
							const kind = String(v.kind ?? v.type ?? v.severity ?? "violation");
							const level = String(v.level ?? "");
							return (
								<li key={index} className="public-evidence-item">
									<div className="row-actions">
										<Tag tone={level === "warning" ? "warn" : "err"}>{level || kind}</Tag>
										{level && kind !== level && <span className="mono">{kind}</span>}
									</div>
									<p>{violationText(v)}</p>
								</li>
							);
						})}
					</ul>
				)}
			</div>
		</Card>
	);
}

export function PublicGatePage() {
	const { id = "" } = useParams();
	const { user, loading } = useAuth();
	const [retryKey, setRetryKey] = useState(0);
	const query = useQuery({
		queryKey: ["gate", id, user ? "auth" : "public", retryKey],
		queryFn: () =>
			user
				? api.get<GateDetailResponse>(`/gates/${encodeURIComponent(id)}`)
				: api.get<PublicGateResponse>(`/public/gates/${encodeURIComponent(id)}`),
		enabled: id.length > 0 && !loading,
		retry: false,
	});
	const data = query.data;
	const view = data && "view" in data ? data.view : undefined;
	const notPublic = query.error instanceof APIError && query.error.status === 404 && !user;
	const missing = query.error instanceof APIError && query.error.status === 404 && user;
	const gate = data?.gate;
	const project = data?.project;

	return (
		<div className="public-shell">
			<PublicTopBar publicId={view?.public_id} />
			<main className="public-main" id="main-content">
				{loading || query.isLoading ? (
					<PageLoading />
				) : notPublic ? (
					<section className="public-missing" data-testid="gate-not-public">
						<Knight size={96} calm />
						<h1>This gate result is not public.</h1>
						<p>
							The project owner has not enabled a public view for this gate. Sign in to {BRAND} to
							open it with your account.
						</p>
						<Link
							className="btn btn-primary"
							to={`/login?next=${encodeURIComponent(`/gates/${id}`)}`}
						>
							Sign in to view this gate
						</Link>
					</section>
				) : missing ? (
					<section className="public-missing">
						<Knight size={96} calm />
						<h1>Gate evaluation not found.</h1>
						<p>
							This evaluation does not exist in your organization or you do not have access to it.
						</p>
						<Link className="btn" to="/">
							Back to console
						</Link>
					</section>
				) : query.isError || !gate || !project ? (
					<Notice tone="err">
						{apiErrorMessage(query.error, "Could not load this gate evaluation.")}{" "}
						<Button size="sm" onClick={() => setRetryKey((n) => n + 1)}>
							Retry
						</Button>
					</Notice>
				) : (
					<article className="public-article" data-testid="public-gate-page">
						<header className="public-hero">
							<p className="public-eyebrow">
								{view ? sectionLabel(view.scope) : "Policy gate evaluation"}
								{view?.title ? ` · ${view.title}` : ""}
							</p>
							<h1>{verdictHeadline(gate.verdict)}</h1>
							<p className="public-lede">
								{view?.subtitle ||
									`Evaluation of ${project.repo_full_name || project.name} against the organization dependency policy.`}
							</p>
							<div className="row-actions public-verdict-row">
								<Tag tone={verdictTone(gate.verdict)} dot>
									{gate.verdict}
								</Tag>
								<span className="mono">commit {shortSHA(gate.commit_sha) || "—"}</span>
								<span className="muted">
									evaluated {new Date(gate.evaluated_at).toLocaleString()}
								</span>
							</div>
						</header>

						<Card
							title="Gate verdict"
							sub={`Policy revision ${gate.policy_revision}`}
							actions={<Tag tone={verdictTone(gate.verdict)}>{gate.verdict}</Tag>}
						>
							<div className="pad stack-sm">
								<div className="figures public-figures">
									<div
										className="figure"
										data-tone={
											gate.verdict === "fail" ? "err" : gate.verdict === "pass" ? "ok" : undefined
										}
									>
										<span>Verdict</span>
										<strong className="figure-text">{gate.verdict}</strong>
									</div>
									<div className="figure">
										<span>Violations</span>
										<strong>{gate.violation_count}</strong>
									</div>
									<div className="figure">
										<span>Warnings</span>
										<strong>{gate.warning_count}</strong>
									</div>
									<div className="figure">
										<span>Revision</span>
										<strong>{gate.policy_revision}</strong>
									</div>
								</div>
								<dl className="public-kv">
									<dt>Commit</dt>
									<dd>
										<code title={gate.commit_sha}>{gate.commit_sha || "not recorded"}</code>
									</dd>
									<dt>Evaluation</dt>
									<dd>
										<code>{gate.id}</code>
									</dd>
									{view?.expires_at && (
										<>
											<dt>Public view expires</dt>
											<dd>{new Date(view.expires_at).toLocaleString()}</dd>
										</>
									)}
								</dl>
							</div>
						</Card>

						<div className="public-grid">
							<PullRequestCard gate={gate} />
							<ProjectCard project={project} />
						</div>
						<EvidenceCard gate={gate} />

						{view && (
							<p className="public-footnote">
								This page is a specific gate evaluation.{" "}
								<Link className="link" to={`/public/${view.public_id}`}>
									Browse all shared gates in this view
								</Link>
								.
							</p>
						)}
					</article>
				)}
			</main>
			<footer className="public-foot">
				<span>
					{BRAND} policy gate result. Shared links are opt-in and can be disabled or expired at any
					time.
				</span>
				<a href="/welcome">About {BRAND}</a>
			</footer>
		</div>
	);
}
