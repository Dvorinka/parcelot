import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Button, Card, CopyButton, EmptyState, Input, Notice, Tag } from "../ui";
import { APIError, api, apiErrorMessage, type ResponseOf } from "../../lib/api";
import { Select } from "../controls";

type ViewsResponse = ResponseOf<"/public-views", "get">;
type PublicView = ViewsResponse["views"][number];
type ProjectsResponse = ResponseOf<"/projects", "get">;
type ConnectionsResponse = ResponseOf<"/connections", "get">;

type Scope = "project" | "repository" | "github_account";

const SECTION_OPTIONS: { id: string; label: string; hint: string }[] = [
	{ id: "verdict", label: "Verdict", hint: "Verdict, counts and policy revision" },
	{
		id: "pull_request",
		label: "Pull request reference",
		hint: "PR number, title, author, branches and link",
	},
	{
		id: "evidence",
		label: "Violation evidence",
		hint: "Redacted automatically for confidential repositories",
	},
	{
		id: "repository",
		label: "Repository metadata",
		hint: "Provider, default branch and repository link",
	},
	{ id: "history", label: "Gate history", hint: "Recent evaluations beyond the latest gate" },
];

function toLocalInput(iso?: string | null): string {
	if (!iso) return "";
	const date = new Date(iso);
	if (Number.isNaN(date.getTime())) return "";
	return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function fromLocalInput(value: string): string {
	if (!value) return "";
	const date = new Date(value);
	if (Number.isNaN(date.getTime())) return "";
	return date.toISOString();
}

function publicURL(view: PublicView): string {
	if (view.public_url) return view.public_url;
	const origin = typeof window !== "undefined" ? window.location.origin : "";
	return `${origin}/public/${view.public_id}`;
}

function scopeLabel(scope: Scope): string {
	if (scope === "repository") return "Repository";
	if (scope === "github_account") return "GitHub account";
	return "Project";
}

function targetLabel(view: PublicView): string {
	if (view.scope === "project") return view.repo_full_name || view.scope_key;
	if (view.scope === "repository") return view.repo_full_name || view.scope_key;
	return view.account_login || view.scope_key;
}

function ViewCard({ view }: { view: PublicView }) {
	const qc = useQueryClient();
	const [title, setTitle] = useState(view.title);
	const [subtitle, setSubtitle] = useState(view.subtitle);
	const [sections, setSections] = useState<string[]>(view.sections ?? []);
	const [expires, setExpires] = useState(toLocalInput(view.expires_at));
	const [saved, setSaved] = useState(false);
	const update = useMutation({
		mutationFn: (patch: Record<string, unknown>) =>
			api.put<{ view: PublicView }>(`/public-views/${view.id}`, patch),
		onSuccess: () => {
			setSaved(true);
			void qc.invalidateQueries({ queryKey: ["public-views"] });
		},
	});
	const remove = useMutation({
		mutationFn: () => api.delete<void>(`/public-views/${view.id}`),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["public-views"] }),
	});
	const error = update.error ?? remove.error;
	const toggleSection = (id: string) => {
		if (id === "verdict") return;
		setSections((current) =>
			current.includes(id) ? current.filter((s) => s !== id) : [...current, id],
		);
	};
	const save = () => {
		setSaved(false);
		update.mutate({
			title,
			subtitle,
			sections,
			expires_at: fromLocalInput(expires),
		});
	};
	return (
		<Card
			title={`${scopeLabel(view.scope as Scope)} · ${targetLabel(view)}`}
			sub={view.enabled ? "Public access is enabled for this view." : "Private until enabled."}
			actions={
				<Tag tone={view.enabled ? "ok" : "outline"}>{view.enabled ? "public" : "private"}</Tag>
			}
			testId={`public-view-card-${view.id}`}
		>
			<div className="pad stack-sm">
				<label className="check">
					<input
						type="checkbox"
						checked={view.enabled}
						disabled={update.isPending}
						onChange={(e) => {
							setSaved(false);
							update.mutate({ enabled: e.target.checked });
						}}
					/>
					Enable public access for non-authenticated visitors
				</label>
				<div className="grid-2">
					<label className="field">
						Title
						<Input
							value={title}
							maxLength={120}
							onChange={(e) => setTitle(e.target.value)}
							aria-label={`Title for ${targetLabel(view)}`}
						/>
					</label>
					<label className="field">
						Subtitle
						<Input
							value={subtitle}
							maxLength={400}
							onChange={(e) => setSubtitle(e.target.value)}
							aria-label={`Subtitle for ${targetLabel(view)}`}
						/>
					</label>
				</div>
				<fieldset className="public-sections-fieldset">
					<legend className="section-label">Visible sections</legend>
					<div className="public-sections-grid">
						{SECTION_OPTIONS.map((option) => (
							<label key={option.id} className="check">
								<input
									type="checkbox"
									checked={option.id === "verdict" || sections.includes(option.id)}
									disabled={option.id === "verdict"}
									onChange={() => toggleSection(option.id)}
								/>
								<span>
									{option.label}
									<small className="muted"> · {option.hint}</small>
								</span>
							</label>
						))}
					</div>
				</fieldset>
				<div className="grid-2">
					<label className="field">
						Expires at (optional)
						<Input
							type="datetime-local"
							value={expires}
							onChange={(e) => setExpires(e.target.value)}
							aria-label={`Expiry for ${targetLabel(view)}`}
						/>
					</label>
					<div className="field">
						Public link
						<div className="row-actions">
							<code className="public-link-code">{publicURL(view)}</code>
							<CopyButton value={publicURL(view)} label="Copy link" />
						</div>
					</div>
				</div>
				<div className="row-actions">
					<Button variant="primary" size="sm" disabled={update.isPending} onClick={save}>
						{update.isPending ? "Saving…" : "Save changes"}
					</Button>
					<Link
						className="btn btn-sm"
						to={`/public/${view.public_id}`}
						target="_blank"
						rel="noreferrer"
					>
						Open public view
					</Link>
					<Button
						variant="danger"
						size="sm"
						disabled={remove.isPending}
						onClick={() => {
							if (window.confirm("Delete this public view and revoke its link?")) remove.mutate();
						}}
					>
						{remove.isPending ? "Deleting…" : "Delete"}
					</Button>
					{saved && !update.isPending && <Notice tone="ok">Saved.</Notice>}
				</div>
				{error && (
					<Notice tone="err">{apiErrorMessage(error, "Could not update this public view.")}</Notice>
				)}
			</div>
		</Card>
	);
}

export function PublicViewsPanel({
	projectId,
	compact = false,
}: {
	projectId?: string;
	compact?: boolean;
}) {
	const qc = useQueryClient();
	const [scope, setScope] = useState<Scope>("project");
	const [target, setTarget] = useState(projectId ?? "");
	const [title, setTitle] = useState("");
	const [subtitle, setSubtitle] = useState("");
	const [enabled, setEnabled] = useState(false);
	const [createError, setCreateError] = useState("");
	const views = useQuery({
		queryKey: ["public-views"],
		queryFn: () => api.get<ViewsResponse>("/public-views"),
		retry: false,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<ProjectsResponse>("/projects"),
		enabled: !compact,
	});
	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<ConnectionsResponse>("/connections"),
		enabled: !compact,
	});
	const create = useMutation({
		mutationFn: () => {
			const body: Record<string, unknown> = {
				scope: compact ? "project" : scope,
				enabled,
				...(title.trim() ? { title: title.trim() } : {}),
				...(subtitle.trim() ? { subtitle: subtitle.trim() } : {}),
			};
			if (body.scope === "project") body.project_id = compact ? projectId : target;
			if (body.scope === "repository") body.repo_full_name = target;
			if (body.scope === "github_account") body.account_login = target;
			return api.post<{ view: PublicView }>("/public-views", body);
		},
		onSuccess: () => {
			setCreateError("");
			setTitle("");
			setSubtitle("");
			setEnabled(false);
			if (compact) setTarget(projectId ?? "");
			void qc.invalidateQueries({ queryKey: ["public-views"] });
		},
		onError: (err) => {
			setCreateError(err instanceof APIError ? err.message : "Could not create the public view.");
		},
	});

	if (views.isLoading) return null;
	if (views.isError) {
		return (
			<Notice tone="err">{apiErrorMessage(views.error, "Could not load public views.")}</Notice>
		);
	}
	const allViews = views.data?.views ?? [];
	const visibleViews = compact
		? allViews.filter((v) => v.scope === "project" && v.project_id === projectId)
		: allViews;
	const projectRows = projects.data?.projects ?? [];
	const repoOptions = Array.from(
		new Set(
			projectRows.map((p) => p.repo_full_name).filter((name): name is string => Boolean(name)),
		),
	).sort();
	const accountOptions = Array.from(
		new Set(
			(connections.data?.connections ?? [])
				.filter((c) => c.provider === "github" && c.account_login)
				.map((c) => c.account_login as string),
		),
	).sort();
	const targetOptions =
		scope === "project"
			? projectRows.map((p) => ({
					value: p.id,
					label: p.repo_full_name || p.name || p.id,
				}))
			: scope === "repository"
				? repoOptions.map((repo) => ({ value: repo, label: repo }))
				: accountOptions.map((login) => ({ value: login, label: login }));

	return (
		<div className="stack-sm" data-testid="public-views-panel">
			{compact && (
				<Notice>
					Project-specific controls for this repository.{" "}
					<Link className="link" to="/settings?tab=public">
						Manage repository and GitHub account public views in Settings
					</Link>
					.
				</Notice>
			)}
			{!compact && (
				<Card
					title="Add or reuse a public view"
					sub="Choose a scope, then customize and enable it. Public views are private until explicitly enabled and can expire automatically."
				>
					<div className="pad stack-sm">
						<div className="grid-2">
							<label className="field">
								Scope
								<Select
									value={scope}
									aria-label="Public view scope"
									onChange={(e) => {
										setScope(e.target.value as Scope);
										setTarget("");
									}}
								>
									<option value="project">Project</option>
									<option value="repository">Repository (all matching projects)</option>
									<option value="github_account">GitHub account (all linked projects)</option>
								</Select>
							</label>
							<label className="field">
								Target
								<Select
									value={target}
									aria-label="Public view target"
									onChange={(e) => setTarget(e.target.value)}
								>
									<option value="">Select a target</option>
									{targetOptions.map((option) => (
										<option key={option.value} value={option.value}>
											{option.label}
										</option>
									))}
								</Select>
							</label>
						</div>
						<div className="grid-2">
							<label className="field">
								Title (optional)
								<Input
									value={title}
									maxLength={120}
									placeholder="Parcelot public gate view"
									onChange={(e) => setTitle(e.target.value)}
								/>
							</label>
							<label className="field">
								Subtitle (optional)
								<Input
									value={subtitle}
									maxLength={400}
									placeholder="Policy gate results shared from Parcelot."
									onChange={(e) => setSubtitle(e.target.value)}
								/>
							</label>
						</div>
						<label className="check">
							<input
								type="checkbox"
								checked={enabled}
								onChange={(e) => setEnabled(e.target.checked)}
							/>
							Enable immediately for non-authenticated visitors
						</label>
						<div className="row-actions">
							<Button
								variant="primary"
								size="sm"
								disabled={create.isPending || !target}
								onClick={() => create.mutate()}
							>
								{create.isPending ? "Saving…" : "Create public view"}
							</Button>
						</div>
						{createError && <Notice tone="err">{createError}</Notice>}
					</div>
				</Card>
			)}
			{compact && visibleViews.length === 0 && (
				<Card
					title="Create project public view"
					sub="Share this project's policy gate results without sign-in. Private until enabled."
				>
					<div className="pad stack-sm">
						<div className="grid-2">
							<label className="field">
								Title (optional)
								<Input
									value={title}
									maxLength={120}
									placeholder="Parcelot public gate view"
									onChange={(e) => setTitle(e.target.value)}
								/>
							</label>
							<label className="field">
								Subtitle (optional)
								<Input
									value={subtitle}
									maxLength={400}
									placeholder="Policy gate results shared from Parcelot."
									onChange={(e) => setSubtitle(e.target.value)}
								/>
							</label>
						</div>
						<label className="check">
							<input
								type="checkbox"
								checked={enabled}
								onChange={(e) => setEnabled(e.target.checked)}
							/>
							Enable immediately for non-authenticated visitors
						</label>
						<div className="row-actions">
							<Button
								variant="primary"
								size="sm"
								disabled={create.isPending || !projectId}
								onClick={() => create.mutate()}
							>
								{create.isPending ? "Saving…" : "Create project public view"}
							</Button>
						</div>
						{createError && <Notice tone="err">{createError}</Notice>}
					</div>
				</Card>
			)}
			{visibleViews.length === 0 ? (
				<Card>
					<EmptyState
						title={compact ? "No public view for this project" : "No public views yet"}
						hint={
							compact
								? "Create a project-specific public view to share this project's policy gate results without sign-in."
								: "Create a project, repository, or GitHub account view to share policy gate results with non-authenticated visitors."
						}
					/>
				</Card>
			) : (
				visibleViews.map((view) => <ViewCard key={view.id} view={view} />)
			)}
		</div>
	);
}
