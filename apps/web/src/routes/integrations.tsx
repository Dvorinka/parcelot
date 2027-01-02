import { confirmDialog } from "../components/controls";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	StatusTag,
	Table,
	Time,
} from "../components/ui";
import { ConnectorsPanel } from "../components/integrations/connectors-panel";
import { RegistriesPanel } from "../components/integrations/registries-panel";
import { WebhookInspector } from "../components/integrations/webhook-inspector";
import { APIError, api, type ResponseOf } from "../lib/api";

type Connections = ResponseOf<"/connections", "get">;
type Connection = Connections["connections"][number];
type Exclusions = ResponseOf<"/project-exclusions", "get">;
type OAuthProviders = ResponseOf<"/oauth/providers", "get">;
type ProviderConnectWrite = ResponseOf<"/connections/provider", "post">;
type Apps = ResponseOf<"/github-app/status", "get">;
type Manifest = ResponseOf<"/github-app/manifest", "get">;
type AutomationPolicies = ResponseOf<"/automation/policies", "get">;

async function connectGitHubApp(shared: boolean): Promise<void> {
	const query = shared ? "?shared=true&public=true" : "";
	const data = await api.get<Manifest>(`/github-app/manifest${query}`);
	const form = document.createElement("form");
	form.method = "post";
	form.action = data.url;
	const input = document.createElement("input");
	input.type = "hidden";
	input.name = "manifest";
	input.value = JSON.stringify(data.manifest);
	form.appendChild(input);
	document.body.appendChild(form);
	form.submit();
}

type TokenProvider =
	| "github-pat"
	| "gitlab"
	| "gitea"
	| "forgejo"
	| "bitbucket"
	| "azuredevops"
	| "git";

const PROVIDER_DEFAULTS: Record<
	TokenProvider,
	{
		label: string;
		defaultBaseURL: string;
		placeholderURL: string;
		tokenHint: string;
		envHint: string;
		webhookHeader: string;
		oauth: boolean;
		needsUsername: boolean;
		usernamePlaceholder?: string;
	}
> = {
	"github-pat": {
		label: "GitHub PAT",
		defaultBaseURL: "https://api.github.com",
		placeholderURL: "https://api.github.com",
		tokenHint:
			"Fine-grained or classic Personal Access Token with read-only Contents and Metadata access.",
		envHint: "",
		webhookHeader: "X-Hub-Signature-256",
		oauth: false,
		needsUsername: false,
	},
	gitlab: {
		label: "GitLab",
		defaultBaseURL: "https://gitlab.com",
		placeholderURL: "https://gitlab.com",
		tokenHint: "Personal or Group Access Token with read_api scope.",
		envHint: "PARCELOT_GITLAB_CLIENT_ID / PARCELOT_GITLAB_CLIENT_SECRET",
		webhookHeader: "X-Gitlab-Token",
		oauth: true,
		needsUsername: false,
	},
	gitea: {
		label: "Gitea",
		defaultBaseURL: "",
		placeholderURL: "https://gitea.example.com",
		tokenHint: "Personal Access Token with read:repository, read:user, and read:organization.",
		envHint: "PARCELOT_GITEA_URL / PARCELOT_GITEA_CLIENT_ID / PARCELOT_GITEA_CLIENT_SECRET",
		webhookHeader: "X-Gitea-Signature (HMAC-SHA256)",
		oauth: true,
		needsUsername: false,
	},
	forgejo: {
		label: "Forgejo",
		defaultBaseURL: "https://codeberg.org",
		placeholderURL: "https://codeberg.org",
		tokenHint: "Personal Access Token with read:repository and read:user scopes.",
		envHint: "PARCELOT_FORGEJO_URL / PARCELOT_FORGEJO_CLIENT_ID / PARCELOT_FORGEJO_CLIENT_SECRET",
		webhookHeader: "X-Forgejo-Signature (HMAC-SHA256)",
		oauth: true,
		needsUsername: false,
	},
	bitbucket: {
		label: "Bitbucket",
		defaultBaseURL: "https://api.bitbucket.org/2.0",
		placeholderURL: "https://api.bitbucket.org/2.0",
		tokenHint:
			"Repository API token or app password with Repository read; pairs with the Bitbucket username below.",
		envHint: "",
		webhookHeader: "X-Hub-Signature-256 / X-Hub-Signature",
		oauth: false,
		needsUsername: true,
		usernamePlaceholder: "Bitbucket username / account ID",
	},
	azuredevops: {
		label: "Azure DevOps",
		defaultBaseURL: "https://dev.azure.com",
		placeholderURL: "https://dev.azure.com",
		tokenHint:
			"Personal Access Token with Code (read); pairs with the Azure DevOps username below.",
		envHint: "",
		webhookHeader: "X-Parcelot-Webhook-Secret (or Authorization: Basic)",
		oauth: false,
		needsUsername: true,
		usernamePlaceholder: "Azure DevOps username",
	},
	git: {
		label: "Generic Git",
		defaultBaseURL: "",
		placeholderURL: "https://git.example.com",
		tokenHint:
			"HTTPS clone credentials for any Git host: username below, plus a token/app password when the host requires one. Token may be empty for public hosts.",
		envHint: "",
		webhookHeader: "generic Git connections have no inbound webhook",
		oauth: false,
		needsUsername: true,
		usernamePlaceholder: "Git HTTPS username",
	},
};

type IntegrationsTab =
	| "connections"
	| "providers"
	| "cicd"
	| "registries"
	| "connectors"
	| "webhooks";

function parseIntegrationsTab(raw: string | null): IntegrationsTab {
	switch (raw) {
		case "providers":
		case "cicd":
		case "registries":
		case "connectors":
		case "webhooks":
			return raw;
		default:
			return "connections";
	}
}

export function IntegrationsPage() {
	const qc = useQueryClient();
	const [searchParams, setSearchParams] = useSearchParams();
	const connectedParam = searchParams.get("connected");
	const connectedAccountParam = searchParams.get("account");
	const githubInstallParam = searchParams.get("github_install");
	const activeTab = parseIntegrationsTab(searchParams.get("tab"));

	const [providerKind, setProviderKind] = useState<TokenProvider>("gitlab");
	const [baseURL, setBaseURL] = useState<string>(PROVIDER_DEFAULTS.gitlab.defaultBaseURL);
	const [username, setUsername] = useState("");
	const [token, setToken] = useState("");
	const [namespace, setNamespace] = useState("");
	const [issuedWebhook, setIssuedWebhook] = useState<ProviderConnectWrite | null>(null);
	const [sharedAppMode, setSharedAppMode] = useState(false);
	const [showDisconnected, setShowDisconnected] = useState(false);

	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
		refetchInterval: 10000,
	});
	const exclusionsQuery = useQuery({
		queryKey: ["project-exclusions"],
		queryFn: () => api.get<Exclusions>("/project-exclusions"),
		refetchInterval: 30000,
	});
	const updateConnectionSettings = useMutation({
		mutationFn: ({ id, skipArchived }: { id: string; skipArchived: boolean }) =>
			api.patch<ResponseOf<"/connections/{id}", "patch">>(
				`/connections/${encodeURIComponent(id)}`,
				{ skip_archived_repos: skipArchived },
			),
		onSuccess: () => qc.invalidateQueries({ queryKey: ["connections"] }),
	});
	const oauthProviders = useQuery({
		queryKey: ["oauth-providers"],
		queryFn: () => api.get<OAuthProviders>("/oauth/providers"),
	});
	const apps = useQuery({
		queryKey: ["github-apps"],
		queryFn: () => api.get<Apps>("/github-app/status"),
	});
	const automationPolicies = useQuery({
		queryKey: ["automation-policies", "integrations"],
		queryFn: () => api.get<AutomationPolicies>("/automation/policies"),
		refetchInterval: 30000,
	});
	const connectGitHub = useMutation({
		mutationFn: (shared: boolean) => connectGitHubApp(shared),
	});
	const reconcileGitHub = useMutation({
		mutationFn: (appId: string) => api.post("/github-app/reconcile", { app_id: appId }),
		onSuccess: () => qc.invalidateQueries(),
	});
	const removeGitHubApp = useMutation({
		mutationFn: (id: string) => api.delete(`/github-app/${id}`),
		onSuccess: () => {
			qc.invalidateQueries({ queryKey: ["github-apps"] });
			qc.invalidateQueries({ queryKey: ["connections"] });
		},
	});
	const connectProvider = useMutation({
		mutationFn: () =>
			api.post<ProviderConnectWrite>("/connections/provider", {
				provider: providerKind,
				base_url: baseURL.trim() || undefined,
				token: token.trim() || undefined,
				username:
					PROVIDER_DEFAULTS[providerKind].needsUsername && username.trim()
						? username.trim()
						: undefined,
				external_namespace: namespace.trim(),
			}),
		onSuccess: (res) => {
			setIssuedWebhook(res);
			setToken("");
			qc.invalidateQueries({ queryKey: ["connections"] });
			qc.invalidateQueries({ queryKey: ["webhook-deliveries"] });
		},
	});
	const sync = useMutation({
		mutationFn: (id: string) => api.post(`/connections/${id}/sync`),
		onSuccess: () => qc.invalidateQueries(),
	});
	const disconnect = useMutation({
		mutationFn: (id: string) => api.delete(`/connections/${id}`),
		onSuccess: () => qc.invalidateQueries({ queryKey: ["connections"] }),
	});
	if (connections.isLoading) return <PageLoading />;
	const rows = connections.data?.connections ?? [];
	const oauthStatus = (oauthProviders.data?.providers ?? []).find(
		(p) => p.provider === providerKind,
	);
	const providerMeta = PROVIDER_DEFAULTS[providerKind];

	const selectProvider = (next: TokenProvider) => {
		setProviderKind(next);
		setUsername("");
		connectProvider.reset();
		const serverBase = (oauthProviders.data?.providers ?? []).find(
			(p) => p.provider === next,
		)?.base_url;
		setBaseURL(serverBase || PROVIDER_DEFAULTS[next].defaultBaseURL);
	};

	const submitProvider = (e: FormEvent) => {
		e.preventDefault();
		connectProvider.mutate();
	};

	const connected = rows.filter((c) => c.status === "connected").length;
	const errors = rows.filter((c) => c.status === "error").length;
	const pending = rows.filter(
		(c) => c.status === "setup_pending" || (c.provider === "github" && !c.installation_id),
	).length;
	const connectionRank = (status: string) =>
		status === "connected" ? 0 : status === "disconnected" ? 2 : 1;
	const sortedConnections = [...rows].sort((a, b) => {
		const rankDiff = connectionRank(a.status) - connectionRank(b.status);
		if (rankDiff !== 0) return rankDiff;
		return (a.account_login || "").localeCompare(b.account_login || "");
	});
	const disconnectedCount = sortedConnections.filter((c) => c.status === "disconnected").length;
	const visibleConnections =
		showDisconnected || disconnectedCount === sortedConnections.length
			? sortedConnections
			: sortedConnections.filter((c) => c.status !== "disconnected");
	const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:18080";
	const connectCmd = `parcelot connect --url ${origin}`;
	const standaloneCmd =
		"parcelot ci scan . --fail-on high --sarif parcelot.sarif --sbom parcelot.cdx.json";
	const ghaSnippet = `- uses: Dvorinka/parcelot@main\n  with:\n    upload: "true"\n    url: \${{ vars.PARCELOT_URL }}\n    token: \${{ secrets.PARCELOT_TOKEN }}\n    fail-on: "high"`;

	const headerTitle =
		rows.length === 0
			? "Connect what you run."
			: `${connected} of ${rows.length} connection${rows.length === 1 ? "" : "s"} healthy${errors > 0 ? `, ${errors} in error` : ""}${pending > 0 ? `, ${pending} pending` : ""}.`;

	const cliCard = (
		<Card title="CI/CD & CLI Quick-Connect" sub="Serverless or connected">
			<div className="pad stack-sm">
				<p className="note">
					Run <code>parcelot ci scan</code> standalone in any pipeline with zero infrastructure, or
					connect the CLI via browser device auth to stream CI results, SARIF/SBOM evidence, and
					OpenVEX policy gates into this dashboard.
				</p>
				<div className="grid-2">
					<div className="stack-sm min-w-0">
						<div className="flex items-center justify-between gap-2">
							<span className="text-[13px] font-medium">1. Authorize developer workstation</span>
							<CopyButton value={connectCmd} label="Copy" />
						</div>
						<pre className="pre">{connectCmd}</pre>
						<div>
							<ButtonLink to="/cli-auth" variant="primary" size="sm">
								Approve CLI device code
							</ButtonLink>
						</div>
					</div>
					<div className="stack-sm min-w-0">
						<div className="flex items-center justify-between gap-2">
							<span className="text-[13px] font-medium">2. Standalone CI scan</span>
							<CopyButton value={standaloneCmd} label="Copy" />
						</div>
						<pre className="pre">{standaloneCmd}</pre>
						<div className="flex items-center justify-between gap-2 pt-1">
							<span className="text-[13px] font-medium">3. GitHub Actions workflow step</span>
							<CopyButton value={ghaSnippet} label="Copy" />
						</div>
						<pre className="pre">{ghaSnippet}</pre>
					</div>
				</div>
			</div>
		</Card>
	);

	const providersGrid = (
		<div className="grid-2">
			<Card
				title="GitHub App"
				sub={(apps.data?.apps ?? []).length > 0 ? "Install & reconcile" : "One-click setup"}
				actions={
					(apps.data?.apps ?? []).length > 0 ? (
						<ButtonLink to="/updates" size="sm" data-testid="github-app-automation-link">
							Automation policy
						</ButtonLink>
					) : undefined
				}
			>
				<div className="pad stack-sm">
					{(apps.data?.apps ?? []).length === 0 ? (
						<>
							<p className="note">
								The GitHub App requests read and write access to checks, contents, pull requests and
								issues, plus read access to metadata. Checks lets Parcelot publish policy results on
								pull requests.
							</p>
							<label className="flex items-center gap-2 text-[12px] text-(--text-2) cursor-pointer">
								<input
									type="checkbox"
									checked={sharedAppMode}
									onChange={(e) => setSharedAppMode(e.target.checked)}
								/>
								<span>
									Shared multi-org mode (create a public GitHub App reusable across Parcelot
									organizations)
								</span>
							</label>
							<div>
								<Button
									variant="primary"
									onClick={() => connectGitHub.mutate(sharedAppMode)}
									disabled={connectGitHub.isPending}
								>
									{connectGitHub.isPending ? "Redirecting to GitHub…" : "Connect GitHub"}
								</Button>
							</div>
						</>
					) : (
						<>
							<ul className="divide-y divide-(--line)">
								{(apps.data?.apps ?? []).map((a) => (
									<li className="flex flex-col gap-2.5 py-3 first:pt-0 last:pb-0" key={a.id}>
										<div className="min-w-0 flex flex-col gap-1">
											<div className="row-actions">
												<span className="font-medium text-(--text)">{a.name || a.slug}</span>
												<span className="muted text-[12px]">
													{a.is_shared ? "Shared" : a.public ? "Public" : "Private"}
													{a.has_oauth_client ? " · OAuth" : ""}
												</span>
											</div>
											<div className="cell-sub mono">
												@{a.slug}[bot] · app #{a.app_id}
											</div>
											<div className="cell-sub">
												Opens security PRs, verified commits, and issues under{" "}
												<code className="mono">@{a.slug}[bot]</code> and accepts{" "}
												<code className="mono">@parcelot</code> PR comment commands when{" "}
												<code className="mono">pull_request</code>,{" "}
												<code className="mono">issues</code>, and{" "}
												<code className="mono">issue_comment</code> events are enabled.
											</div>
										</div>
										<div className="row-actions">
											<a className="btn btn-primary btn-sm" href={a.connect_url}>
												Install on GitHub
											</a>
											<Button
												size="sm"
												onClick={() => reconcileGitHub.mutate(a.id)}
												disabled={reconcileGitHub.isPending}
											>
												Reconcile
											</Button>
											{a.settings_url && (
												<a
													className="btn btn-sm"
													href={a.settings_url}
													target="_blank"
													rel="noreferrer"
												>
													Settings
												</a>
											)}
											{a.owned_by_org && (
												<Button
													size="sm"
													variant="danger"
													disabled={removeGitHubApp.isPending}
													onClick={async () => {
														if (
															await confirmDialog({
																title: "Remove GitHub App",
																message: `Remove GitHub App "${a.name || a.slug}" from Parcelot?`,
																confirmLabel: "Remove app",
															})
														) {
															removeGitHubApp.mutate(a.id);
														}
													}}
												>
													Remove
												</Button>
											)}
										</div>
									</li>
								))}
							</ul>
							{automationPolicies.data && (
								<p className="note tabular-nums" data-testid="github-app-automation-summary">
									{automationPolicies.data.total_github_projects} active GitHub repositories ·
									Auto-PR enabled on{" "}
									<strong className="text-(--text)">
										{automationPolicies.data.auto_pr_enabled}
									</strong>{" "}
									· Auto-Issue enabled on{" "}
									<strong className="text-(--text)">
										{automationPolicies.data.auto_issue_enabled}
									</strong>
								</p>
							)}
							<details className="pt-1">
								<summary className="text-[12px] text-(--text-2) cursor-pointer">
									Register an additional GitHub App
								</summary>
								<div className="stack-sm pt-2">
									<label className="flex items-center gap-2 text-[12px] text-(--text-2) cursor-pointer">
										<input
											type="checkbox"
											checked={sharedAppMode}
											onChange={(e) => setSharedAppMode(e.target.checked)}
										/>
										<span>Shared multi-org mode (public GitHub App)</span>
									</label>
									<div>
										<Button
											size="sm"
											onClick={() => connectGitHub.mutate(sharedAppMode)}
											disabled={connectGitHub.isPending}
										>
											{connectGitHub.isPending ? "Redirecting to GitHub…" : "Create GitHub App"}
										</Button>
									</div>
								</div>
							</details>
						</>
					)}
					{connectGitHub.isError && (
						<Notice tone="err">Could not prepare the GitHub App manifest.</Notice>
					)}
					{reconcileGitHub.isError && (
						<Notice tone="err">
							{reconcileGitHub.error instanceof APIError
								? reconcileGitHub.error.message
								: "Could not reconcile GitHub App installations."}
						</Notice>
					)}
					{removeGitHubApp.isError && (
						<Notice tone="err">
							{removeGitHubApp.error instanceof APIError
								? removeGitHubApp.error.message
								: "Could not remove GitHub App."}
						</Notice>
					)}
				</div>
			</Card>
			<Card
				title="Repository providers"
				sub="Token, PAT, or basic credentials — OAuth2 where offered"
			>
				<form
					className="pad stack-sm"
					onSubmit={submitProvider}
					data-testid="provider-connect-form"
				>
					<Segmented<TokenProvider>
						label="Select repository provider"
						value={providerKind}
						onChange={selectProvider}
						options={[
							{ id: "github-pat", label: "GitHub PAT" },
							{ id: "gitlab", label: "GitLab" },
							{ id: "gitea", label: "Gitea" },
							{ id: "forgejo", label: "Forgejo" },
							{ id: "bitbucket", label: "Bitbucket" },
							{ id: "azuredevops", label: "Azure DevOps" },
							{ id: "git", label: "Git (HTTPS)" },
						]}
					/>
					<p className="note">
						{providerMeta.tokenHint} Webhook header: <code>{providerMeta.webhookHeader}</code>.
					</p>
					<div className="inline-form">
						<Input
							value={baseURL}
							onChange={(e) => setBaseURL(e.target.value)}
							placeholder={providerMeta.placeholderURL}
							aria-label="Provider instance base URL"
							type="url"
							spellCheck={false}
							required={!providerMeta.defaultBaseURL}
						/>
						<Input
							value={namespace}
							onChange={(e) => setNamespace(e.target.value)}
							placeholder="Group / org filter (optional)"
							aria-label="Namespace or group filter"
							spellCheck={false}
							maxLength={200}
						/>
					</div>
					{providerMeta.needsUsername && (
						<div className="inline-form">
							<Input
								value={username}
								onChange={(e) => setUsername(e.target.value)}
								placeholder={providerMeta.usernamePlaceholder}
								aria-label={`${providerMeta.label} username`}
								spellCheck={false}
								maxLength={128}
								autoComplete="off"
							/>
						</div>
					)}
					<div className="inline-form">
						<Input
							value={token}
							onChange={(e) => setToken(e.target.value)}
							placeholder={`${providerMeta.label} read-only access token${providerKind === "git" ? " (optional)" : ""}`}
							aria-label="Provider access token"
							type="password"
							autoComplete="off"
							maxLength={512}
							required={providerKind !== "git"}
						/>
						<Button type="submit" variant="primary" disabled={connectProvider.isPending}>
							{connectProvider.isPending ? "Verifying…" : `Connect ${providerMeta.label}`}
						</Button>
					</div>
					{connectProvider.isError && (
						<Notice tone="err">
							{connectProvider.error instanceof APIError
								? connectProvider.error.message
								: `Could not connect ${providerMeta.label}.`}
						</Notice>
					)}
					<div className="flex flex-wrap items-center justify-between gap-2 pt-1">
						{providerMeta.oauth && oauthStatus?.configured ? (
							<a className="btn btn-sm" href={`/api/v1/oauth/${providerKind}/start`}>
								Connect via {providerMeta.label} OAuth
							</a>
						) : providerMeta.oauth ? (
							<span className="note">
								OAuth2 button appears when <code>{providerMeta.envHint}</code> are configured.
							</span>
						) : (
							<span className="note">
								OAuth2 connect is offered for GitHub App, GitLab, Gitea, and Forgejo only.
							</span>
						)}
					</div>
				</form>
			</Card>
		</div>
	);

	const connectionsCard = (
		<Card
			title="Connection health"
			sub="Live database state"
			actions={
				disconnectedCount > 0 && disconnectedCount < sortedConnections.length ? (
					<Button size="sm" variant="ghost" onClick={() => setShowDisconnected((prev) => !prev)}>
						{showDisconnected ? "Hide disconnected" : `Show disconnected (${disconnectedCount})`}
					</Button>
				) : undefined
			}
		>
			{sortedConnections.length === 0 ? (
				<EmptyState
					title="No provider connection registered"
					hint="Open the Providers topic to connect GitHub or any supported repository provider instance."
				/>
			) : (
				<Table<Connection>
					rows={visibleConnections}
					rowKey={(c) => c.id}
					minWidth={0}
					columns={[
						{
							key: "account",
							label: "Connection",
							primary: true,
							render: (c) => {
								const permissions = c.capabilities?.permissions;
								const checkAccess =
									c.provider === "github" && c.status === "connected" && c.github_app_id
										? permissions && typeof permissions === "object" && !Array.isArray(permissions)
											? "checks" in permissions && permissions.checks === "write"
												? "granted"
												: "missing"
											: "unknown"
										: null;
								const rawEvents = c.capabilities?.events;
								const missingEvents =
									c.provider === "github" && c.status === "connected" && Array.isArray(rawEvents)
										? ["pull_request", "issues", "issue_comment"].filter(
												(ev) => !rawEvents.includes(ev),
											)
										: [];
								const linkedApp = c.github_app_id
									? apps.data?.apps.find((a) => a.id === c.github_app_id)
									: undefined;
								const permsURL = linkedApp?.slug
									? `https://github.com/settings/apps/${encodeURIComponent(linkedApp.slug)}/permissions`
									: linkedApp?.html_url || "";
								return (
									<>
										<span className="cell-main">{c.account_login || "installation pending"}</span>
										<div className="cell-sub">
											{c.provider === "github"
												? `${c.provider} · installation ${c.installation_id ?? "not installed"} · selection ${c.repository_selection || "unknown"}`
												: `${c.provider} · ${c.base_url || "custom instance"} · ${
														c.external_namespace
															? `namespace ${c.external_namespace}`
															: "all accessible repos"
													}${c.has_webhook_secret ? " · webhook configured" : ""}`}
										</div>
										<div className="cell-sub">
											Last repository sync{" "}
											{c.last_sync_at ? <Time value={c.last_sync_at} /> : "pending"}
											{checkAccess === "granted" && " · Checks write access granted"}
										</div>
										{c.status !== "disconnected" && (
											<div className="cell-sub wrap proj-conn-prefs">
												<label className="check">
													<input
														type="checkbox"
														checked={Boolean(c.skip_archived_repos)}
														disabled={updateConnectionSettings.isPending}
														onChange={(e) =>
															updateConnectionSettings.mutate({
																id: c.id,
																skipArchived: e.target.checked,
															})
														}
													/>
													Skip new archived repos
												</label>
												{((exclusionsQuery.data?.exclusions.length ?? 0) > 0 ||
													c.repository_selection === "all") && (
													<Link className="underline" to="/projects?mode=excluded">
														Manage excluded repos ({exclusionsQuery.data?.exclusions.length ?? 0})
													</Link>
												)}
											</div>
										)}
										{checkAccess && checkAccess !== "granted" && (
											<div className="cell-sub wrap">
												<strong>
													{checkAccess === "missing"
														? "PR checks need write access."
														: "PR check access is unknown."}
												</strong>{" "}
												{checkAccess === "missing" && (
													<>
														Set Checks to read and write, then approve the installation update.{" "}
														{permsURL && (
															<a
																className="underline"
																href={permsURL}
																target="_blank"
																rel="noreferrer"
															>
																App permissions
															</a>
														)}{" "}
													</>
												)}
												{linkedApp && (
													<Button
														size="sm"
														onClick={() => reconcileGitHub.mutate(linkedApp.id)}
														disabled={reconcileGitHub.isPending}
													>
														Recheck access
													</Button>
												)}
												{reconcileGitHub.isError && (
													<span className="errtext">{reconcileGitHub.error.message}</span>
												)}
											</div>
										)}
										{missingEvents.length > 0 && (
											<div className="cell-sub wrap">
												Webhook events <code className="mono">{missingEvents.join(", ")}</code> are
												not subscribed yet for instant <code className="mono">@parcelot</code> PR
												commands (15m background sync remains active)
												{permsURL ? (
													<>
														{" "}
														·{" "}
														<a
															className="underline"
															href={permsURL}
															target="_blank"
															rel="noreferrer"
														>
															Permissions &amp; events
														</a>
													</>
												) : null}
											</div>
										)}
										{c.error && <div className="cell-sub wrap errtext">{c.error}</div>}
									</>
								);
							},
						},
						{
							key: "status",
							label: "Status",
							nowrap: true,
							render: (c) => <StatusTag status={c.status} />,
						},
						{
							key: "actions",
							label: "Actions",
							hideLabel: true,
							align: "right",
							render: (c) => (
								<span className="row-actions">
									<Button
										size="sm"
										onClick={() => sync.mutate(c.id)}
										disabled={
											c.status === "disconnected" ||
											(c.provider === "github" && !c.installation_id) ||
											sync.isPending
										}
									>
										Sync
									</Button>
									{c.status !== "disconnected" && (
										<Button
											size="sm"
											variant="danger"
											onClick={async () => {
												if (
													await confirmDialog({
														title: "Disconnect provider",
														message: "Disconnect this provider connection?",
														confirmLabel: "Disconnect",
													})
												) {
													disconnect.mutate(c.id);
												}
											}}
										>
											Disconnect
										</Button>
									)}
								</span>
							),
						},
					]}
				/>
			)}
		</Card>
	);

	const TABS: { id: IntegrationsTab; label: string; count?: number }[] = [
		{ id: "connections", label: "Connections", count: rows.length },
		{ id: "providers", label: "Providers" },
		{ id: "cicd", label: "CI/CD & CLI" },
		{ id: "registries", label: "Registries" },
		{ id: "connectors", label: "Connectors" },
		{ id: "webhooks", label: "Webhooks" },
	];

	return (
		<>
			<PageHeader
				title={headerTitle}
				desc="GitHub, GitLab, Gitea, Forgejo, Bitbucket, Azure DevOps, generic Git, OCI registries and CI/CD. Connections stay on your server; keys never reach the browser."
			/>
			{connectedParam && (
				<Notice tone="ok">
					Connected <strong>{connectedParam}</strong>
					{connectedAccountParam ? (
						<>
							{" "}
							account <code>{connectedAccountParam}</code>
						</>
					) : null}{" "}
					via OAuth. Initial repository synchronization has been queued.
				</Notice>
			)}
			{githubInstallParam === "requested" && (
				<Notice tone="warn">
					GitHub organization installation request submitted. Once an owner approves it on GitHub,
					click <strong>Reconcile</strong> or return via setup callback.
				</Notice>
			)}
			{issuedWebhook && (
				<Notice tone="ok">
					<div className="stack-sm" data-testid="provider-webhook-notice">
						<div>
							Connected <strong>{issuedWebhook.connection.provider}</strong> account{" "}
							<code>{issuedWebhook.connection.account_login}</code>. Repository sync job queued.
						</div>
						<div className="secret-row">
							<span>
								Webhook URL: <code>{issuedWebhook.webhook_url}</code>
							</span>
							<CopyButton value={issuedWebhook.webhook_url} label="Copy URL" />
						</div>
						<div className="secret-row">
							<span>
								Webhook secret (shown once):{" "}
								<code data-testid="provider-webhook-secret">{issuedWebhook.webhook_secret}</code>
							</span>
							<CopyButton value={issuedWebhook.webhook_secret} label="Copy secret" />
						</div>
						<span className="note">
							Configure Push events with header{" "}
							<code>
								{PROVIDER_DEFAULTS[issuedWebhook.connection.provider as TokenProvider]
									?.webhookHeader ?? "signature header"}
							</code>
							.
						</span>
					</div>
				</Notice>
			)}
			<div className="pn-set">
				<nav className="pn-setnav" aria-label="Integrations sections">
					{TABS.map((x) => (
						<button
							key={x.id}
							type="button"
							aria-current={activeTab === x.id ? "page" : undefined}
							onClick={() => setSearchParams(x.id === "connections" ? {} : { tab: x.id })}
						>
							{x.label}
							{x.count !== undefined && <span className="pn-n">{x.count.toLocaleString()}</span>}
						</button>
					))}
				</nav>
				<div className="pn">
					{activeTab === "connections" && connectionsCard}
					{activeTab === "providers" && providersGrid}
					{activeTab === "cicd" && cliCard}
					{activeTab === "registries" && <RegistriesPanel />}
					{activeTab === "connectors" && <ConnectorsPanel />}
					{activeTab === "webhooks" && <WebhookInspector />}
				</div>
			</div>
		</>
	);
}
