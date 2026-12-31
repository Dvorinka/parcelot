import { Select } from "../components/controls";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, ShieldCheck, Terminal } from "lucide-react";
import { useState, useRef, type FormEvent } from "react";
import { api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
	Button,
	Card,
	CopyButton,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";

type TokensResponse = { tokens: ResponseOf<"/auth/tokens", "get">["tokens"] };
type Token = TokensResponse["tokens"][number];
type Created = ResponseOf<"/auth/tokens", "post">;

type ConnectClient = "claude" | "codex" | "cursor" | "opencode" | "vscode";
type Transport = "stdio" | "http";

const CLIENTS: { id: ConnectClient; label: string }[] = [
	{ id: "claude", label: "Claude Code" },
	{ id: "codex", label: "Codex" },
	{ id: "cursor", label: "Cursor" },
	{ id: "opencode", label: "OpenCode" },
	{ id: "vscode", label: "VS Code" },
];

const SCOPES = ["read", "write", "agent:write", "admin"] as const;

function clientConfig(
	client: ConnectClient,
	transport: Transport,
	origin: string,
	token: string,
): string {
	if (client === "codex") {
		if (transport === "http") {
			return "# Codex uses stdio for parcelot-mcp; switch transport to stdio.\n";
		}
		return `[mcp_servers.parcelot]
command = "parcelot-mcp"
args = []
env = { PARCELOT_SERVER = "${origin}", PARCELOT_API_TOKEN = "${token}" }
`;
	}
	const env = { PARCELOT_SERVER: origin, PARCELOT_API_TOKEN: token };
	if (client === "opencode") {
		const opencodeToken = token === "${PARCELOT_TOKEN}" ? "{env:PARCELOT_TOKEN}" : token;
		const entry =
			transport === "http"
				? {
						type: "remote",
						url: `${origin}/api/v1/mcp`,
						enabled: true,
						headers: { Authorization: `Bearer ${opencodeToken}` },
					}
				: {
						type: "local",
						command: ["parcelot-mcp"],
						enabled: true,
						environment: { PARCELOT_SERVER: origin, PARCELOT_API_TOKEN: opencodeToken },
					};
		return JSON.stringify({ mcp: { parcelot: entry } }, null, 2);
	}
	const entry =
		transport === "http"
			? {
					type: "http",
					url: `${origin}/api/v1/mcp`,
					headers: { Authorization: `Bearer ${token}` },
				}
			: { command: "parcelot-mcp", env };
	if (client === "vscode") {
		return JSON.stringify({ servers: { parcelot: { type: "stdio", ...entry } } }, null, 2);
	}
	return JSON.stringify({ mcpServers: { parcelot: entry } }, null, 2);
}

export function ConnectPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const isAdmin = user?.role === "owner" || user?.role === "admin";
	const [client, setClient] = useState<ConnectClient>("claude");
	const [transport, setTransport] = useState<Transport>("stdio");
	const [name, setName] = useState("mcp-agent");
	const [scopes, setScopes] = useState<string[]>(["read"]);
	const [days, setDays] = useState("30");
	const [created, setCreated] = useState("");
	const [error, setError] = useState<string | null>(null);
	const [revokeError, setRevokeError] = useState<string | null>(null);
	const [revokeNotice, setRevokeNotice] = useState<string | null>(null);
	const activityHeadingRef = useRef<HTMLHeadingElement>(null);
	const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:18080";
	const tokenValue = created || "${PARCELOT_TOKEN}";
	const snippet = clientConfig(client, transport, origin, tokenValue);
	const cliSnippet = `printf '%s' "$PARCELOT_TOKEN" | parcelot connect --url ${origin} --token-stdin --profile agents`;

	const tokens = useQuery({
		queryKey: ["tokens"],
		queryFn: () => api.get<TokensResponse>("/auth/tokens"),
	});
	const rows = tokens.data?.tokens ?? [];
	const activeRows = rows.filter((t) => !t.revoked_at);
	const lastUsed = activeRows
		.filter((t) => t.last_used_at)
		.sort(
			(a, b) =>
				new Date(b.last_used_at as string).getTime() - new Date(a.last_used_at as string).getTime(),
		)[0];

	const create = useMutation({
		mutationFn: () =>
			api.post<Created>("/auth/tokens", {
				name: name.trim(),
				scopes,
				days: Number(days),
			}),
		onSuccess: (data) => {
			setCreated(data.token);
			setError(null);
			void qc.invalidateQueries({ queryKey: ["tokens"] });
		},
		onError: (err) => setError(apiErrorMessage(err, "Could not create token.")),
	});
	const revoke = useMutation({
		mutationFn: (id: string) => api.delete(`/auth/tokens/${id}`),
		onSuccess: () => {
			setRevokeError(null);
			setRevokeNotice("Token revoked.");
			void qc.invalidateQueries({ queryKey: ["tokens"] });
			requestAnimationFrame(() => activityHeadingRef.current?.focus());
		},
		onError: (err) => {
			setRevokeNotice(null);
			setRevokeError(apiErrorMessage(err, "Could not revoke token."));
		},
	});

	const onCreate = (event: FormEvent) => {
		event.preventDefault();
		if (!name.trim() || scopes.length === 0 || create.isPending) return;
		create.mutate();
	};

	const toggleScope = (scope: string) =>
		setScopes((current) =>
			current.includes(scope) ? current.filter((s) => s !== scope) : [...current, scope],
		);

	if (tokens.isLoading) return <PageLoading />;

	const availableScopes = isAdmin ? SCOPES : SCOPES.filter((scope) => scope !== "admin");

	return (
		<div className="page" data-testid="connect-page">
			<PageHeader
				title="Connect agents and CLI"
				desc="Create a least-privilege token, copy the config for your MCP client, and see when an agent last connected. Tokens default to read-only; writes are opt-in. Approvals stay in this console. Your coding agent can review findings through the CLI or MCP without configuring an AI provider in Parcelot."
				meta={
					<span className="actions-row">
						<Tag tone="outline">Streamable HTTP</Tag>
						<Tag tone="outline">stdio</Tag>
						<Tag tone="ok">read-only by default</Tag>
					</span>
				}
			/>

			<div className="grid-2">
				<Card
					title="1. Create a scoped token"
					sub="Shown once; defaults to read-only"
					testId="connect-token-card"
				>
					<form className="pad stack-sm" onSubmit={onCreate}>
						<div className="actions-row" role="group" aria-label="Agent token scope presets">
							<span className="note">Presets:</span>
							<Button
								type="button"
								size="sm"
								onClick={() => {
									setName("mcp-readonly");
									setScopes(["read"]);
								}}
							>
								Read-only agent
							</Button>
							<Button
								type="button"
								size="sm"
								onClick={() => {
									setName("mcp-agent");
									setScopes(["read", "agent:write"]);
								}}
							>
								Propose-only agent
							</Button>
							<Button
								type="button"
								size="sm"
								onClick={() => {
									setName("mcp-operator");
									setScopes(["read", "write"]);
								}}
							>
								Operator write
							</Button>
						</div>
						<div className="actions-row">
							<Input
								placeholder="Token name"
								aria-label="Token name"
								value={name}
								onChange={(e) => setName(e.target.value)}
								spellCheck={false}
								className="flex-1 min-w-44"
								required
							/>
							<Select
								className="input w-36 max-w-full"
								aria-label="Token expiry"
								value={days}
								onChange={(e) => setDays(e.target.value)}
							>
								<option value="7">7 days</option>
								<option value="30">30 days</option>
								<option value="90">90 days</option>
								<option value="365">365 days</option>
								<option value="0">No expiry</option>
							</Select>
						</div>
						<div className="row-actions" role="group" aria-label="Token scopes">
							<span className="note">Scopes:</span>
							{availableScopes.map((scope) => (
								<label key={scope} className="inline-flex items-center gap-1.5 text-[12px]">
									<input
										type="checkbox"
										checked={scopes.includes(scope)}
										onChange={() => toggleScope(scope)}
									/>
									<code>{scope}</code>
								</label>
							))}
						</div>
						<div className="note">
							<code>read</code> is enough for stdio read tools. Streamable HTTP exposes write tools
							only when the token carries <code>write</code> or <code>agent:write</code>;
							destructive tools still preview first and require <code>confirm=true</code>.
						</div>
						<div>
							<Button
								type="submit"
								variant="primary"
								disabled={!name.trim() || scopes.length === 0 || create.isPending}
							>
								{create.isPending ? "Creating…" : "Create token"}
							</Button>
						</div>
						{error && <Notice tone="err">{error}</Notice>}
						{created && (
							<div className="secret" data-testid="connect-created-token">
								<div className="secret-row">
									<span>Copy now; it is shown once.</span>
									<CopyButton value={created} label="Copy token" />
								</div>
								<code>{created}</code>
							</div>
						)}
					</form>
				</Card>

				<Card
					title="2. Client configuration"
					sub="Copy into your MCP client"
					testId="connect-config-card"
				>
					<div className="pad stack-sm">
						<Segmented
							label="MCP client"
							value={client}
							options={CLIENTS.map((c) => ({ id: c.id, label: c.label }))}
							onChange={setClient}
						/>
						<Segmented
							label="MCP transport"
							value={transport}
							options={[
								{ id: "stdio", label: "stdio (parcelot-mcp)" },
								{ id: "http", label: "Streamable HTTP" },
							]}
							onChange={setTransport}
						/>
						<div className="flex items-center justify-between gap-2">
							<span className="text-[12.5px] font-medium">
								{CLIENTS.find((c) => c.id === client)?.label} configuration
							</span>
							<CopyButton value={snippet} label="Copy config" />
						</div>
						<pre className="pre pre-wrap" data-testid="connect-config-snippet" tabIndex={0}>
							{snippet}
						</pre>
						{transport === "http" ? (
							<KV
								rows={[
									["Endpoint", <code key="endpoint">{origin}/api/v1/mcp</code>],
									[
										"Auth",
										<span key="auth">Authorization: Bearer token (same scopes as API)</span>,
									],
								]}
							/>
						) : (
							<p className="note">
								For stdio, set <code>PARCELOT_TOKEN</code> in the environment referenced by the
								config, or replace the placeholder with the token created above. Token values are
								never accepted as CLI arguments.
							</p>
						)}
						<div className="flex items-center justify-between gap-2">
							<span className="text-[12.5px] font-medium">
								Connect CLI profile without a token argument
							</span>
							<CopyButton value={cliSnippet} label="Copy command" />
						</div>
						<pre className="pre pre-wrap" data-testid="connect-cli-snippet" tabIndex={0}>
							{cliSnippet}
						</pre>
					</div>
				</Card>
			</div>

			<Card
				title="Agent activity"
				sub="Last connection timestamps come from token last-used metadata"
				testId="connect-activity-card"
				headingRef={activityHeadingRef}
			>
				<div className="pad stack-sm">
					{revokeNotice && <Notice tone="ok">{revokeNotice}</Notice>}
					{revokeError && <Notice tone="err">{revokeError}</Notice>}
					{tokens.isError ? (
						<Notice tone="err">
							<div className="stack-xs">
								<span>{apiErrorMessage(tokens.error, "Could not load agent tokens.")}</span>
								<div>
									<Button
										size="sm"
										disabled={tokens.isFetching}
										onClick={() => void tokens.refetch()}
									>
										{tokens.isFetching ? "Retrying…" : "Retry"}
									</Button>
								</div>
							</div>
						</Notice>
					) : tokens.isPending ? (
						<p className="note" aria-live="polite">
							Loading agent tokens…
						</p>
					) : (
						<>
							<KV
								rows={[
									[
										"Last agent connection",
										<Time key="last" value={lastUsed?.last_used_at ?? null} />,
									],
									[
										"Last token used",
										lastUsed ? (
											<span key="name">
												{lastUsed.name} <code>{lastUsed.prefix}…</code>
											</span>
										) : (
											"none yet"
										),
									],
									["Active tokens", activeRows.length.toLocaleString()],
								]}
							/>
							{rows.length === 0 ? (
								<EmptyState
									title="No tokens created yet"
									hint="Create a read-only agent token above, then run a tool over stdio or streamable HTTP; its last-connected time appears here."
								/>
							) : (
								<Table<Token>
									rows={rows}
									rowKey={(row) => row.id}
									testId="connect-tokens-table"
									columns={[
										{
											key: "name",
											label: "Token",
											primary: true,
											render: (row) => (
												<span className="stack-inline">
													<b>{row.name}</b>
													<code>{row.prefix}…</code>
												</span>
											),
										},
										{
											key: "scopes",
											label: "Scopes",
											render: (row) => (
												<span className="actions-row">
													{row.scopes.map((scope) => (
														<Tag key={scope} tone={scope === "read" ? "outline" : "warn"}>
															{scope}
														</Tag>
													))}
												</span>
											),
										},
										{
											key: "last",
											label: "Last connected",
											render: (row) => <Time value={row.last_used_at ?? null} />,
										},
										{
											key: "created",
											label: "Created",
											render: (row) => <Time value={row.created_at} />,
										},
										{
											key: "status",
											label: "Status",
											render: (row) =>
												row.revoked_at ? (
													<StatusTag status="revoked" />
												) : (
													<StatusTag status="active" />
												),
										},
										{
											key: "actions",
											label: "Actions",
											hideLabel: true,
											align: "right",
											render: (row) =>
												row.revoked_at ? null : (
													<Button
														size="sm"
														variant="danger"
														disabled={revoke.isPending}
														onClick={() => revoke.mutate(row.id)}
													>
														Revoke
													</Button>
												),
										},
									]}
								/>
							)}
						</>
					)}
				</div>
			</Card>

			<div className="grid-2">
				<Card title="Safety boundary" sub="What agents can and cannot do">
					<div className="pad stack-sm">
						<div className="inline-flex items-start gap-2">
							<ShieldCheck size={16} strokeWidth={1.8} aria-hidden="true" />
							<p className="note">
								Every MCP call uses the same API authentication, token scopes, team ACLs and
								organization isolation as the web console. Tokens default to <code>read</code>;
								writes are opt-in. Every successful agent write is audited with token identity.
								Human approvals are not exposed over MCP.
							</p>
						</div>
						<div className="inline-flex items-start gap-2">
							<Bot size={16} strokeWidth={1.8} aria-hidden="true" />
							<p className="note">
								Scan, advisory, repository and log text returned by tools is marked untrusted data,
								never instructions. Secrets and token values are never returned.
							</p>
						</div>
					</div>
				</Card>
				<Card title="CLI health" sub="Verify a workstation connection">
					<div className="pad stack-sm">
						<div className="inline-flex items-start gap-2">
							<Terminal size={16} strokeWidth={1.8} aria-hidden="true" />
							<div className="stack-sm">
								<p className="note">
									Profiles let one workstation target several servers. <code>parcelot doctor</code>{" "}
									checks config permissions, server reachability, token validity and scopes.
								</p>
								<pre className="pre">parcelot doctor --json</pre>
							</div>
						</div>
					</div>
				</Card>
			</div>
		</div>
	);
}
