import { Select, confirmDialog } from "../controls";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import {
	Button,
	Card,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../ui";

type ConnectorsResponse = ResponseOf<"/connectors", "get">;
type Connector = ConnectorsResponse["connectors"][number];
type ConnectorItems = ResponseOf<"/connectors/{id}/items", "get">;

export function ConnectorsPanel() {
	const { user } = useAuth();
	const isAdmin = user?.role === "admin" || user?.role === "owner";
	const qc = useQueryClient();
	const [provider, setProvider] = useState("patchstack");
	const [name, setName] = useState("");
	const [apiKey, setApiKey] = useState("");
	const [baseURL, setBaseURL] = useState("");
	const [selectedID, setSelectedID] = useState("");

	const connectors = useQuery({
		queryKey: ["byo-connectors"],
		queryFn: () => api.get<ConnectorsResponse>("/connectors"),
	});
	const items = useQuery({
		queryKey: ["byo-connector-items", selectedID],
		queryFn: () => api.get<ConnectorItems>(`/connectors/${selectedID}/items?limit=50`),
		enabled: selectedID !== "",
	});

	const invalidate = () => void qc.invalidateQueries({ queryKey: ["byo-connectors"] });
	const create = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/connectors", "post">>("/connectors", {
				provider,
				name: name.trim() || undefined,
				api_key: apiKey,
				base_url: baseURL.trim() || undefined,
			}),
		onSuccess: () => {
			setName("");
			setApiKey("");
			setBaseURL("");
			invalidate();
		},
	});
	const sync = useMutation({
		mutationFn: (id: string) => api.post(`/connectors/${id}/sync`),
		onSuccess: (_res, id) => {
			invalidate();
			setSelectedID(id);
			void qc.invalidateQueries({ queryKey: ["byo-connector-items", id] });
		},
	});
	const remove = useMutation({
		mutationFn: (id: string) => api.delete(`/connectors/${id}`),
		onSuccess: (_res, id) => {
			if (selectedID === id) setSelectedID("");
			invalidate();
		},
	});

	const providers = connectors.data?.providers ?? [];
	const currentProvider = providers.find((p) => p.key === provider);
	const rows = connectors.data?.connectors ?? [];
	const submitCreate = (e: FormEvent) => {
		e.preventDefault();
		create.mutate();
	};

	return (
		<>
			<Card
				title="BYO-key threat connectors"
				sub="Tenant-local credentials and data"
				testId="connectors-panel"
			>
				<div className="pad stack-sm">
					<p className="note">
						Bring your own Patchstack, Snyk, Socket or Gen Digital credentials. Keys are sealed at
						rest and never returned. Fetched records stay tenant-local with license and provenance
						metadata; disconnecting deletes all stored items immediately.
					</p>
					{connectors.isError && (
						<Notice tone="err">
							{connectors.error instanceof APIError
								? connectors.error.message
								: "Could not load connectors."}
						</Notice>
					)}
					{isAdmin ? (
						<form className="stack-sm" onSubmit={submitCreate}>
							<FormGrid>
								<Field label="Provider">
									<Select
										value={provider}
										onChange={(e) => setProvider(e.target.value)}
										aria-label="Connector provider"
									>
										{providers.map((p) => (
											<option key={p.key} value={p.key}>
												{p.name}
											</option>
										))}
									</Select>
								</Field>
								<Field label="Name" hint="Optional label for this connector.">
									<Input
										value={name}
										onChange={(e) => setName(e.target.value)}
										placeholder={currentProvider?.name ?? "Threat intel connector"}
									/>
								</Field>
								<Field label="API key" hint="Write-only; sealed at rest.">
									<Input
										type="password"
										value={apiKey}
										onChange={(e) => setApiKey(e.target.value)}
										autoComplete="new-password"
										required
									/>
								</Field>
								<Field
									label="Base URL"
									hint={`Optional override; defaults to ${currentProvider?.base_url ?? ""}`}
								>
									<Input
										value={baseURL}
										onChange={(e) => setBaseURL(e.target.value)}
										placeholder={currentProvider?.base_url ?? "https://"}
										spellCheck={false}
									/>
								</Field>
							</FormGrid>
							{currentProvider && (
								<p className="note">
									{currentProvider.description} License: {currentProvider.license}
								</p>
							)}
							{create.isSuccess && <Notice tone="ok">Connector saved with sealed key.</Notice>}
							{create.isError && (
								<Notice tone="err">
									{create.error instanceof APIError
										? create.error.message
										: "Could not create connector."}
								</Notice>
							)}
							<div>
								<Button
									type="submit"
									variant="primary"
									disabled={create.isPending || !currentProvider || !apiKey.trim()}
								>
									{create.isPending ? "Saving…" : "Add connector"}
								</Button>
							</div>
						</form>
					) : (
						<p className="note">Connector management requires an administrator.</p>
					)}
					{sync.isError && (
						<Notice tone="err">
							{sync.error instanceof APIError ? sync.error.message : "Connector sync failed."}
						</Notice>
					)}
					{remove.isError && (
						<Notice tone="err">
							{remove.error instanceof APIError
								? remove.error.message
								: "Could not disconnect connector."}
						</Notice>
					)}
					{rows.length === 0 ? (
						<EmptyState
							title="No BYO-key connectors."
							hint="Add a tenant-local connector above to sync provider records with license and provenance metadata."
						/>
					) : (
						<Table
							rows={rows}
							rowKey={(c) => c.id}
							columns={[
								{
									key: "connector",
									label: "Connector",
									primary: true,
									render: (c: Connector) => (
										<div className="stack-sm">
											<strong>{c.name}</strong>
											<span className="note">{c.provider}</span>
										</div>
									),
								},
								{
									key: "status",
									label: "Status",
									render: (c: Connector) => (
										<span className="stack-sm">
											<StatusTag status={c.status} />
											{c.last_error && <span className="note">{c.last_error}</span>}
										</span>
									),
								},
								{
									key: "items",
									label: "Items",
									render: (c: Connector) => <Tag>{c.item_count.toLocaleString()}</Tag>,
								},
								{
									key: "last_sync",
									label: "Last sync",
									render: (c: Connector) => <Time value={c.last_sync_at} />,
								},
								{
									key: "actions",
									label: "Actions",
									hideLabel: true,
									nowrap: true,
									render: (c: Connector) => (
										<span className="flex items-center gap-2">
											<Button size="sm" onClick={() => setSelectedID(c.id)}>
												View items
											</Button>
											{isAdmin && (
												<>
													<Button
														size="sm"
														disabled={sync.isPending}
														onClick={() => sync.mutate(c.id)}
													>
														{sync.isPending && sync.variables === c.id ? "Syncing…" : "Sync"}
													</Button>
													<Button
														size="sm"
														variant="danger"
														disabled={remove.isPending}
														onClick={async () => {
															const ok = await confirmDialog({
																title: "Disconnect connector?",
																message: `This deletes ${c.name} and all ${c.item_count} stored tenant-local items immediately.`,
																confirmLabel: "Disconnect",
																tone: "danger",
															});
															if (ok) remove.mutate(c.id);
														}}
													>
														Disconnect
													</Button>
												</>
											)}
										</span>
									),
								},
							]}
						/>
					)}
					{selectedID && (
						<div className="stack-sm">
							<h4>Tenant-local items</h4>
							{items.isLoading && <p className="note">Loading items…</p>}
							{items.isError && (
								<Notice tone="err">
									{items.error instanceof APIError
										? items.error.message
										: "Could not load connector items."}
								</Notice>
							)}
							{items.data && items.data.items.length === 0 && (
								<EmptyState
									title="No stored items."
									hint="Run Sync to fetch tenant-local records from this provider connector."
								/>
							)}
							{items.data && items.data.items.length > 0 && (
								<Table
									rows={items.data.items}
									rowKey={(it) => it.id}
									columns={[
										{
											key: "item",
											label: "Item",
											primary: true,
											render: (it: ConnectorItems["items"][number]) => (
												<div className="stack-sm">
													<strong>{it.title || it.external_id}</strong>
													<span className="note">
														{it.external_id}
														{it.aliases.length > 0 ? ` · ${it.aliases.join(", ")}` : ""}
													</span>
												</div>
											),
										},
										{
											key: "severity",
											label: "Severity",
											render: (it: ConnectorItems["items"][number]) => <Tag>{it.severity}</Tag>,
										},
										{
											key: "package",
											label: "Package",
											render: (it: ConnectorItems["items"][number]) => (
												<span>
													{it.package_name || "—"}
													{it.ecosystem ? ` (${it.ecosystem})` : ""}
												</span>
											),
										},
										{
											key: "provenance",
											label: "License / provenance",
											render: (it: ConnectorItems["items"][number]) => (
												<div className="stack-sm">
													<span className="note">{it.license}</span>
													<span className="note">{it.redistribution_class}</span>
													<span className="note">raw sha256 {it.raw_sha256.slice(0, 12)}…</span>
												</div>
											),
										},
									]}
								/>
							)}
						</div>
					)}
				</div>
			</Card>
		</>
	);
}
