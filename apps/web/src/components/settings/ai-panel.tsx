import { AnalysisPanel, useDraftSettings, USE_CASES, type AIPolicy } from "../ai-draft";
import { Select, confirmDialog } from "../controls";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import type { components } from "../../lib/api.gen";
import { APIError, api } from "../../lib/api";
import {
	Button,
	Card,
	CheckRow,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	Stat,
	Stats,
	Table,
	Tag,
	Time,
} from "../ui";

type AIProvider = components["schemas"]["AIProvider"];
type AIPreset = {
	id: string;
	name: string;
	protocol: string;
	base_url: string;
	local: boolean;
	notes?: string;
};

type AIUsageGroup = components["schemas"]["AIUsageGroup"];
type AIUsageSummary = components["schemas"]["AIUsageSummary"];
function emptyPolicy(projectId: string | null = null): AIPolicy {
	return {
		project_id: projectId,
		enabled: false,
		all_projects: false,
		use_cases: [],
		model_overrides: {},
		daily_token_limit: 0,
		monthly_token_limit: 0,
		daily_cost_micros_limit: 0,
		monthly_cost_micros_limit: 0,
		hard_stop: true,
		alert_threshold: 0.8,
	};
}

function microsToUSD(micros: number): string {
	if (!micros) return "0";
	return String(Number((micros / 1_000_000).toFixed(6)));
}

function usdToMicros(value: string): number {
	const parsed = Number.parseFloat(value);
	return Number.isFinite(parsed) && parsed > 0 ? Math.round(parsed * 1_000_000) : 0;
}

function tokensToNumber(value: string): number {
	const parsed = Number.parseInt(value, 10);
	return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

function formatTokens(value: number): string {
	return value.toLocaleString();
}

function formatCost(micros: number): string {
	return `$${(micros / 1_000_000).toFixed(6)}`;
}

function statusTone(status: string): "ok" | "err" | "warn" | "outline" {
	switch (status) {
		case "ok":
			return "ok";
		case "error":
			return "err";
		case "disabled":
			return "warn";
		default:
			return "outline";
	}
}

function UseCasePicker({
	selected,
	onChange,
}: {
	selected: string[];
	onChange: (next: string[]) => void;
}) {
	const toggle = (id: string) => {
		onChange(selected.includes(id) ? selected.filter((item) => item !== id) : [...selected, id]);
	};
	return (
		<div className="grid-2" role="group" aria-label="AI use cases">
			{USE_CASES.map((useCase) => (
				<CheckRow key={useCase.id} label={useCase.label} hint={useCase.hint}>
					<input
						type="checkbox"
						checked={selected.includes(useCase.id)}
						onChange={() => toggle(useCase.id)}
					/>
				</CheckRow>
			))}
		</div>
	);
}

const limits: [keyof components["schemas"]["AIUseCaseLimits"], string][] = [
	["request_token_limit", "Tokens per request"],
	["request_cost_micros_limit", "USD per request"],
	["daily_token_limit", "Tokens per day"],
	["daily_cost_micros_limit", "USD per day"],
	["monthly_token_limit", "Tokens per month"],
	["monthly_cost_micros_limit", "USD per month"],
];

function PolicyForm({
	policy,
	onSave,
	saving,
	error,
	saveLabel,
	projectScope,
	testId,
}: {
	policy: AIPolicy;
	onSave: (next: AIPolicy) => void;
	saving: boolean;
	error?: unknown;
	saveLabel: string;
	projectScope?: boolean;
	testId: string;
}) {
	const [draft, setDraft] = useState<AIPolicy>(policy);
	useEffect(() => setDraft(policy), [policy]);
	const [dailyTokens, setDailyTokens] = useState(String(policy.daily_token_limit || ""));
	const [monthlyTokens, setMonthlyTokens] = useState(String(policy.monthly_token_limit || ""));
	const [dailyCost, setDailyCost] = useState(
		policy.daily_cost_micros_limit ? microsToUSD(policy.daily_cost_micros_limit) : "",
	);
	const [monthlyCost, setMonthlyCost] = useState(
		policy.monthly_cost_micros_limit ? microsToUSD(policy.monthly_cost_micros_limit) : "",
	);
	const [alertPercent, setAlertPercent] = useState(
		String(Math.round((policy.alert_threshold || 0.8) * 100)),
	);

	useEffect(() => {
		setDraft(policy);
		setDailyTokens(String(policy.daily_token_limit || ""));
		setMonthlyTokens(String(policy.monthly_token_limit || ""));
		setDailyCost(policy.daily_cost_micros_limit ? microsToUSD(policy.daily_cost_micros_limit) : "");
		setMonthlyCost(
			policy.monthly_cost_micros_limit ? microsToUSD(policy.monthly_cost_micros_limit) : "",
		);
		setAlertPercent(String(Math.round((policy.alert_threshold || 0.8) * 100)));
	}, [policy]);

	const submit = (event: FormEvent) => {
		event.preventDefault();
		const parsedAlert = Number.parseInt(alertPercent, 10);
		onSave({
			...draft,
			all_projects: projectScope ? false : draft.all_projects,
			daily_token_limit: tokensToNumber(dailyTokens),
			monthly_token_limit: tokensToNumber(monthlyTokens),
			daily_cost_micros_limit: usdToMicros(dailyCost),
			monthly_cost_micros_limit: usdToMicros(monthlyCost),
			hard_stop: draft.hard_stop,
			alert_threshold:
				Number.isFinite(parsedAlert) && parsedAlert > 0 && parsedAlert <= 100
					? parsedAlert / 100
					: 0.8,
		});
	};

	return (
		<form className="pad stack-sm" onSubmit={submit} data-testid={testId}>
			<div className="grid-2">
				<CheckRow
					label={
						projectScope ? "Enable AI for this project" : "Enable optional AI for this organization"
					}
					hint={
						projectScope
							? "Projects are off unless enabled here or by org all-projects scope."
							: "Off by default; no AI calls happen while disabled."
					}
				>
					<input
						type="checkbox"
						checked={draft.enabled}
						onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
					/>
				</CheckRow>
				{!projectScope && (
					<CheckRow
						label="Allow all projects"
						hint="Otherwise only projects with an enabled override may use AI."
					>
						<input
							type="checkbox"
							checked={draft.all_projects}
							onChange={(e) => setDraft({ ...draft, all_projects: e.target.checked })}
						/>
					</CheckRow>
				)}
			</div>
			<UseCasePicker
				selected={draft.use_cases}
				onChange={(next) => setDraft({ ...draft, use_cases: next })}
			/>
			{draft.use_cases.length > 0 && (
				<details>
					<summary>Model and limits by use case</summary>
					<p className="note">
						Leave the model blank to inherit it. Zero adds no limit. Per-request caps always apply.
					</p>
					{USE_CASES.filter((item) => draft.use_cases.includes(item.id)).map(({ id, label }) => (
						<div key={id} className="stack-sm">
							<strong>{label}</strong>
							<Field label={`${label} model`}>
								<Input
									value={draft.model_overrides?.[id] ?? ""}
									maxLength={200}
									placeholder="Inherit model"
									onChange={(e) => {
										const models = { ...draft.model_overrides };
										if (e.target.value) models[id] = e.target.value;
										else delete models[id];
										setDraft({ ...draft, model_overrides: models });
									}}
								/>
							</Field>
							<FormGrid>
								{limits.map(([key, title]) => {
									const cost = key.includes("cost");
									const value = draft.use_case_limits?.[id]?.[key] ?? 0;
									return (
										<Field key={key} label={title}>
											<Input
												type="number"
												min={0}
												step={cost ? 0.000001 : 1}
												value={value ? (cost ? microsToUSD(value) : value) : ""}
												placeholder="0"
												onChange={(e) =>
													setDraft({
														...draft,
														use_case_limits: {
															...draft.use_case_limits,
															[id]: {
																...draft.use_case_limits?.[id],
																[key]: cost
																	? usdToMicros(e.target.value)
																	: tokensToNumber(e.target.value),
															},
														},
													})
												}
											/>
										</Field>
									);
								})}
							</FormGrid>
						</div>
					))}
				</details>
			)}
			{projectScope && draft.use_cases.length === 0 && (
				<p className="note">
					No project use cases selected: project override inherits the org use-case allowlist.
				</p>
			)}
			<FormGrid>
				<Field label="Daily token limit" hint="0 = unlimited. Hard stop blocks calls when reached.">
					<Input
						type="number"
						min={0}
						value={dailyTokens}
						onChange={(e) => setDailyTokens(e.target.value)}
					/>
				</Field>
				<Field label="Monthly token limit" hint="0 = unlimited.">
					<Input
						type="number"
						min={0}
						value={monthlyTokens}
						onChange={(e) => setMonthlyTokens(e.target.value)}
					/>
				</Field>
				<Field
					label="Daily cost limit (USD)"
					hint="Estimated from pricing table; unknown pricing is labelled."
				>
					<Input
						type="number"
						min={0}
						step="0.000001"
						value={dailyCost}
						onChange={(e) => setDailyCost(e.target.value)}
					/>
				</Field>
				<Field label="Monthly cost limit (USD)" hint="0 = unlimited.">
					<Input
						type="number"
						min={0}
						step="0.000001"
						value={monthlyCost}
						onChange={(e) => setMonthlyCost(e.target.value)}
					/>
				</Field>
				<Field label="Alert threshold (%)" hint="Soft warning threshold, 1-100.">
					<Input
						type="number"
						min={1}
						max={100}
						value={alertPercent}
						onChange={(e) => setAlertPercent(e.target.value)}
					/>
				</Field>
				<CheckRow label="Hard stop at limit" hint="Refuse calls rather than exceeding the budget.">
					<input
						type="checkbox"
						checked={draft.hard_stop}
						onChange={(e) => setDraft({ ...draft, hard_stop: e.target.checked })}
					/>
				</CheckRow>
			</FormGrid>
			{error !== undefined && error !== null && (
				<Notice tone="err">
					{error instanceof APIError ? error.message : "Could not save AI policy."}
				</Notice>
			)}
			<div>
				<Button type="submit" variant="primary" disabled={saving}>
					{saving ? "Saving…" : saveLabel}
				</Button>
			</div>
		</form>
	);
}

export function AIPanel() {
	const qc = useQueryClient();

	const presetsQuery = useQuery({
		queryKey: ["ai-presets"],
		queryFn: () => api.get<{ presets: AIPreset[] }>("/ai/providers/presets"),
	});

	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<{ projects: { id: string; name: string; slug: string }[] }>("/projects"),
	});
	const usageQuery = useQuery({
		queryKey: ["ai-usage"],
		queryFn: () => api.get<{ summary: AIUsageSummary }>("/ai/usage/summary"),
	});

	const projects = projectsQuery.data?.projects ?? [];
	const [projectId, setProjectId] = useState("");
	const selectedProject = projects.find((p) => p.id === projectId) ?? projects[0];
	const effectiveProjectId = selectedProject?.id ?? "";
	const { providersQuery, orgPolicyQuery, projectPolicyQuery, prefsQuery } = useDraftSettings(
		effectiveProjectId,
		true,
	);
	const [discoveredModels, setDiscoveredModels] = useState<Record<string, string[]>>({});
	const [invoiceUSD, setInvoiceUSD] = useState("");
	const [invoiceTokens, setInvoiceTokens] = useState("");
	const [reconcileResult, setReconcileResult] = useState<{
		estimated_cost_usd: number;
		recorded_tokens: number;
		cost_delta_usd?: number | null;
		variance_percent?: number | null;
		token_delta?: number | null;
		cost_unknown_requests: number;
	} | null>(null);
	const [reconcileError, setReconcileError] = useState<string | null>(null);
	const discoverModels = useMutation({
		mutationFn: (id: string) =>
			api.get<{ provider_id: string; models: string[] }>(`/ai/providers/${id}/models`),
		onSuccess: (res) => {
			setProviderError(null);
			setDiscoveredModels((prev) => ({ ...prev, [res.provider_id]: res.models }));
			setProviderNotice(`Discovered ${res.models.length} model(s).`);
		},
		onError: (err) => {
			setProviderNotice(null);
			setProviderError(err instanceof APIError ? err.message : "Model discovery failed.");
		},
	});
	const savePrefs = useMutation({
		mutationFn: (aiOptOut: boolean) =>
			api.put<{ preferences: { ai_opt_out: boolean } }>("/ai/preferences", {
				ai_opt_out: aiOptOut,
			}),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["ai-preferences"] }),
	});
	const runReconcile = useMutation({
		mutationFn: () => {
			const qs = new URLSearchParams();
			if (invoiceUSD.trim()) qs.set("invoice_total_usd", invoiceUSD.trim());
			if (invoiceTokens.trim()) qs.set("invoice_tokens", invoiceTokens.trim());
			return api.get<{
				estimated_cost_usd: number;
				recorded_tokens: number;
				cost_delta_usd?: number | null;
				variance_percent?: number | null;
				token_delta?: number | null;
				cost_unknown_requests: number;
			}>(`/ai/usage/reconcile${qs.toString() ? `?${qs.toString()}` : ""}`);
		},
		onSuccess: (res) => {
			setReconcileError(null);
			setReconcileResult(res);
		},
		onError: (err) => {
			setReconcileResult(null);
			setReconcileError(err instanceof APIError ? err.message : "Reconciliation failed.");
		},
	});
	const providers = providersQuery.data?.providers ?? [];
	const presets = presetsQuery.data?.presets ?? [];

	const orgPolicy = orgPolicyQuery.data?.policy ?? emptyPolicy();

	const [editingId, setEditingId] = useState<string | null>(null);
	const [editingHasKey, setEditingHasKey] = useState(false);
	const [name, setName] = useState("");
	const [presetId, setPresetId] = useState("openai");
	const [protocol, setProtocol] = useState("openai-compatible");
	const [baseUrl, setBaseUrl] = useState("https://api.openai.com/v1");
	const [model, setModel] = useState("");
	const [apiVersion, setApiVersion] = useState("");
	const [apiKey, setApiKey] = useState("");
	const [enabled, setEnabled] = useState(true);
	const [providerNotice, setProviderNotice] = useState<string | null>(null);
	const [providerError, setProviderError] = useState<string | null>(null);

	const applyPreset = (id: string) => {
		setPresetId(id);
		const preset = presets.find((item) => item.id === id);
		if (preset) {
			setProtocol(preset.protocol);
			setBaseUrl(preset.base_url);
		}
	};

	const resetProviderForm = () => {
		setEditingId(null);
		setEditingHasKey(false);
		setName("");
		setPresetId("openai");
		setProtocol("openai-compatible");
		setBaseUrl("https://api.openai.com/v1");
		setModel("");
		setApiVersion("");
		setApiKey("");
		setEnabled(true);
	};

	const saveProvider = useMutation({
		mutationFn: () => {
			const body: Record<string, unknown> = {
				name: name.trim(),
				preset: presetId,
				protocol,
				base_url: baseUrl.trim(),
				model: model.trim(),
				api_version: apiVersion.trim(),
				enabled,
			};
			if (apiKey.trim() !== "") body.api_key = apiKey.trim();
			if (editingId) {
				return api.put(`/ai/providers/${editingId}`, body);
			}
			return api.post("/ai/providers", body);
		},
		onSuccess: () => {
			setProviderNotice(editingId ? "Provider updated." : "Provider created.");
			setProviderError(null);
			resetProviderForm();
			void qc.invalidateQueries({ queryKey: ["ai-providers"] });
			void qc.invalidateQueries({ queryKey: ["ai-usage"] });
		},
		onError: (err) => {
			setProviderNotice(null);
			setProviderError(err instanceof APIError ? err.message : "Could not save provider.");
		},
	});

	const startEdit = (provider: AIProvider) => {
		setEditingId(provider.id);
		setEditingHasKey(provider.has_api_key);
		setName(provider.name);
		setPresetId(provider.preset || "custom-openai-compatible");
		setProtocol(provider.protocol);
		setBaseUrl(provider.base_url);
		setModel(provider.model);
		setApiVersion(provider.api_version);
		setApiKey("");
		setEnabled(provider.enabled);
		setProviderNotice(null);
		setProviderError(null);
	};

	const testProvider = useMutation({
		mutationFn: (id: string) =>
			api.post<{ ok: boolean; result?: { latency_ms?: number; error?: string } }>(
				`/ai/providers/${id}/test`,
			),
		onSuccess: (data) => {
			setProviderError(null);
			setProviderNotice(
				data.ok
					? `Connection test passed${data.result?.latency_ms !== undefined ? ` (${data.result.latency_ms} ms)` : ""}.`
					: `Connection test failed: ${data.result?.error ?? "check provider settings."}`,
			);
			void qc.invalidateQueries({ queryKey: ["ai-providers"] });
			void qc.invalidateQueries({ queryKey: ["ai-usage"] });
		},
		onError: (err) => {
			setProviderNotice(null);
			setProviderError(err instanceof APIError ? err.message : "Connection test failed.");
			void qc.invalidateQueries({ queryKey: ["ai-usage"] });
		},
	});

	const deleteProvider = useMutation({
		mutationFn: (id: string) => api.delete(`/ai/providers/${id}`),
		onSuccess: () => {
			setProviderNotice("Provider deleted.");
			void qc.invalidateQueries({ queryKey: ["ai-providers"] });
			void qc.invalidateQueries({ queryKey: ["ai-usage"] });
		},
		onError: (err) =>
			setProviderError(err instanceof APIError ? err.message : "Could not delete provider."),
	});

	const clearProviderKey = useMutation({
		mutationFn: (id: string) => api.put(`/ai/providers/${id}`, { api_key: "" }),
		onSuccess: () => {
			setProviderNotice("Stored API key cleared.");
			setEditingHasKey(false);
			void qc.invalidateQueries({ queryKey: ["ai-providers"] });
		},
		onError: (err) =>
			setProviderError(err instanceof APIError ? err.message : "Could not clear key."),
	});

	const saveOrgPolicy = useMutation({
		mutationFn: (next: AIPolicy) => api.put("/ai/policy", next),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["ai-policy"] }),
	});

	const projectPolicy = projectPolicyQuery.data?.policy ?? emptyPolicy(effectiveProjectId || null);
	const saveProjectPolicy = useMutation({
		mutationFn: (next: AIPolicy) => api.put(`/projects/${effectiveProjectId}/ai-policy`, next),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["ai-project-policy", effectiveProjectId] });
		},
	});

	const submitProvider = (event: FormEvent) => {
		event.preventDefault();
		if (!name.trim() || !baseUrl.trim() || !model.trim()) return;
		saveProvider.mutate();
	};

	const usage = usageQuery.data?.summary;
	const totals = usage?.totals;

	return (
		<div className="stack" data-testid="ai-panel">
			<Notice tone="live">
				Optional AI enhancement. Parcelot works without a provider. Testing a connection sends a
				short message. Drafts require a saved policy and a manual request. They never change
				findings or publish changes.
			</Notice>

			<Card
				title="AI providers"
				sub="Optional, disabled by default · API keys are write-only and sealed"
				testId="ai-providers-card"
			>
				<div className="pad stack-sm">
					{providerNotice && <Notice tone="ok">{providerNotice}</Notice>}
					{providerError && <Notice tone="err">{providerError}</Notice>}
					{providers.length === 0 ? (
						<EmptyState
							title="No AI provider configured"
							hint="Connect a predefined or OpenAI-compatible provider below if you want optional AI help. Everything works without one."
						/>
					) : (
						<Table<AIProvider>
							rows={providers}
							rowKey={(p) => p.id}
							minWidth={760}
							testId="ai-provider-table"
							columns={[
								{
									key: "name",
									label: "Provider",
									primary: true,
									render: (p) => (
										<>
											<span className="cell-main">{p.name}</span>
											<div className="cell-sub mono">
												{p.preset || "custom"} · {p.protocol} · {p.model}
											</div>
											{p.base_url && <div className="cell-sub mono">{p.base_url}</div>}
										</>
									),
								},
								{
									key: "status",
									label: "Status",
									render: (p) => (
										<>
											<Tag tone={statusTone(p.status)}>{p.status}</Tag>
											{p.last_tested_at && (
												<div className="cell-sub">
													Tested <Time value={p.last_tested_at} />
												</div>
											)}
											{p.last_error && <div className="cell-sub">{p.last_error}</div>}
										</>
									),
								},
								{
									key: "key",
									label: "API key",
									render: (p) => (
										<Tag tone={p.has_api_key ? "ok" : "outline"}>
											{p.has_api_key ? "sealed" : "not set"}
										</Tag>
									),
								},
								{
									key: "enabled",
									label: "Enabled",
									render: (p) => (
										<Tag tone={p.enabled ? "ok" : "warn"}>{p.enabled ? "on" : "off"}</Tag>
									),
								},
								{
									key: "actions",
									label: "Actions",
									hideLabel: true,
									align: "right",
									render: (p) => (
										<div
											className="actions-row"
											style={{
												display: "grid",
												gridTemplateColumns: "repeat(2, max-content)",
												gap: "4px",
												justifyContent: "end",
											}}
										>
											<Button size="sm" onClick={() => startEdit(p)}>
												Edit
											</Button>
											<Button
												size="sm"
												onClick={() => testProvider.mutate(p.id)}
												disabled={!p.enabled || testProvider.isPending}
											>
												Test
											</Button>
											<Button
												size="sm"
												onClick={() => discoverModels.mutate(p.id)}
												disabled={discoverModels.isPending}
											>
												Models
											</Button>
											<Button
												size="sm"
												variant="danger"
												onClick={async () => {
													if (
														await confirmDialog({
															title: "Delete AI provider",
															message: `Delete "${p.name}"? Its sealed key is removed permanently.`,
															confirmLabel: "Delete provider",
														})
													) {
														deleteProvider.mutate(p.id);
													}
												}}
											>
												Delete
											</Button>
										</div>
									),
								},
							]}
						/>
					)}

					{providers.length > 0 && Object.keys(discoveredModels).length > 0 && (
						<div className="stack-sm">
							{Object.entries(discoveredModels).map(([pid, list]) => {
								const pname = providers.find((item) => item.id === pid)?.name ?? pid;
								return (
									<div key={pid} className="note mono">
										{pname}: {list.length ? list.join(", ") : "none returned"}
									</div>
								);
							})}
						</div>
					)}

					<form className="stack-sm" onSubmit={submitProvider} data-testid="ai-provider-form">
						<h3 className="text-[13px] font-semibold">
							{editingId ? "Edit provider" : "Connect provider"}
						</h3>
						<FormGrid>
							<Field label="Name" hint="Unique in this organization.">
								<Input
									value={name}
									onChange={(e) => setName(e.target.value)}
									placeholder="team-openai"
									required
								/>
							</Field>
							<Field label="Preset">
								<Select
									className="input"
									value={presetId}
									onChange={(e) => applyPreset(e.target.value)}
								>
									{presets.map((preset) => (
										<option key={preset.id} value={preset.id}>
											{preset.name}
											{preset.local ? " (local)" : ""}
										</option>
									))}
								</Select>
							</Field>
							<Field label="Protocol">
								<Select
									className="input"
									value={protocol}
									onChange={(e) => setProtocol(e.target.value)}
								>
									<option value="openai-compatible">openai-compatible</option>
									<option value="anthropic">anthropic</option>
									<option value="gemini">gemini</option>
									<option value="azure-openai">azure-openai</option>
								</Select>
							</Field>
							<Field
								label="Base URL"
								hint="HTTPS required except loopback/private/local providers."
							>
								<Input
									value={baseUrl}
									onChange={(e) => setBaseUrl(e.target.value)}
									placeholder="https://api.openai.com/v1"
									required
								/>
							</Field>
							<Field label="Model" hint="Model id or Azure deployment name.">
								<Input
									value={model}
									onChange={(e) => setModel(e.target.value)}
									placeholder="gpt-4.1-mini"
									required
								/>
							</Field>
							<Field label="API version" hint="Optional; Azure OpenAI only.">
								<Input value={apiVersion} onChange={(e) => setApiVersion(e.target.value)} />
							</Field>
							<Field
								label="API key"
								hint={
									editingId
										? "Leave blank to keep the existing sealed key."
										: "Write-only; sealed under PARCELOT_SECRET_KEY."
								}
							>
								<Input
									type="password"
									autoComplete="new-password"
									value={apiKey}
									onChange={(e) => setApiKey(e.target.value)}
									placeholder={editingId ? "unchanged" : "sk-…"}
								/>
							</Field>
							<CheckRow label="Enabled" hint="Disabled providers are never called.">
								<input
									type="checkbox"
									checked={enabled}
									onChange={(e) => setEnabled(e.target.checked)}
								/>
							</CheckRow>
						</FormGrid>
						<div className="actions-row">
							<Button
								type="submit"
								variant="primary"
								disabled={
									saveProvider.isPending || !name.trim() || !baseUrl.trim() || !model.trim()
								}
							>
								{saveProvider.isPending ? "Saving…" : editingId ? "Save provider" : "Add provider"}
							</Button>
							{editingId && (
								<Button type="button" onClick={resetProviderForm}>
									Cancel edit
								</Button>
							)}
							{editingId && editingHasKey && (
								<Button
									type="button"
									onClick={() => clearProviderKey.mutate(editingId)}
									disabled={clearProviderKey.isPending}
								>
									Clear stored key
								</Button>
							)}
						</div>
					</form>
				</div>
			</Card>

			<Card
				title="Organization AI policy"
				sub="Default off · use cases, scope and budgets"
				testId="ai-org-policy"
			>
				{orgPolicyQuery.isError ? (
					<div className="pad">
						<Notice tone="err">Could not load organization AI policy.</Notice>
					</div>
				) : (
					<PolicyForm
						policy={orgPolicy}
						onSave={(next) => saveOrgPolicy.mutate(next)}
						saving={saveOrgPolicy.isPending}
						error={saveOrgPolicy.error}
						saveLabel="Save organization policy"
						testId="ai-org-policy-form"
					/>
				)}
			</Card>

			<Card
				title="Project override"
				sub="Enable AI only for selected projects or narrow use cases"
				testId="ai-project-policy"
			>
				<div className="pad stack-sm">
					{projects.length === 0 ? (
						<EmptyState
							title="No projects"
							hint="Connect and sync a repository to configure a project override."
						/>
					) : (
						<>
							<Field label="Project">
								<Select
									className="input"
									value={effectiveProjectId}
									onChange={(e) => setProjectId(e.target.value)}
								>
									{projects.map((project) => (
										<option key={project.id} value={project.id}>
											{project.name} ({project.slug})
										</option>
									))}
								</Select>
							</Field>
							{projectPolicyQuery.isLoading ? (
								<p className="note">Loading project policy…</p>
							) : (
								<PolicyForm
									policy={projectPolicy}
									onSave={(next) => saveProjectPolicy.mutate(next)}
									saving={saveProjectPolicy.isPending}
									error={saveProjectPolicy.error}
									saveLabel="Save project policy"
									projectScope
									testId="ai-project-policy-form"
								/>
							)}
						</>
					)}
				</div>
			</Card>

			{effectiveProjectId && projectPolicyQuery.data && orgPolicyQuery.data && (
				<AnalysisPanel
					key={effectiveProjectId}
					projectId={effectiveProjectId}
					projectName={selectedProject?.name ?? ""}
					providers={providers}
					org={orgPolicy}
					project={projectPolicy}
				/>
			)}
			<Card
				title="AI usage and estimated cost"
				sub="Lifetime totals include pending reservations. Limits reset at midnight UTC each day or month."
				testId="ai-usage-summary"
			>
				<div className="pad stack-sm">
					{usageQuery.isError && <Notice tone="err">Could not load AI usage.</Notice>}
					{totals && (
						<Stats label="AI usage totals">
							<Stat label="Requests" value={formatTokens(totals.requests)} />
							<Stat label="Total tokens" value={formatTokens(totals.total_tokens)} />
							<Stat label="Estimated cost" value={formatCost(totals.cost_micros)} />
							<Stat
								label="Unknown cost"
								value={`${formatTokens(totals.cost_unknown_requests)} req`}
							/>
						</Stats>
					)}
					{usage?.recent?.length ? (
						<div className="stack-sm" style={{ overflowWrap: "anywhere" }}>
							<strong>Latest requests</strong>
							{usage.recent.map((entry) => (
								<div key={entry.id}>
									<Tag tone={statusTone(entry.status)}>{entry.status}</Tag> {entry.model} ·{" "}
									{entry.use_case.replaceAll("_", " ")} · <Time value={entry.created_at} />
									{entry.budget_warning && (
										<Tag tone="warn">
											{entry.status === "blocked" ? "Budget stop" : "Budget warning"}
										</Tag>
									)}
									<div className="note">
										{entry.status === "blocked" ? (
											"No provider call"
										) : (
											<>
												{entry.estimated_tokens ? "Reserved estimate" : "Reported"} ·{" "}
												{formatTokens(entry.input_tokens + entry.output_tokens)} tokens ·{" "}
												{entry.latency_ms} ms ·{" "}
												{entry.cost_known
													? `${formatCost(entry.cost_micros)} estimated from ${entry.pricing_source} (${entry.pricing_version}, ${entry.pricing_date})`
													: "Price unknown"}
											</>
										)}
									</div>
								</div>
							))}
						</div>
					) : null}
					{!usage || usage.by_use_case.length === 0 ? (
						<EmptyState
							title="No AI usage yet"
							hint="Usage appears here after a connection test or an enabled AI enrichment call."
						/>
					) : (
						<Table<AIUsageGroup>
							rows={usage.by_use_case}
							rowKey={(g) => `use-${g.key}`}
							minWidth={640}
							testId="ai-usage-table"
							columns={[
								{ key: "use_case", label: "Use case", primary: true, render: (g) => g.key },
								{
									key: "requests",
									label: "Requests",
									align: "right",
									render: (g) => formatTokens(g.requests),
								},
								{
									key: "tokens",
									label: "Tokens",
									align: "right",
									render: (g) => (
										<>
											{formatTokens(g.total_tokens)}
											<br />
											<meter
												aria-label={g.key + " share of total tokens"}
												min={0}
												max={Math.max(1, usage.totals.total_tokens)}
												value={g.total_tokens}
											/>
										</>
									),
								},
								{
									key: "cost",
									label: "Known cost",
									align: "right",
									render: (g) => formatCost(g.cost_micros),
								},
								{
									key: "unknown",
									label: "Unknown/error",
									align: "right",
									render: (g) =>
										`${formatTokens(g.cost_unknown_requests)} / ${formatTokens(g.error_requests)}`,
								},
							]}
						/>
					)}
				</div>
			</Card>

			<Card
				title="Personal AI preference"
				sub="Opt out of optional inline AI controls for your account without changing org policy"
				testId="ai-user-preferences"
			>
				<div className="pad stack-sm">
					<CheckRow
						label="Hide optional AI controls for my account"
						hint="Suppresses inline AI assist cards on Vulnerabilities and Watchtower."
					>
						<input
							type="checkbox"
							checked={Boolean(prefsQuery.data?.preferences.ai_opt_out)}
							disabled={savePrefs.isPending}
							onChange={(e) => savePrefs.mutate(e.target.checked)}
						/>
					</CheckRow>
					{savePrefs.isError && <Notice tone="err">Could not save personal AI preference.</Notice>}
				</div>
			</Card>

			<Card
				title="Invoice reconciliation"
				sub="Compare recorded usage estimates against a provider invoice"
				testId="ai-reconciliation"
			>
				<div className="pad stack-sm">
					<FormGrid>
						<Field label="Invoice total (USD)">
							<Input
								type="number"
								min={0}
								step="0.0001"
								value={invoiceUSD}
								onChange={(e) => setInvoiceUSD(e.target.value)}
								placeholder="12.50"
							/>
						</Field>
						<Field label="Invoice tokens">
							<Input
								type="number"
								min={0}
								step="1"
								value={invoiceTokens}
								onChange={(e) => setInvoiceTokens(e.target.value)}
								placeholder="500000"
							/>
						</Field>
					</FormGrid>
					<div>
						<Button
							size="sm"
							variant="primary"
							disabled={runReconcile.isPending}
							onClick={() => runReconcile.mutate()}
						>
							{runReconcile.isPending ? "Checking..." : "Reconcile usage"}
						</Button>
					</div>
					{reconcileError && <Notice tone="err">{reconcileError}</Notice>}
					{reconcileResult && (
						<div className="note mono">
							Recorded: ${reconcileResult.estimated_cost_usd.toFixed(6)} /{" "}
							{reconcileResult.recorded_tokens} tok (unknown-cost req:{" "}
							{reconcileResult.cost_unknown_requests})
							{reconcileResult.cost_delta_usd != null
								? ` · Cost delta: $${reconcileResult.cost_delta_usd.toFixed(6)}`
								: ""}
							{reconcileResult.variance_percent != null
								? ` (${reconcileResult.variance_percent}%)`
								: ""}
							{reconcileResult.token_delta != null
								? ` · Token delta: ${reconcileResult.token_delta}`
								: ""}
						</div>
					)}
				</div>
			</Card>
		</div>
	);
}
