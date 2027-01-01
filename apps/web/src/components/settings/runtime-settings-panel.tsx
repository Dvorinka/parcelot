import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useMemo, useState } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { Button, Card, EmptyState, Field, Input, Notice, StatusTag, Tag } from "../ui";

type RuntimeSchemaResponse = ResponseOf<"/settings/runtime/schema", "get">;
type RuntimeResponse = ResponseOf<"/settings/runtime", "get">;
type RuntimeSetting = RuntimeResponse["settings"][number];

function groupKey(key: string): string {
	const idx = key.indexOf(".");
	return idx > 0 ? key.slice(0, idx) : "general";
}

export function RuntimeSettingsPanel() {
	const qc = useQueryClient();
	const [values, setValues] = useState<Record<string, string>>({});
	const [feedback, setFeedback] = useState("");

	const schema = useQuery({
		queryKey: ["settings-runtime-schema"],
		queryFn: () => api.get<RuntimeSchemaResponse>("/settings/runtime/schema"),
	});
	const runtime = useQuery({
		queryKey: ["settings-runtime"],
		queryFn: () => api.get<RuntimeResponse>("/settings/runtime"),
	});

	const save = useMutation({
		mutationFn: (updates: Record<string, string>) =>
			api.put<ResponseOf<"/settings/runtime", "put">>("/settings/runtime", {
				values: updates,
			}),
		onSuccess: (res) => {
			setValues({});
			const restart = (res as { restart_required?: string[] })?.restart_required ?? [];
			setFeedback(
				restart.length > 0
					? `Saved. Restart required for: ${restart.join(", ")}.`
					: "Saved and applied.",
			);
			void qc.invalidateQueries({ queryKey: ["settings-runtime"] });
			void qc.invalidateQueries({ queryKey: ["settings-runtime-schema"] });
		},
		onError: () => setFeedback(""),
	});
	const reset = useMutation({
		mutationFn: (key: string) =>
			api.delete<ResponseOf<"/settings/runtime/reset/{key}", "delete">>(
				`/settings/runtime/reset/${encodeURIComponent(key)}`,
			),
		onSuccess: () => {
			setFeedback("Override reset.");
			void qc.invalidateQueries({ queryKey: ["settings-runtime"] });
		},
	});
	const sync = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/settings/runtime/sync", "post">>("/settings/runtime/sync"),
		onSuccess: (res) => {
			const syncStatus = (res as { env_sync?: { status?: string } })?.env_sync?.status ?? "synced";
			setFeedback(`Managed ENV: ${syncStatus}.`);
			void qc.invalidateQueries({ queryKey: ["settings-runtime"] });
		},
	});

	const settings = runtime.data?.settings ?? [];
	const envSync = runtime.data?.env_sync;
	const workersSync = (
		runtime.data as { workers_env_sync?: RuntimeResponse["env_sync"] } | undefined
	)?.workers_env_sync;
	const groups = useMemo(() => {
		const map = new Map<string, RuntimeSetting[]>();
		for (const item of settings) {
			const key = groupKey(item.key);
			const list = map.get(key) ?? [];
			list.push(item);
			map.set(key, list);
		}
		return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
	}, [settings]);

	if (runtime.isLoading || schema.isLoading) {
		return (
			<Card title="Runtime settings" sub="Typed settings registry">
				<div className="pad note">Loading runtime settings…</div>
			</Card>
		);
	}

	const dirty = Object.entries(values).filter(([key, value]) => {
		const current = settings.find((s) => s.key === key);
		if (!current) return false;
		if (current.secret) return value.length > 0;
		return value !== (current.value ?? "");
	});
	const submit = (e: FormEvent) => {
		e.preventDefault();
		const updates: Record<string, string> = {};
		for (const [key, value] of dirty) updates[key] = value;
		if (Object.keys(updates).length > 0) save.mutate(updates);
	};

	const renderSync = (status: RuntimeResponse["env_sync"], label: string) => (
		<div className="stack-sm">
			<div className="flex flex-wrap items-center gap-2">
				<strong>{label}</strong>
				<StatusTag
					status={
						status.status === "synced"
							? "succeeded"
							: status.status === "pending"
								? "queued"
								: "failed"
					}
					label={status.status}
				/>
				<code className="note">{status.path}</code>
				{status.mode && <Tag>{status.mode}</Tag>}
			</div>
			{status.error && <Notice tone="err">{status.error}</Notice>}
			{status.drift && status.drift.length > 0 && (
				<div className="note">
					{status.drift.length} drift entr{status.drift.length === 1 ? "y" : "ies"}:{" "}
					{status.drift.map((d) => `${d.env} (${d.state})`).join(", ")}
				</div>
			)}
		</div>
	);

	return (
		<Card
			title="Runtime settings"
			sub="App override > ENV > default"
			testId="runtime-settings-panel"
			actions={
				<Button
					size="sm"
					disabled={sync.isPending}
					onClick={() => {
						setFeedback("");
						sync.mutate();
					}}
				>
					{sync.isPending ? "Syncing…" : "Sync managed ENV"}
				</Button>
			}
		>
			<div className="pad stack-sm">
				<p className="note">
					Settings saved here win over ENV and are written to the managed ENV file. Secrets are
					write-only and sealed at rest. Restart-required values apply after the next API restart;
					hot-reloadable values apply immediately.
				</p>
				{runtime.isError && (
					<Notice tone="err">
						{runtime.error instanceof APIError
							? runtime.error.message
							: "Could not load runtime settings."}
					</Notice>
				)}
				{envSync && renderSync(envSync, "Managed API ENV")}
				{workersSync && renderSync(workersSync, "Managed workers ENV")}
				{feedback && <Notice tone="ok">{feedback}</Notice>}
				{sync.isError && (
					<Notice tone="err">
						{sync.error instanceof APIError ? sync.error.message : "Managed ENV sync failed."}
					</Notice>
				)}
				{save.isError && (
					<Notice tone="err">
						{save.error instanceof APIError ? save.error.message : "Could not save settings."}
					</Notice>
				)}
				{reset.isError && (
					<Notice tone="err">
						{reset.error instanceof APIError ? reset.error.message : "Could not reset setting."}
					</Notice>
				)}
				{settings.length === 0 ? (
					<EmptyState
						title="No runtime settings registered."
						hint="The typed settings registry is empty."
					/>
				) : (
					<form className="stack-md" onSubmit={submit}>
						{groups.map(([group, entries]) => (
							<fieldset key={group} className="stack-sm">
								<legend className="text-[13px] font-medium capitalize">{group}</legend>
								{entries.map((item) => {
									const inputValue = values[item.key] ?? (item.secret ? "" : (item.value ?? ""));
									const current = settings.find((s) => s.key === item.key);
									const resetCurrent = current?.source === "app_override";
									return (
										<div key={item.key} className="grid gap-2">
											<Field
												label={`${item.key} · ${item.source}${item.bootstrap_only ? " · bootstrap-only" : ""}${item.restart_required && !item.bootstrap_only ? " · restart" : ""}${item.hot_reloadable ? " · hot" : ""}${item.secret ? ` · secret ${item.has_value ? "set" : "not set"}` : ""}`}
												hint={
													<span className="flex flex-wrap items-center gap-2">
														<Tag>{item.type}</Tag>
														ENV <code>{item.env}</code>
														{item.default && !item.secret ? ` · default ${item.default}` : ""}
													</span>
												}
											>
												<Input
													type={item.secret ? "password" : "text"}
													value={inputValue}
													disabled={item.bootstrap_only}
													readOnly={item.bootstrap_only}
													autoComplete="off"
													placeholder={
														item.bootstrap_only
															? "ENV-only bootstrap value"
															: item.secret
																? item.has_value
																	? "Stored secret (write new value to replace)"
																	: "Enter secret"
																: ""
													}
													onChange={(e) =>
														setValues((prev) => ({ ...prev, [item.key]: e.target.value }))
													}
												/>
											</Field>
											{resetCurrent && !item.bootstrap_only && (
												<div>
													<Button
														type="button"
														size="sm"
														disabled={reset.isPending}
														onClick={() => {
															setFeedback("");
															reset.mutate(item.key);
														}}
													>
														Reset to ENV/default
													</Button>
												</div>
											)}
										</div>
									);
								})}
							</fieldset>
						))}
						<div>
							<Button
								type="submit"
								variant="primary"
								disabled={save.isPending || dirty.length === 0}
							>
								{save.isPending
									? "Saving…"
									: dirty.length > 0
										? `Save ${dirty.length} change${dirty.length === 1 ? "" : "s"}`
										: "Save changes"}
							</Button>
						</div>
					</form>
				)}
			</div>
		</Card>
	);
}
