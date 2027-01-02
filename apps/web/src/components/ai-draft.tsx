import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, apiErrorMessage, type ResponseOf } from "../lib/api";
import type { components } from "../lib/api.gen";
import { Select } from "./controls";
import { Button, Card, CopyButton, CheckRow, EmptyState, Field, FormGrid, Notice } from "./ui";

type AIProvider = components["schemas"]["AIProvider"];
export type AIPolicy = Omit<components["schemas"]["AIPolicy"], "id" | "org_id"> & {
	id?: string;
	org_id?: string;
};
export const USE_CASES: {
	id: components["schemas"]["AIAnalysisInput"]["use_case"];
	label: string;
	hint: string;
}[] = [
	{
		id: "triage_explanation",
		label: "Triage explanation",
		hint: "Plain-language finding help with citations",
	},
	{ id: "pr_draft", label: "PR draft", hint: "Draft PR title/body and test plan" },
	{ id: "issue_draft", label: "Issue draft", hint: "Draft tracking issue text" },
	{
		id: "intel_analysis",
		label: "Threat/news analysis",
		hint: "Summarize matched threat signals",
	},
	{
		id: "codebase_context",
		label: "Codebase context",
		hint: "Summarize dependency ecosystems and reachability",
	},
	{
		id: "remediation_plan",
		label: "Remediation plan",
		hint: "Draft upgrade/test/rollback checklist",
	},
	{ id: "release_notes", label: "Release notes", hint: "Draft customer-facing release summary" },
];

export type UserAIPreferences = {
	ai_opt_out: boolean;
	default_use_case: string;
	preferred_model: string;
};

export function useDraftSettings(projectId: string, settings = false) {
	const orgPolicyQuery = useQuery({
		queryKey: ["ai-policy"],
		queryFn: () => api.get<{ policy: AIPolicy }>("/ai/policy"),
	});
	const prefsQuery = useQuery({
		queryKey: ["ai-preferences"],
		queryFn: () => api.get<{ preferences: UserAIPreferences }>("/ai/preferences"),
	});
	const enabled = settings || Boolean(orgPolicyQuery.data?.policy.enabled);
	const providersQuery = useQuery({
		queryKey: ["ai-providers"],
		queryFn: () => api.get<{ providers: AIProvider[] }>("/ai/providers"),
		enabled,
	});
	const projectPolicyQuery = useQuery({
		queryKey: ["ai-project-policy", projectId],
		queryFn: () => api.get<{ policy: AIPolicy }>(`/projects/${projectId}/ai-policy`),
		enabled: enabled && projectId !== "",
	});
	return { providersQuery, projectPolicyQuery, orgPolicyQuery, prefsQuery };
}

export function InlineAIActionCard({
	surface,
	defaultQuestion,
}: {
	surface: string;
	defaultQuestion: string;
}) {
	const { orgPolicyQuery, prefsQuery, providersQuery } = useDraftSettings("");
	const [question, setQuestion] = useState(defaultQuestion);
	const queryMut = useMutation({
		mutationFn: () =>
			api.post<{ answer: string; citations?: { ref: string; detail?: string }[] }>("/ai/query", {
				question: question.trim() || defaultQuestion,
			}),
	});
	const orgEnabled = Boolean(orgPolicyQuery.data?.policy.enabled);
	const optedOut = Boolean(prefsQuery.data?.preferences.ai_opt_out);
	const hasEnabledProvider = Boolean(providersQuery.data?.providers.some((p) => p.enabled));
	if (!orgEnabled || optedOut || !hasEnabledProvider) return null;
	return (
		<Card
			title={`Optional AI assist (${surface})`}
			sub="Deterministic read-only grounded query over local evidence; hide anytime in Settings > AI"
			testId={`inline-ai-${surface.toLowerCase()}`}
		>
			<div className="pad stack-sm">
				<div className="actions-row">
					<input
						className="input flex-1 min-w-44"
						value={question}
						onChange={(e) => setQuestion(e.target.value)}
						aria-label={`Grounded query for ${surface}`}
					/>
					<Button
						size="sm"
						variant="primary"
						disabled={queryMut.isPending}
						onClick={() => queryMut.mutate()}
					>
						{queryMut.isPending ? "Running..." : "Ask evidence"}
					</Button>
				</div>
				{queryMut.isError && <Notice tone="err">{apiErrorMessage(queryMut.error)}</Notice>}
				{queryMut.data && (
					<div className="stack-sm">
						<p>{queryMut.data.answer}</p>
					</div>
				)}
			</div>
		</Card>
	);
}

export function ProjectDraft({
	projectId,
	projectName,
}: {
	projectId: string;
	projectName: string;
}) {
	const { orgPolicyQuery, projectPolicyQuery, providersQuery } = useDraftSettings(projectId);
	if (!orgPolicyQuery.data?.policy.enabled || !projectPolicyQuery.data || !providersQuery.data)
		return null;
	return (
		<AnalysisPanel
			key={projectId}
			projectId={projectId}
			projectName={projectName}
			org={orgPolicyQuery.data.policy}
			project={projectPolicyQuery.data.policy}
			providers={providersQuery.data.providers}
			inline
		/>
	);
}

export function AnalysisPanel({
	projectName,
	inline = false,
	projectId,
	providers,
	org,
	project,
}: {
	projectId: string;
	projectName: string;
	inline?: boolean;
	providers: AIProvider[];
	org: AIPolicy;
	project: AIPolicy;
}) {
	const qc = useQueryClient();
	const [providerId, setProviderId] = useState("");
	const [kind, setKind] = useState("");
	const [includePackages, setIncludePackages] = useState(false);
	const hasOverride = Boolean(project.id && project.id !== "00000000-0000-0000-0000-000000000000");
	const allowed = USE_CASES.filter(
		(item) =>
			org.enabled &&
			org.use_cases.includes(item.id) &&
			(hasOverride
				? project.enabled && (project.use_cases.length === 0 || project.use_cases.includes(item.id))
				: org.all_projects),
	);
	const enabled = providers.filter((p) => p.enabled);
	const provider = enabled.find((p) => p.id === providerId);
	const selected = allowed.find((item) => item.id === kind);
	const path = `/projects/${projectId}/ai-analyses`;
	const queue = useMutation({
		mutationFn: (body: components["schemas"]["AIAnalysisInput"]) =>
			api.post<ResponseOf<"/projects/{id}/ai-analyses", "post">>(path, body),
	});
	const jobId = queue.data?.job_id;
	const result = useQuery({
		queryKey: ["ai-analysis", projectId, jobId],
		enabled: Boolean(jobId),
		queryFn: () =>
			api.get<ResponseOf<"/projects/{id}/ai-analyses/{job_id}", "get">>(`${path}/${jobId}`),
		refetchInterval: (query) =>
			["queued", "running"].includes(query.state.data?.status ?? "") ? 1500 : false,
	});
	const status = result.data?.status;
	const busy = queue.isPending || result.isLoading || status === "queued" || status === "running";
	useEffect(() => {
		if (status && status !== "queued" && status !== "running") {
			void qc.invalidateQueries({ queryKey: ["ai-usage"] });
			void qc.invalidateQueries({ queryKey: ["ai-providers"] });
		}
	}, [qc, status, jobId]);
	const draft = result.data?.artifact;
	if (inline && (!enabled.length || !allowed.length)) return null;
	return (
		<Card title="Project draft" sub={projectName} testId="ai-analysis">
			<div className="pad stack-sm">
				{!allowed.length || !enabled.length ? (
					<EmptyState
						title="Drafts are off"
						hint="Enable a provider and allow a use case for the selected project in the saved policies above."
					/>
				) : (
					<>
						<FormGrid>
							<Field label="Draft provider">
								<Select
									className="input"
									value={provider?.id ?? ""}
									disabled={busy}
									onChange={(e) => {
										queue.reset();
										setProviderId(e.target.value);
									}}
								>
									<option value="">Select a provider</option>
									{enabled.map((p) => (
										<option key={p.id} value={p.id}>
											{p.name}
										</option>
									))}
								</Select>
							</Field>
							<Field label="Draft type">
								<Select
									className="input"
									value={selected?.id ?? ""}
									disabled={busy}
									onChange={(e) => {
										queue.reset();
										setKind(e.target.value);
									}}
								>
									<option value="">Select a use case</option>
									{allowed.map((item) => (
										<option key={item.id} value={item.id}>
											{item.label}
										</option>
									))}
								</Select>
							</Field>
						</FormGrid>
						<CheckRow
							label="Include package names and versions"
							hint="Includes known fixed versions. Source code, paths and advisory prose stay local."
						>
							<input
								type="checkbox"
								checked={includePackages}
								disabled={busy}
								onChange={(e) => {
									queue.reset();
									setIncludePackages(e.target.checked);
								}}
							/>
						</CheckRow>
						<p className="note" style={{ overflowWrap: "anywhere" }}>
							Send advisory IDs, ecosystems, severity, reachability and intelligence signals for up
							to five active findings in <strong>{projectName}</strong>
							{provider && selected
								? ` to ${provider.name} (${project.model_overrides?.[kind] || org.model_overrides?.[kind] || provider.model})`
								: ""}
							. Provider charges may apply.
						</p>
						<div>
							<Button
								variant="primary"
								disabled={!provider || !selected || busy}
								onClick={() => {
									if (provider && selected)
										queue.mutate({
											provider_id: provider.id,
											use_case: selected.id,
											include_packages: includePackages,
										});
								}}
							>
								{busy ? "Preparing draft…" : "Generate draft"}
							</Button>
						</div>
					</>
				)}
				{queue.isError && <Notice tone="err">{apiErrorMessage(queue.error)}</Notice>}
				{result.isError && (
					<Notice tone="err">
						Could not load this draft. <Button onClick={() => void result.refetch()}>Retry</Button>
					</Notice>
				)}
				{result.data?.message && <Notice tone="warn">{result.data.message}</Notice>}
				{draft && (
					<div className="stack-sm" style={{ overflowWrap: "anywhere" }}>
						<Notice tone="warn">
							{draft.label} · {draft.model}
						</Notice>
						<div style={{ whiteSpace: "pre-wrap" }}>{draft.body}</div>
						<div>
							<CopyButton
								label="Copy draft"
								value={[
									draft.body,
									"",
									...draft.citations.map(
										(c) => c.ref + " - " + c.advisory + " (" + c.finding_id + ")",
									),
								].join("\n")}
							/>
						</div>
						<strong>Sources</strong>
						{draft.citations.map((c) => (
							<div key={c.ref}>
								{c.ref} ·{" "}
								<Link
									className="pn-link"
									to={`/vulnerabilities?project=${encodeURIComponent(projectId)}&q=${encodeURIComponent(c.advisory)}&view=grouped`}
								>
									{c.advisory}
								</Link>{" "}
								<span className="note" title={c.finding_id}>
									Finding {c.finding_id.slice(0, 8)}
								</span>
							</div>
						))}
					</div>
				)}
			</div>
		</Card>
	);
}
