import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, apiErrorMessage } from "../../lib/api";
import { confirmDialog } from "../controls";
import { Button, Card, EmptyState, Notice, Stat, Stats, Table, Tag, type Column } from "../ui";

type EffectivenessReport = {
	total_campaigns: number;
	completed_campaigns: number;
	paused_campaigns: number;
	rolled_back_campaigns: number;
	total_update_requests: number;
	pr_opened_requests: number;
	failed_update_requests: number;
	fix_acceptance_rate: number | null;
	mean_time_to_patch_hours: number | null;
	false_positive_feedback: number;
	not_affected_feedback: number;
	mitigations_retired: number;
};

type CampaignRow = {
	id: string;
	name: string;
	grouping: string;
	queued_count: number;
	pr_opened_requests: number;
	rollout_stage?: string;
	created_at: string;
};

export function RemediationEffectivenessStrip() {
	const q = useQuery({
		queryKey: ["remediation-effectiveness"],
		queryFn: () => api.get<{ report: EffectivenessReport }>("/reports/remediation-effectiveness"),
	});
	if (q.isError) return <Notice tone="err">{apiErrorMessage(q.error)}</Notice>;
	const r = q.data?.report;
	if (!r) return null;
	return (
		<Stats label="Remediation effectiveness metrics">
			<Stat label="Campaigns" value={r.total_campaigns} />
			<Stat label="Completed" value={r.completed_campaigns} />
			<Stat
				label="Paused / Rolled back"
				value={`${r.paused_campaigns} / ${r.rolled_back_campaigns}`}
			/>
			<Stat
				label="Fix acceptance"
				value={r.fix_acceptance_rate == null ? "-" : `${Math.round(r.fix_acceptance_rate * 100)}%`}
			/>
			<Stat
				label="Mean time to patch"
				value={
					r.mean_time_to_patch_hours == null ? "-" : `${r.mean_time_to_patch_hours.toFixed(1)}h`
				}
			/>
			<Stat label="Mitigations retired" value={r.mitigations_retired} />
		</Stats>
	);
}

export function StagedCampaignsCard({ canWrite }: { canWrite: boolean }) {
	const qc = useQueryClient();
	const q = useQuery({
		queryKey: ["portfolio-update-campaigns"],
		queryFn: () => api.get<{ campaigns: CampaignRow[] }>("/updates/portfolio/campaigns?limit=25"),
	});
	const advance = useMutation({
		mutationFn: (id: string) =>
			api.post(`/updates/portfolio/campaigns/${id}/advance`, { note: "Advanced via /updates" }),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["portfolio-update-campaigns"] });
			void qc.invalidateQueries({ queryKey: ["remediation-effectiveness"] });
		},
	});
	const rollback = useMutation({
		mutationFn: (id: string) =>
			api.post(`/updates/portfolio/campaigns/${id}/rollback`, {
				reason: "Rolled back via /updates",
			}),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["portfolio-update-campaigns"] });
			void qc.invalidateQueries({ queryKey: ["remediation-effectiveness"] });
		},
	});
	const campaigns = q.data?.campaigns ?? [];

	const cols: Column<CampaignRow>[] = [
		{ key: "name", label: "Campaign", render: (r) => <span className="mono">{r.name}</span> },
		{
			key: "stage",
			label: "Stage",
			render: (r) => <Tag tone="outline">{r.rollout_stage || "planned"}</Tag>,
		},
		{ key: "queued", label: "Queued", render: (r) => r.queued_count },
		{ key: "prs", label: "PRs opened", render: (r) => r.pr_opened_requests },
		{
			key: "actions",
			label: "Actions",
			render: (r) =>
				canWrite ? (
					<div className="row" style={{ gap: "6px" }}>
						<Button
							size="sm"
							variant="ghost"
							disabled={advance.isPending}
							onClick={() => advance.mutate(r.id)}
						>
							Advance
						</Button>
						<Button
							size="sm"
							variant="danger"
							disabled={rollback.isPending}
							onClick={async () => {
								const ok = await confirmDialog({
									title: "Roll back campaign?",
									message: `Mark campaign ${r.name} as rolled_back and record an audited timeline event.`,
									confirmLabel: "Roll back",
									tone: "danger",
								});
								if (ok) rollback.mutate(r.id);
							}}
						>
							Rollback
						</Button>
					</div>
				) : (
					"-"
				),
		},
	];

	return (
		<Card title="Staged remediation campaigns">
			{(advance.isError || rollback.isError) && (
				<Notice tone="err">{apiErrorMessage(advance.error || rollback.error)}</Notice>
			)}
			{q.isError ? (
				<Notice tone="err">{apiErrorMessage(q.error)}</Notice>
			) : campaigns.length === 0 ? (
				<EmptyState
					title="No staged campaigns yet"
					hint="Create a portfolio update campaign from Planning or POST /api/v1/updates/portfolio/plan to manage canary rollouts and linked mitigations."
				/>
			) : (
				<Table rows={campaigns} columns={cols} rowKey={(r) => r.id} />
			)}
		</Card>
	);
}
