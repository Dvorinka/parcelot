import { Select } from "../controls";
import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Button, Card, KV, Notice, PageLoading, Tag } from "../ui";
import {
	FLOOR_OPTIONS,
	type PolicyResponse,
	type SeverityFloor,
	type SeverityPolicy,
} from "./model";

export function SeverityPolicyCard({
	policy,
	isLoading,
	error,
	canEdit,
	onChanged,
}: {
	policy?: SeverityPolicy;
	isLoading: boolean;
	error: Error | null;
	canEdit: boolean;
	onChanged: () => void;
}) {
	const [editing, setEditing] = useState(false);
	const [draft, setDraft] = useState<SeverityPolicy | null>(null);

	const save = useMutation({
		mutationFn: (next: SeverityPolicy) =>
			api.put<PolicyResponse>("/intelligence/policy", {
				epss_high_threshold: Number(next.epss_high_threshold),
				epss_elevated_threshold: Number(next.epss_elevated_threshold),
				kev_min_severity: next.kev_min_severity,
				epss_high_min_severity: next.epss_high_min_severity,
				epss_elevated_min_severity: next.epss_elevated_min_severity,
				base_weight_critical: Number(next.base_weight_critical),
				base_weight_high: Number(next.base_weight_high),
				base_weight_medium: Number(next.base_weight_medium),
				base_weight_low: Number(next.base_weight_low),
				base_weight_unknown: Number(next.base_weight_unknown),
				kev_bonus: Number(next.kev_bonus),
				epss_max_bonus: Number(next.epss_max_bonus),
				advisory_corroboration_bonus: Number(next.advisory_corroboration_bonus),
			}),
		onSuccess: () => {
			setEditing(false);
			onChanged();
		},
	});

	const reset = useMutation({
		mutationFn: () => api.delete<PolicyResponse>("/intelligence/policy"),
		onSuccess: () => {
			setEditing(false);
			onChanged();
		},
	});

	const openEditor = () => {
		if (!policy) return;
		if (editing) {
			setEditing(false);
			return;
		}
		setDraft({ ...policy });
		save.reset();
		reset.reset();
		setEditing(true);
	};

	return (
		<Card
			title="Severity & prioritization policy"
			sub="Deterministic org scoring weights (0-100), EPSS tiers, and monotonic escalation floors"
			testId="severity-policy-card"
			actions={
				canEdit && policy ? (
					<div className="actions-row">
						{policy.customized && (
							<Button
								size="sm"
								variant="danger"
								disabled={reset.isPending || save.isPending}
								onClick={() => reset.mutate()}
							>
								{reset.isPending ? "Resetting…" : "Reset to defaults"}
							</Button>
						)}
						<Button size="sm" variant={editing ? "default" : "primary"} onClick={openEditor}>
							{editing ? "Close" : "Edit policy"}
						</Button>
					</div>
				) : undefined
			}
		>
			{error ? (
				<div className="pad">
					<Notice tone="err">{error.message}</Notice>
				</div>
			) : isLoading || !policy ? (
				<PageLoading />
			) : (
				<div className="pad stack-sm">
					<KV
						rows={[
							[
								"Mode",
								<Tag key="mode" tone={policy.customized ? "live" : "outline"}>
									{policy.customized ? "Customized" : "Default"}
								</Tag>,
							],
							[
								"EPSS thresholds",
								`High >= ${policy.epss_high_threshold.toFixed(2)} · Elevated >= ${policy.epss_elevated_threshold.toFixed(2)}`,
							],
							[
								"Escalation floors",
								`KEV -> ${policy.kev_min_severity || "none"} · EPSS high -> ${policy.epss_high_min_severity || "none"} · EPSS elevated -> ${policy.epss_elevated_min_severity || "none"}`,
							],
							[
								"Base severity weights",
								`CRIT ${policy.base_weight_critical} · HIGH ${policy.base_weight_high} · MED ${policy.base_weight_medium} · LOW ${policy.base_weight_low} · UNK ${policy.base_weight_unknown}`,
							],
							[
								"Intelligence bonuses",
								`KEV +${policy.kev_bonus} · EPSS max +${policy.epss_max_bonus} · Advisory +${policy.advisory_corroboration_bonus}`,
							],
						]}
					/>
					{reset.isError && <Notice tone="err">{reset.error.message}</Notice>}
					{editing && draft && (
						<form
							className="stack-sm"
							onSubmit={(e) => {
								e.preventDefault();
								save.mutate(draft);
							}}
						>
							<div className="section-label">Thresholds & escalation floors</div>
							<div className="actions-row">
								<label className="w-44 max-w-full">
									EPSS high (&gt; 0..1)
									<input
										className="input"
										type="number"
										step="0.01"
										min="0.01"
										max="1"
										value={draft.epss_high_threshold}
										onChange={(e) =>
											setDraft({ ...draft, epss_high_threshold: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-44 max-w-full">
									EPSS elevated (&lt; high)
									<input
										className="input"
										type="number"
										step="0.01"
										min="0"
										max="0.99"
										value={draft.epss_elevated_threshold}
										onChange={(e) =>
											setDraft({ ...draft, epss_elevated_threshold: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-44 max-w-full">
									KEV min severity
									<Select
										className="input"
										value={draft.kev_min_severity}
										onChange={(e) =>
											setDraft({ ...draft, kev_min_severity: e.target.value as SeverityFloor })
										}
									>
										{FLOOR_OPTIONS.map((opt) => (
											<option key={opt.value} value={opt.value}>
												{opt.label}
											</option>
										))}
									</Select>
								</label>
								<label className="w-44 max-w-full">
									EPSS high floor
									<Select
										className="input"
										value={draft.epss_high_min_severity}
										onChange={(e) =>
											setDraft({
												...draft,
												epss_high_min_severity: e.target.value as SeverityFloor,
											})
										}
									>
										{FLOOR_OPTIONS.map((opt) => (
											<option key={opt.value} value={opt.value}>
												{opt.label}
											</option>
										))}
									</Select>
								</label>
								<label className="w-44 max-w-full">
									EPSS elevated floor
									<Select
										className="input"
										value={draft.epss_elevated_min_severity}
										onChange={(e) =>
											setDraft({
												...draft,
												epss_elevated_min_severity: e.target.value as SeverityFloor,
											})
										}
									>
										{FLOOR_OPTIONS.map((opt) => (
											<option key={opt.value} value={opt.value}>
												{opt.label}
											</option>
										))}
									</Select>
								</label>
							</div>
							<div className="section-label">Scoring weights (0-100, advisory 0-50)</div>
							<div className="actions-row">
								<label className="w-36 max-w-full">
									Critical base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_critical}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_critical: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									High base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_high}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_high: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									Medium base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_medium}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_medium: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									Low base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_low}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_low: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									Unknown base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_unknown}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_unknown: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									KEV bonus
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.kev_bonus}
										onChange={(e) => setDraft({ ...draft, kev_bonus: Number(e.target.value) })}
									/>
								</label>
								<label className="w-36 max-w-full">
									EPSS max bonus
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.epss_max_bonus}
										onChange={(e) => setDraft({ ...draft, epss_max_bonus: Number(e.target.value) })}
									/>
								</label>
								<label className="w-36 max-w-full">
									Advisory bonus
									<input
										className="input"
										type="number"
										min="0"
										max="50"
										value={draft.advisory_corroboration_bonus}
										onChange={(e) =>
											setDraft({ ...draft, advisory_corroboration_bonus: Number(e.target.value) })
										}
									/>
								</label>
							</div>
							{save.isError && <Notice tone="err">{save.error.message}</Notice>}
							<div className="actions-row">
								<Button type="submit" variant="primary" size="sm" disabled={save.isPending}>
									{save.isPending ? "Saving…" : "Save policy"}
								</Button>
							</div>
						</form>
					)}
				</div>
			)}
		</Card>
	);
}
