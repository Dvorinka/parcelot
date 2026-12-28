import { Select, DateField } from "../controls";
import { useMemo, useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, apiErrorMessage, type ResponseOf } from "../../lib/api";
import { Button, Notice } from "../ui";
import { JUSTIFICATIONS, type VexState } from "./risk-acceptances";

export type InlineFindingItem = {
	vulnerability_id: string;
	package_purl: string;
	source_path: string;
};

type UpsertAssessmentResponse = ResponseOf<"/projects/{id}/finding-assessments", "put">;
type CreateRiskAcceptanceResponse = ResponseOf<"/projects/{id}/risk-acceptances", "post">;

const VEX_STATES: { value: VexState; label: string }[] = [
	{ value: "under_investigation", label: "Under investigation" },
	{ value: "affected", label: "Affected" },
	{ value: "fixed", label: "Fixed" },
	{ value: "not_affected", label: "Not affected" },
];

function isoDatePlusDays(days: number): string {
	return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

function endOfDayISO(date: string): string | null {
	if (!date) return null;
	const parsed = new Date(`${date}T23:59:59Z`);
	if (Number.isNaN(parsed.getTime())) return null;
	return parsed.toISOString();
}

function uniqueItems(items: InlineFindingItem[]): InlineFindingItem[] {
	const seen = new Set<string>();
	const out: InlineFindingItem[] = [];
	for (const item of items) {
		if (!item.vulnerability_id || !item.package_purl || !item.source_path) continue;
		const key = `${item.vulnerability_id}\0${item.package_purl}\0${item.source_path}`;
		if (seen.has(key)) continue;
		seen.add(key);
		out.push(item);
	}
	return out;
}

/**
 * Compact inline OpenVEX assessment and risk-acceptance request actions for a
 * package group. Requests are real: pending risk acceptances are never shown
 * as approved until the governance workflow approves them.
 */
export function InlineFindingActions({
	projectId,
	packageName,
	items,
	canAdmin,
	onChanged,
}: {
	projectId: string;
	packageName: string;
	items: InlineFindingItem[];
	canAdmin: boolean;
	onChanged: () => void;
}) {
	const qc = useQueryClient();
	const findings = useMemo(() => uniqueItems(items), [items]);
	const [panel, setPanel] = useState<"vex" | "risk" | null>(null);
	const [notice, setNotice] = useState<{ tone: "ok" | "err"; message: string } | null>(null);

	const [vexState, setVexState] = useState<VexState>("under_investigation");
	const [vexJustification, setVexJustification] = useState("");
	const [vexDetail, setVexDetail] = useState("");
	const [vexExpiry, setVexExpiry] = useState("");

	const [riskTitle, setRiskTitle] = useState(() => `Accept risk: ${packageName}`);
	const [riskState, setRiskState] = useState<"affected" | "not_affected">("affected");
	const [riskJustification, setRiskJustification] = useState("");
	const [riskReason, setRiskReason] = useState("");
	const [riskExpiry, setRiskExpiry] = useState(() => isoDatePlusDays(30));

	const encodedProject = encodeURIComponent(projectId);

	const invalidate = () => {
		onChanged();
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		void qc.invalidateQueries({ queryKey: ["project-findings"] });
		void qc.invalidateQueries({ queryKey: ["risk-acceptances", projectId] });
	};

	const saveVex = useMutation({
		mutationFn: async (input: {
			state: VexState;
			justification: string;
			detail: string;
			expires_at: string | null;
		}) => {
			const results = await Promise.all(
				findings.map((item) =>
					api.put<UpsertAssessmentResponse>(`/projects/${encodedProject}/finding-assessments`, {
						vulnerability_id: item.vulnerability_id,
						package_purl: item.package_purl,
						source_path: item.source_path,
						state: input.state,
						justification: input.state === "not_affected" ? input.justification : "",
						detail: input.detail,
						impact_statement: "",
						action_statement: "",
						expires_at: input.expires_at,
					}),
				),
			);
			return results.length;
		},
		onSuccess: (count) => {
			setNotice({
				tone: "ok",
				message: `VEX assessment saved for ${count} ${count === 1 ? "advisory" : "advisories"}.`,
			});
			setPanel(null);
			invalidate();
		},
		onError: (err) => {
			setNotice({
				tone: "err",
				message: apiErrorMessage(err, "Could not save the VEX assessment."),
			});
		},
	});

	const requestRiskAcceptance = useMutation({
		mutationFn: async (input: {
			title: string;
			state: "affected" | "not_affected";
			justification: string;
			reason: string;
			expires_at: string;
		}) =>
			api.post<CreateRiskAcceptanceResponse>(`/projects/${encodedProject}/risk-acceptances`, {
				title: input.title,
				kind: "risk_acceptance",
				state: input.state,
				justification: input.state === "not_affected" ? input.justification : "",
				reason: input.reason,
				impact_statement: "",
				action_statement: "",
				expires_at: input.expires_at,
				items: findings.map((item) => ({
					vulnerability_id: item.vulnerability_id,
					package_purl: item.package_purl,
					source_path: item.source_path,
				})),
			}),
		onSuccess: () => {
			setNotice({
				tone: "ok",
				message: "Risk acceptance requested (pending approval).",
			});
			setPanel(null);
			setRiskReason("");
			setRiskJustification("");
			invalidate();
		},
		onError: (err) => {
			setNotice({
				tone: "err",
				message: apiErrorMessage(err, "Could not request the risk acceptance."),
			});
		},
	});

	const submitVex = (e: FormEvent) => {
		e.preventDefault();
		if (!canAdmin || saveVex.isPending) return;
		setNotice(null);
		if (findings.length === 0) {
			setNotice({ tone: "err", message: "No advisory identity is available for this package." });
			return;
		}
		if (vexState === "not_affected" && !vexJustification) {
			setNotice({
				tone: "err",
				message: "Select an OpenVEX justification when marking a finding not affected.",
			});
			return;
		}
		const expiresAt = vexExpiry ? endOfDayISO(vexExpiry) : null;
		if (vexExpiry && (!expiresAt || new Date(expiresAt).getTime() <= Date.now())) {
			setNotice({ tone: "err", message: "Expiry must be a valid future date." });
			return;
		}
		saveVex.mutate({
			state: vexState,
			justification: vexJustification,
			detail: vexDetail.trim(),
			expires_at: expiresAt,
		});
	};

	const submitRisk = (e: FormEvent) => {
		e.preventDefault();
		if (!canAdmin || requestRiskAcceptance.isPending) return;
		setNotice(null);
		if (findings.length === 0) {
			setNotice({ tone: "err", message: "No advisory identity is available for this package." });
			return;
		}
		if (!riskTitle.trim()) {
			setNotice({ tone: "err", message: "Enter a title for the risk acceptance request." });
			return;
		}
		if (!riskReason.trim()) {
			setNotice({ tone: "err", message: "Enter a reason for the risk acceptance request." });
			return;
		}
		if (riskState === "not_affected" && !riskJustification) {
			setNotice({
				tone: "err",
				message: "Select an OpenVEX justification when accepting risk as not affected.",
			});
			return;
		}
		const expiresAt = endOfDayISO(riskExpiry);
		if (!expiresAt) {
			setNotice({ tone: "err", message: "Choose an expiry date for the risk acceptance." });
			return;
		}
		const now = Date.now();
		const expiresMs = new Date(expiresAt).getTime();
		if (expiresMs <= now) {
			setNotice({ tone: "err", message: "Risk acceptance expiry must be in the future." });
			return;
		}
		if (expiresMs > now + 365 * 86_400_000) {
			setNotice({ tone: "err", message: "Risk acceptance expiry must be within 365 days." });
			return;
		}
		requestRiskAcceptance.mutate({
			title: riskTitle.trim(),
			state: riskState,
			justification: riskJustification,
			reason: riskReason.trim(),
			expires_at: expiresAt,
		});
	};

	return (
		<div className="inline-actions" data-testid="inline-finding-actions">
			<div className="inline-actions-buttons">
				<Button
					size="sm"
					aria-expanded={panel === "vex"}
					disabled={!canAdmin || findings.length === 0}
					data-testid="inline-vex-toggle"
					onClick={() => {
						setPanel((current) => (current === "vex" ? null : "vex"));
						setNotice(null);
					}}
				>
					Assess (VEX)
				</Button>
				<Button
					size="sm"
					aria-expanded={panel === "risk"}
					disabled={!canAdmin || findings.length === 0}
					data-testid="inline-risk-toggle"
					onClick={() => {
						setPanel((current) => (current === "risk" ? null : "risk"));
						setNotice(null);
					}}
				>
					Accept risk
				</Button>
				{!canAdmin && (
					<span className="cell-sub">
						VEX assessments and risk acceptances require an admin or owner role.
					</span>
				)}
			</div>

			{panel === "vex" && (
				<form className="inline-action-form" onSubmit={submitVex}>
					<div className="inline-action-grid">
						<label className="inline-field">
							<span>OpenVEX state</span>
							<Select
								className="input"
								value={vexState}
								onChange={(e) => setVexState(e.target.value as VexState)}
								disabled={saveVex.isPending}
							>
								{VEX_STATES.map((option) => (
									<option key={option.value} value={option.value}>
										{option.label}
									</option>
								))}
							</Select>
						</label>
						{vexState === "not_affected" && (
							<label className="inline-field">
								<span>Justification</span>
								<Select
									className="input"
									value={vexJustification}
									onChange={(e) => setVexJustification(e.target.value)}
									aria-required={vexState === "not_affected"}
									disabled={saveVex.isPending}
								>
									<option value="">Select justification…</option>
									{JUSTIFICATIONS.map(([value, label]) => (
										<option key={value} value={value}>
											{label}
										</option>
									))}
								</Select>
							</label>
						)}
						<label className="inline-field">
							<span>Expiry (optional)</span>
							<DateField
								className="input"
								value={vexExpiry}
								min={isoDatePlusDays(1)}
								onChange={setVexExpiry}
								disabled={saveVex.isPending}
								aria-label="VEX assessment expiry"
							/>
						</label>
						<label className="inline-field inline-field-wide">
							<span>Detail (optional)</span>
							<textarea
								className="input"
								rows={2}
								value={vexDetail}
								onChange={(e) => setVexDetail(e.target.value)}
								placeholder="Evidence, exploitability, reachability, or remediation note"
								disabled={saveVex.isPending}
							/>
						</label>
					</div>
					<p className="cell-sub">
						Applies to {findings.length} {findings.length === 1 ? "advisory" : "advisories"} in this
						package.
					</p>
					<div className="inline-action-footer">
						<Button type="submit" size="sm" variant="primary" disabled={saveVex.isPending}>
							{saveVex.isPending ? "Saving…" : "Save VEX assessment"}
						</Button>
						<Button
							type="button"
							size="sm"
							disabled={saveVex.isPending}
							onClick={() => setPanel(null)}
						>
							Cancel
						</Button>
					</div>
				</form>
			)}

			{panel === "risk" && (
				<form className="inline-action-form" onSubmit={submitRisk}>
					<div className="inline-action-grid">
						<label className="inline-field inline-field-wide">
							<span>Title</span>
							<input
								className="input"
								value={riskTitle}
								onChange={(e) => setRiskTitle(e.target.value)}
								aria-required="true"
								maxLength={200}
								disabled={requestRiskAcceptance.isPending}
							/>
						</label>
						<label className="inline-field">
							<span>OpenVEX state</span>
							<Select
								className="input"
								value={riskState}
								onChange={(e) => {
									const next = e.target.value as "affected" | "not_affected";
									setRiskState(next);
									if (next !== "not_affected") setRiskJustification("");
								}}
								disabled={requestRiskAcceptance.isPending}
							>
								<option value="affected">Affected</option>
								<option value="not_affected">Not affected</option>
							</Select>
						</label>
						{riskState === "not_affected" && (
							<label className="inline-field">
								<span>Justification</span>
								<Select
									className="input"
									value={riskJustification}
									onChange={(e) => setRiskJustification(e.target.value)}
									aria-required={riskState === "not_affected"}
									disabled={requestRiskAcceptance.isPending}
								>
									<option value="">Select justification…</option>
									{JUSTIFICATIONS.map(([value, label]) => (
										<option key={value} value={value}>
											{label}
										</option>
									))}
								</Select>
							</label>
						)}
						<label className="inline-field">
							<span>Expires</span>
							<DateField
								className="input"
								value={riskExpiry}
								min={isoDatePlusDays(1)}
								max={isoDatePlusDays(365)}
								onChange={setRiskExpiry}
								required
								disabled={requestRiskAcceptance.isPending}
								aria-label="Risk acceptance expiry"
							/>
						</label>
						<label className="inline-field inline-field-wide">
							<span>Reason</span>
							<textarea
								className="input"
								rows={2}
								value={riskReason}
								onChange={(e) => setRiskReason(e.target.value)}
								placeholder="Compensating controls, exploitability analysis, or audit justification"
								aria-required="true"
								maxLength={4000}
								disabled={requestRiskAcceptance.isPending}
							/>
						</label>
					</div>
					<p className="cell-sub">
						Requests a pending risk acceptance for {findings.length}{" "}
						{findings.length === 1 ? "advisory" : "advisories"} in this package. Approval stays with
						the governance workflow.
					</p>
					<div className="inline-action-footer">
						<Button
							type="submit"
							size="sm"
							variant="primary"
							disabled={requestRiskAcceptance.isPending}
						>
							{requestRiskAcceptance.isPending ? "Requesting…" : "Request risk acceptance"}
						</Button>
						<Button
							type="button"
							size="sm"
							disabled={requestRiskAcceptance.isPending}
							onClick={() => setPanel(null)}
						>
							Cancel
						</Button>
					</div>
				</form>
			)}

			{notice && <Notice tone={notice.tone}>{notice.message}</Notice>}
		</div>
	);
}
