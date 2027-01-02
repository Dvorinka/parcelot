import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, apiErrorMessage } from "../../lib/api";
import { Select } from "../controls";
import {
	Button,
	Card,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	Table,
	Tag,
	type Column,
} from "../ui";

type LegalHold = {
	id: string;
	name: string;
	reason: string;
	scope: string;
	active: boolean;
	created_at: string;
};

type EvidencePack = {
	profile: string;
	digest_sha256: string;
	disclaimer: string;
	controls: { control_id: string; title: string; status: string; evidence: string }[];
};

export function ComplianceAndIAMPanel() {
	const qc = useQueryClient();
	const [profile, setProfile] = useState("soc2");
	const [holdName, setHoldName] = useState("");
	const [holdScope, setHoldScope] = useState("all");
	const [pack, setPack] = useState<EvidencePack | null>(null);

	const holdsQ = useQuery({
		queryKey: ["legal-holds"],
		queryFn: () => api.get<{ legal_holds: LegalHold[] }>("/retention/legal-holds"),
	});
	const genPack = useMutation({
		mutationFn: (p: string) =>
			api.post<{ evidence_pack: EvidencePack }>("/reports/evidence-pack", { profile: p }),
		onSuccess: (res) => setPack(res.evidence_pack),
	});
	const addHold = useMutation({
		mutationFn: () =>
			api.post("/retention/legal-holds", {
				name: holdName.trim(),
				scope: holdScope,
				reason: "Created in Settings",
			}),
		onSuccess: () => {
			setHoldName("");
			void qc.invalidateQueries({ queryKey: ["legal-holds"] });
		},
	});
	const releaseHold = useMutation({
		mutationFn: (id: string) => api.post(`/retention/legal-holds/${id}/release`, {}),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["legal-holds"] }),
	});
	const holds = holdsQ.data?.legal_holds ?? [];

	const holdCols: Column<LegalHold>[] = [
		{ key: "name", label: "Hold", render: (r) => r.name },
		{ key: "scope", label: "Scope", render: (r) => <Tag tone="outline">{r.scope}</Tag> },
		{
			key: "state",
			label: "State",
			render: (r) => <Tag tone={r.active ? "warn" : "ok"}>{r.active ? "active" : "released"}</Tag>,
		},
		{
			key: "act",
			label: "Action",
			render: (r) =>
				r.active ? (
					<Button
						size="sm"
						variant="ghost"
						disabled={releaseHold.isPending}
						onClick={() => releaseHold.mutate(r.id)}
					>
						Release
					</Button>
				) : (
					"-"
				),
		},
	];

	return (
		<div className="stack">
			<Card title="Compliance evidence pack">
				<FormGrid>
					<Field label="Framework profile">
						<Select
							aria-label="Framework profile"
							value={profile}
							onChange={(e) => setProfile(e.target.value)}
						>
							<option value="soc2">SOC 2</option>
							<option value="iso27001">ISO 27001</option>
							<option value="nis2">EU NIS 2</option>
							<option value="cra">EU CRA</option>
							<option value="nist_ssdf">NIST SSDF</option>
						</Select>
					</Field>
				</FormGrid>
				<div style={{ marginTop: "10px" }}>
					<Button onClick={() => genPack.mutate(profile)} disabled={genPack.isPending}>
						Generate evidence pack
					</Button>
				</div>
				{genPack.isError && <Notice tone="err">{apiErrorMessage(genPack.error)}</Notice>}
				{pack && (
					<div className="stack" style={{ marginTop: "12px" }}>
						<Notice tone="live">
							{pack.disclaimer} Digest:{" "}
							<span className="mono">{pack.digest_sha256.slice(0, 16)}</span>
						</Notice>
						<Table
							rows={pack.controls}
							rowKey={(c) => c.control_id}
							columns={[
								{
									key: "id",
									label: "Control",
									render: (c) => <span className="mono">{c.control_id}</span>,
								},
								{ key: "title", label: "Requirement", render: (c) => c.title },
								{
									key: "status",
									label: "Status",
									render: (c) => (
										<Tag tone={c.status === "evidenced" ? "ok" : "warn"}>{c.status}</Tag>
									),
								},
								{ key: "ev", label: "Evidence", render: (c) => c.evidence },
							]}
						/>
					</div>
				)}
			</Card>

			<Card title="Retention legal holds">
				<FormGrid>
					<Field label="Hold name">
						<Input
							value={holdName}
							onChange={(e) => setHoldName(e.target.value)}
							placeholder="incident-2027-01"
						/>
					</Field>
					<Field label="Scope">
						<Select
							aria-label="Hold scope"
							value={holdScope}
							onChange={(e) => setHoldScope(e.target.value)}
						>
							<option value="all">All records</option>
							<option value="audit">Audit trail</option>
							<option value="scans">Scan runs</option>
							<option value="evidence">Evidence</option>
						</Select>
					</Field>
				</FormGrid>
				<div style={{ marginTop: "10px" }}>
					<Button onClick={() => addHold.mutate()} disabled={!holdName.trim() || addHold.isPending}>
						Create legal hold
					</Button>
				</div>
				{addHold.isError && <Notice tone="err">{apiErrorMessage(addHold.error)}</Notice>}
				<div style={{ marginTop: "12px" }}>
					{holds.length === 0 ? (
						<EmptyState
							title="No legal holds"
							hint="Active legal holds prevent retention pruning jobs from deleting covered history."
						/>
					) : (
						<Table rows={holds} columns={holdCols} rowKey={(r) => r.id} />
					)}
				</div>
			</Card>
		</div>
	);
}
