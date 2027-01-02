import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, apiErrorMessage } from "../lib/api";
import {
	Button,
	Card,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	PageHeader,
	Stat,
	Stats,
	Table,
	Tag,
	type Column,
} from "../components/ui";

type PQCStatus = {
	crypto_policy: string;
	envelope_schema: string;
	hybrid_kem: string;
	tls_hybrid_curve: string;
	has_snapshot: boolean;
};

type CBOMAsset = {
	id: string;
	name: string;
	asset_type: string;
	algorithm: string;
	key_size_bits?: number;
	primitive: string;
	file_path: string;
	line_number?: number;
	quantum_risk: string;
	migration_hint: string;
};

type CBOMLatest = {
	snapshot_id?: string;
	crypto_policy?: string;
	cbom?: {
		summary: {
			total_assets: number;
			quantum_safe: number;
			grover_reduced: number;
			quantum_vulnerable_shor: number;
			weak_classical: number;
		};
		assets: CBOMAsset[];
	} | null;
};

type HNDLResult = {
	disclaimer: string;
	primary: {
		crqc_horizon_years: number;
		required_years: number;
		margin_years: number;
		at_risk: boolean;
		urgency: string;
	};
	scenarios: {
		name: string;
		crqc_horizon_years: number;
		required_years: number;
		margin_years: number;
		at_risk: boolean;
		urgency: string;
	}[];
};

type MigrationPlan = {
	disclaimer: string;
	steps: {
		priority: number;
		asset_id: string;
		algorithm: string;
		file_path: string;
		quantum_risk: string;
		action: string;
		frameworks: string[];
		target_year: number;
	}[];
};

function riskTone(risk: string): "ok" | "warn" | "err" | "outline" {
	switch (risk) {
		case "quantum_safe":
			return "ok";
		case "grover_reduced":
			return "warn";
		case "quantum_vulnerable_shor":
		case "weak_classical":
			return "err";
		default:
			return "outline";
	}
}

export function CryptoPage() {
	const [shelfLife, setShelfLife] = useState("7");
	const [migrationYears, setMigrationYears] = useState("3");
	const [horizonYears, setHorizonYears] = useState("10");

	const statusQ = useQuery({
		queryKey: ["pqc-status"],
		queryFn: () => api.get<PQCStatus>("/pqc/status"),
	});
	const cbomQ = useQuery({
		queryKey: ["pqc-cbom-latest"],
		queryFn: () => api.get<CBOMLatest>("/pqc/cbom/latest"),
	});
	const planQ = useQuery({
		queryKey: ["pqc-migration-plan"],
		queryFn: () => api.get<MigrationPlan>("/pqc/migration-plan"),
	});

	const hndlMut = useMutation({
		mutationFn: async () =>
			api.post<HNDLResult>("/pqc/hndl", {
				data_shelf_life_years: Number.parseFloat(shelfLife) || 0,
				migration_years: Number.parseFloat(migrationYears) || 0,
				crqc_horizon_years: Number.parseFloat(horizonYears) || 10,
			}),
	});

	const assets = cbomQ.data?.cbom?.assets ?? [];
	const summary = cbomQ.data?.cbom?.summary;
	const steps = planQ.data?.steps ?? [];

	const assetCols: Column<CBOMAsset>[] = [
		{
			key: "risk",
			label: "Quantum risk",
			render: (r) => <Tag tone={riskTone(r.quantum_risk)}>{r.quantum_risk}</Tag>,
		},
		{ key: "alg", label: "Algorithm", render: (r) => <span className="mono">{r.algorithm}</span> },
		{ key: "type", label: "Type", render: (r) => r.asset_type },
		{ key: "loc", label: "Path", render: (r) => <span className="mono">{r.file_path}</span> },
		{ key: "hint", label: "Migration guidance", render: (r) => r.migration_hint },
	];

	const stepCols: Column<(typeof steps)[number]>[] = [
		{ key: "prio", label: "Priority", render: (r) => <span className="mono">P{r.priority}</span> },
		{ key: "alg", label: "Algorithm", render: (r) => <span className="mono">{r.algorithm}</span> },
		{ key: "year", label: "Target", render: (r) => r.target_year },
		{ key: "fw", label: "Frameworks", render: (r) => r.frameworks.join(", ") },
		{ key: "action", label: "Action", render: (r) => r.action },
	];

	return (
		<div className="page">
			<PageHeader
				title="Crypto readiness"
				desc="Post-quantum transport policy, CycloneDX 1.6 CBOM inventory, Mosca HNDL scenario planning, and prioritized migration guidance."
				actions={
					<a
						className="btn btn-sm"
						href="/api/v1/pqc/cbom/latest?format=cyclonedx"
						download="parcelot-cbom-cyclonedx-1.6.json"
					>
						Download CycloneDX 1.6
					</a>
				}
			/>
			<div className="stack">
				<Stats label="Post-quantum posture">
					<Stat
						label="Transport policy"
						value={statusQ.data?.crypto_policy ?? "hybrid_preferred"}
					/>
					<Stat label="Hybrid KEM" value={statusQ.data?.tls_hybrid_curve ?? "X25519MLKEM768"} />
					<Stat label="CBOM assets" value={summary?.total_assets ?? 0} />
					<Stat
						label="Weak / Shor"
						value={(summary?.weak_classical ?? 0) + (summary?.quantum_vulnerable_shor ?? 0)}
					/>
				</Stats>

				<Card title="Mosca HNDL scenario calculator">
					<Notice tone="warn">CRQC arrival date unknown - scenario-based planning.</Notice>
					<FormGrid>
						<Field label="Data shelf-life (X years)">
							<Input
								type="number"
								min={0}
								step={1}
								value={shelfLife}
								onChange={(e) => setShelfLife(e.target.value)}
							/>
						</Field>
						<Field label="Migration duration (Y years)">
							<Input
								type="number"
								min={0}
								step={1}
								value={migrationYears}
								onChange={(e) => setMigrationYears(e.target.value)}
							/>
						</Field>
						<Field label="CRQC horizon scenario (Z years)">
							<Input
								type="number"
								min={1}
								step={1}
								value={horizonYears}
								onChange={(e) => setHorizonYears(e.target.value)}
							/>
						</Field>
					</FormGrid>
					<div className="row" style={{ marginTop: "12px" }}>
						<Button variant="primary" disabled={hndlMut.isPending} onClick={() => hndlMut.mutate()}>
							Evaluate HNDL risk
						</Button>
					</div>
					{hndlMut.isError && <Notice tone="err">{apiErrorMessage(hndlMut.error)}</Notice>}
					{hndlMut.data && (
						<div style={{ marginTop: "12px" }}>
							<Table
								rows={[
									{ name: "Selected scenario", ...hndlMut.data.primary },
									...hndlMut.data.scenarios,
								]}
								rowKey={(r) => r.name}
								columns={[
									{ key: "name", label: "Scenario", render: (r) => r.name },
									{ key: "z", label: "Z (years)", render: (r) => r.crqc_horizon_years },
									{ key: "req", label: "X + Y", render: (r) => r.required_years },
									{ key: "margin", label: "Margin", render: (r) => r.margin_years },
									{
										key: "urg",
										label: "Urgency",
										render: (r) => (
											<Tag tone={r.at_risk ? "err" : r.urgency === "elevated" ? "warn" : "ok"}>
												{r.at_risk ? "At risk" : r.urgency}
											</Tag>
										),
									},
								]}
							/>
						</div>
					)}
				</Card>

				<Card title="Cryptographic Bill of Materials (CBOM)">
					{cbomQ.isError ? (
						<Notice tone="err">{apiErrorMessage(cbomQ.error)}</Notice>
					) : assets.length === 0 ? (
						<EmptyState
							title="No CBOM snapshot recorded"
							hint="Run POST /api/v1/pqc/cbom/scan or parcelot pqc cbom-scan to inventory cryptographic assets."
						/>
					) : (
						<Table rows={assets} columns={assetCols} rowKey={(r) => r.id} />
					)}
				</Card>

				<Card title="PQC migration plan">
					<Notice tone="warn">
						{planQ.data?.disclaimer ??
							"Regulatory mappings are planning guidance only - not legal advice."}
					</Notice>
					{steps.length === 0 ? (
						<EmptyState
							title="No migration steps queued"
							hint="Generate a CBOM snapshot to map discovered assets to NIST IR 8547, CNSA 2.0, BSI TR-02102, and EU CRA milestones."
						/>
					) : (
						<Table rows={steps} columns={stepCols} rowKey={(r) => r.asset_id} />
					)}
				</Card>
			</div>
		</div>
	);
}
