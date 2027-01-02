import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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

type TLSProbeRecord = {
	id: string;
	host: string;
	port: number;
	tls_version: string;
	curve_name: string;
	hybrid_pqc: boolean;
	cert_algorithm: string;
	cert_bits: number;
	error?: string;
	probed_at: string;
};

type ComplianceProfile = {
	id: string;
	name: string;
	authority: string;
	status: string;
	score_percent: number;
	blocking_assets: number;
	review_assets: number;
	target_milestone_year: number;
};

type WatchItem = {
	standard_id: string;
	title: string;
	authority: string;
	status: string;
	effective_year: number;
	summary: string;
};

type CustodyInfo = {
	id: string;
	mode: string;
	healthy: boolean;
	hardware_bound: boolean;
	detail: string;
};

export function CryptoPage() {
	const qc = useQueryClient();
	const [shelfLife, setShelfLife] = useState("7");
	const [migrationYears, setMigrationYears] = useState("3");
	const [horizonYears, setHorizonYears] = useState("10");
	const [probeHost, setProbeHost] = useState("");
	const [probePort, setProbePort] = useState("443");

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
	const probesQ = useQuery({
		queryKey: ["pqc-probes"],
		queryFn: () => api.get<{ probes: TLSProbeRecord[] }>("/pqc/probes/tls?limit=25"),
	});
	const complianceQ = useQuery({
		queryKey: ["pqc-compliance"],
		queryFn: () =>
			api.get<{ disclaimer: string; profiles: ComplianceProfile[] }>("/pqc/compliance-profiles"),
	});
	const watchQ = useQuery({
		queryKey: ["pqc-watch"],
		queryFn: () => api.get<{ items: WatchItem[] }>("/pqc/watch"),
	});
	const custodyQ = useQuery({
		queryKey: ["pqc-custody"],
		queryFn: () => api.get<{ custody: CustodyInfo }>("/pqc/custody"),
	});
	const probeMut = useMutation({
		mutationFn: () =>
			api.post<{ probe: TLSProbeRecord }>("/pqc/probes/tls", {
				host: probeHost.trim(),
				port: Number.parseInt(probePort, 10) || 443,
			}),
		onSuccess: () => {
			setProbeHost("");
			void qc.invalidateQueries({ queryKey: ["pqc-probes"] });
		},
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

				<Card
					title="Live TLS hybrid probe"
					sub="Verify X25519MLKEM768 negotiation on owned endpoints (honors PARCELOT_OFFLINE_MODE)"
				>
					<FormGrid>
						<Field label="Host">
							<Input
								value={probeHost}
								onChange={(e) => setProbeHost(e.target.value)}
								placeholder="app.example.internal"
							/>
						</Field>
						<Field label="Port">
							<Input
								type="number"
								min={1}
								max={65535}
								value={probePort}
								onChange={(e) => setProbePort(e.target.value)}
							/>
						</Field>
					</FormGrid>
					<div className="row" style={{ marginTop: "12px" }}>
						<Button
							variant="primary"
							disabled={probeMut.isPending || !probeHost.trim()}
							onClick={() => probeMut.mutate()}
						>
							{probeMut.isPending ? "Probing..." : "Probe TLS endpoint"}
						</Button>
					</div>
					{probeMut.isError && <Notice tone="err">{apiErrorMessage(probeMut.error)}</Notice>}
					{(probesQ.data?.probes ?? []).length === 0 ? (
						<EmptyState
							title="No TLS probes recorded"
							hint="Run a probe above to inspect negotiated TLS curve and leaf certificate strength."
						/>
					) : (
						<Table
							rows={probesQ.data?.probes ?? []}
							rowKey={(p) => p.id}
							columns={[
								{
									key: "host",
									label: "Endpoint",
									render: (p) => <span className="mono">{`${p.host}:${p.port}`}</span>,
								},
								{
									key: "tls",
									label: "TLS / Curve",
									render: (p) =>
										p.error ? p.error : `${p.tls_version || "-"} / ${p.curve_name || "-"}`,
								},
								{
									key: "hyb",
									label: "Hybrid PQC",
									render: (p) => (
										<Tag tone={p.hybrid_pqc ? "ok" : p.error ? "err" : "warn"}>
											{p.hybrid_pqc ? "X25519MLKEM768" : p.error ? "error" : "classical"}
										</Tag>
									),
								},
								{
									key: "cert",
									label: "Certificate",
									render: (p) => (p.cert_algorithm ? `${p.cert_algorithm}-${p.cert_bits}` : "-"),
								},
							]}
						/>
					)}
				</Card>

				<Card
					title="Compliance profile scorecard"
					sub="Informational engineering readiness mapping"
				>
					<Notice tone="warn">
						{complianceQ.data?.disclaimer ??
							"Informational engineering mapping only; not legal or compliance advice."}
					</Notice>
					<Table
						rows={complianceQ.data?.profiles ?? []}
						rowKey={(p) => p.id}
						columns={[
							{ key: "name", label: "Profile", primary: true, render: (p) => p.name },
							{ key: "auth", label: "Authority", render: (p) => p.authority },
							{ key: "yr", label: "Target", render: (p) => p.target_milestone_year },
							{ key: "score", label: "Score", render: (p) => `${p.score_percent}%` },
							{
								key: "status",
								label: "Status",
								render: (p) => (
									<Tag
										tone={
											p.status === "ready"
												? "ok"
												: p.status === "critical"
													? "err"
													: p.status === "action_needed"
														? "warn"
														: "outline"
										}
									>
										{p.status}
									</Tag>
								),
							},
						]}
					/>
				</Card>

				<Card title="Quantum standards watch" sub="Tracked NIST, IETF, NSA, and BSI milestones">
					<Table
						rows={watchQ.data?.items ?? []}
						rowKey={(w) => w.standard_id}
						columns={[
							{
								key: "id",
								label: "Standard",
								primary: true,
								render: (w) => <span className="mono">{w.standard_id}</span>,
							},
							{ key: "title", label: "Title", render: (w) => w.title },
							{ key: "year", label: "Year", render: (w) => w.effective_year || "-" },
							{
								key: "status",
								label: "Status",
								render: (w) => <Tag tone="outline">{w.status}</Tag>,
							},
							{ key: "summary", label: "Notes", render: (w) => w.summary },
						]}
					/>
				</Card>

				<Card
					title="Key custody"
					sub="Abstraction status for sealing keys and HSM/PKCS#11 adapters"
				>
					{custodyQ.data?.custody ? (
						<div className="pad stack-sm">
							<div className="row-actions">
								<Tag tone={custodyQ.data.custody.healthy ? "ok" : "err"}>
									{custodyQ.data.custody.healthy ? "healthy" : "unavailable"}
								</Tag>
								<Tag tone={custodyQ.data.custody.hardware_bound ? "ok" : "outline"}>
									{custodyQ.data.custody.mode}
								</Tag>
							</div>
							<p className="note">{custodyQ.data.custody.detail}</p>
						</div>
					) : (
						<EmptyState title="Custody status unavailable" hint="Check /api/v1/pqc/custody." />
					)}
				</Card>
			</div>
		</div>
	);
}
