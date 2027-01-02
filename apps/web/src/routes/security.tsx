import { useSearchParams } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { PageHeader, Segmented } from "../components/ui";
import {
	AIBOMPanel,
	AttackSurfacePanel,
	CasesPanel,
	LiveMonitoringPanel,
	MalwareQuarantinePanel,
	ProvenanceFreshnessPanel,
	RepoPosturePanel,
	SecurityOverviewPanel,
	ThreatIndicatorsPanel,
} from "../components/security/panels";

type SecurityTab =
	| "overview"
	| "malware"
	| "threats"
	| "surface"
	| "provenance"
	| "posture"
	| "aibom"
	| "live"
	| "cases";

const TABS: { id: SecurityTab; label: string }[] = [
	{ id: "overview", label: "Overview" },
	{ id: "malware", label: "Malware" },
	{ id: "threats", label: "Threat feeds" },
	{ id: "surface", label: "Attack surface" },
	{ id: "posture", label: "Posture" },
	{ id: "aibom", label: "AI-BOM" },
	{ id: "live", label: "Live" },
	{ id: "cases", label: "Cases" },
	{ id: "provenance", label: "Provenance" },
];

export function SecurityPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const canWrite = canAdmin || user?.role === "maintainer" || user?.role === "editor";
	const [params, setParams] = useSearchParams();
	const raw = params.get("tab") ?? "overview";
	const tab: SecurityTab = TABS.some((t) => t.id === raw) ? (raw as SecurityTab) : "overview";

	return (
		<div className="page">
			<PageHeader
				title="Security"
				desc="Unified attack paths, isolated malware quarantine, threat indicator feeds, opt-in attack-surface checks, and artifact provenance."
			/>
			<div style={{ marginBottom: "16px", overflowX: "auto" }}>
				<Segmented
					label="Security views"
					value={tab}
					options={TABS}
					onChange={(next) => {
						const copy = new URLSearchParams(params);
						copy.set("tab", next);
						setParams(copy, { replace: true });
					}}
				/>
			</div>
			{tab === "overview" && <SecurityOverviewPanel />}
			{tab === "malware" && <MalwareQuarantinePanel canWrite={canWrite} />}
			{tab === "threats" && <ThreatIndicatorsPanel />}
			{tab === "surface" && <AttackSurfacePanel canAdmin={canAdmin} />}
			{tab === "posture" && <RepoPosturePanel />}
			{tab === "aibom" && <AIBOMPanel />}
			{tab === "live" && <LiveMonitoringPanel />}
			{tab === "cases" && <CasesPanel canWrite={canWrite} />}
			{tab === "provenance" && <ProvenanceFreshnessPanel />}
		</div>
	);
}
