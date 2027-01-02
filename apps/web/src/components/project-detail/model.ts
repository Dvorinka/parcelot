import type { ResponseOf } from "../../lib/api";

export type Projects = ResponseOf<"/projects", "get">;
export type ProjectDetailResponse = ResponseOf<"/projects/{id}", "get">;
export type ProjectRecord = ProjectDetailResponse["project"];
export type PolicyEvaluations = ResponseOf<"/projects/{id}/policy/evaluations", "get">;
export type PublishGateResult = ResponseOf<"/projects/{id}/policy/publish-gate", "post">;
export type SupplyChainResponse = ResponseOf<"/projects/{id}/supply-chain-signals", "get">;
export type SupplyChainSignal = SupplyChainResponse["signals"][number];
export type Inventory = ResponseOf<"/projects/{id}/inventory", "get">;
export type Dependency = Inventory["dependencies"][number];
export type Entry = Inventory["entries"][number];
export type PackagesResponse = ResponseOf<"/findings/packages", "get">;
export type ScansResponse = ResponseOf<"/scan-requests", "get">;
export type ProjectFindingsResponse = ResponseOf<"/projects/{id}/findings", "get">;
export type ProjectTab = "fixes" | "packages" | "scans" | "automation" | "settings";

export const DEP_PAGE_OPTIONS = [25, 50, 100];

export function kindLabel(kind: "manifest" | "lockfile" | "both" | "config" | "config-candidate") {
	return kind === "both" ? "manifest + lockfile" : kind;
}

export function parserLabel(status?: string) {
	if (!status || status === "not_requested") return "not requested";
	return status;
}
