import type { ResponseOf } from "../../lib/api";
import type { Tone } from "../ui";

export type UpdateRequestsResponse = ResponseOf<"/update-requests", "get">;
export type UpdateRequest = UpdateRequestsResponse["update_requests"][number];
export type UpdateRequestDetail = ResponseOf<"/update-requests/{id}", "get">;
export type QueuePlanResponse = ResponseOf<"/projects/{id}/updates/plan", "post">;
export type SecurityFixResponse = ResponseOf<"/projects/{id}/updates/security-fix", "post">;
export type UpdateScheduleResponse = ResponseOf<"/projects/{id}/update-schedule", "get">;
export type UpsertUpdateScheduleResponse = ResponseOf<"/projects/{id}/update-schedule", "put">;
export type UpdateWorkersResponse = ResponseOf<"/update-workers", "get">;
export type UpdateWorker = UpdateWorkersResponse["workers"][number];
export type CreateWorkerResponse = ResponseOf<"/update-workers", "post">;
export type CredentialGrantsResponse = ResponseOf<"/credential-grants", "get">;
export type CredentialGrant = CredentialGrantsResponse["credential_grants"][number];
export type ProjectsResponse = ResponseOf<"/projects", "get">;
export type ProjectWorkspacesResponse = ResponseOf<"/projects/{id}/workspaces", "get">;
export type PortfolioCampaignsResponse = ResponseOf<"/updates/portfolio/campaigns", "get">;
export type PortfolioCampaignView = PortfolioCampaignsResponse["campaigns"][number];
export type CreatePortfolioPlanResponse = ResponseOf<"/updates/portfolio/plan", "post">;
export type PortfolioDecision = CreatePortfolioPlanResponse["decisions"][number];
export type GroupingPolicy = "none" | "ecosystem" | "all";

export const UPDATE_INTERVAL_OPTIONS = [
	{ value: 3600, label: "hourly" },
	{ value: 21600, label: "every 6 hours" },
	{ value: 86400, label: "daily" },
	{ value: 604800, label: "weekly" },
];

export const GROUPING_OPTIONS: { value: GroupingPolicy; label: string }[] = [
	{ value: "none", label: "none (per package)" },
	{ value: "ecosystem", label: "ecosystem (by manager)" },
	{ value: "all", label: "all (single group)" },
];

export function parsePolicyObject(
	raw: string,
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
	const trimmed = raw.trim();
	if (!trimmed) return { ok: true, value: {} };
	try {
		const parsed: unknown = JSON.parse(trimmed);
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
			return { ok: false, error: "Update policy must be a JSON object." };
		}
		return { ok: true, value: parsed as Record<string, unknown> };
	} catch {
		return { ok: false, error: "Update policy must be valid JSON." };
	}
}

export function updateStatusTone(status: UpdateRequest["status"]): Tone {
	switch (status) {
		case "pr_opened":
			return "ok";
		case "proposed":
		case "approved":
			return "warn";
		case "queued":
		case "running":
			return "live";
		case "rejected":
		case "failed":
			return "err";
		default:
			return "outline";
	}
}

export function workerPhases(capabilities: Record<string, unknown>): string[] {
	const raw = capabilities.phases;
	if (!Array.isArray(raw)) return [];
	return raw.filter((v): v is string => typeof v === "string");
}

/** Risk sentence for one update candidate, matching the prototype wording. */
export function candidateRisk(c: {
	update_type: string;
	from_version: string;
	to_version: string;
	risk_notes?: string;
}): string {
	if (c.risk_notes) return c.risk_notes;
	const fromMajor = c.from_version.split(".")[0];
	const toMajor = c.to_version.split(".")[0];
	if (c.update_type === "major" || fromMajor !== toMajor) {
		return "Major version, so expect breaking changes.";
	}
	if (c.update_type === "patch") return "Patch release.";
	return "Same major version.";
}
