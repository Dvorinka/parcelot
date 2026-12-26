import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, apiErrorMessage } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { shortSHA } from "../../lib/format";
import {
	UPDATE_INTERVAL_OPTIONS,
	type CreatePortfolioPlanResponse,
	type CreateWorkerResponse,
	type CredentialGrantsResponse,
	type GroupingPolicy,
	type PortfolioCampaignsResponse,
	type PortfolioDecision,
	type ProjectsResponse,
	type ProjectWorkspacesResponse,
	type QueuePlanResponse,
	type SecurityFixResponse,
	type UpdateRequestDetail,
	type UpdateRequestsResponse,
	type UpdateScheduleResponse,
	type UpdateWorkersResponse,
	type UpsertUpdateScheduleResponse,
} from "./model";

// Controller holds all Updates page state, queries and mutations so each tab
// renders independently from the same source of truth.
export function useUpdatesController() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";

	const [searchParams] = useSearchParams();
	const [statusFilter, setStatusFilter] = useState("");
	const [selectedProjectID, setSelectedProjectID] = useState(
		() => searchParams.get("project") ?? "",
	);
	const [planGrouping, setPlanGrouping] = useState<GroupingPolicy>("none");
	const [planIncremental, setPlanIncremental] = useState(false);
	const [selectedTargetPaths, setSelectedTargetPaths] = useState<string[]>([]);
	const [planPolicyText, setPlanPolicyText] = useState("{}");
	const [portfolioName, setPortfolioName] = useState("portfolio-incremental-sweep");
	const [portfolioGrouping, setPortfolioGrouping] = useState<GroupingPolicy>("ecosystem");
	const [portfolioIncremental, setPortfolioIncremental] = useState(true);
	const [portfolioMaxProjects, setPortfolioMaxProjects] = useState(50);
	const [lastDecisions, setLastDecisions] = useState<PortfolioDecision[] | null>(null);
	const [scheduleIntervalChoice, setScheduleIntervalChoice] = useState<number | null>(null);
	const [scheduleGroupingChoice, setScheduleGroupingChoice] = useState<GroupingPolicy | null>(null);
	const [scheduleEngineDraft, setScheduleEngineDraft] = useState<string | null>(null);
	const [schedulePolicyDraft, setSchedulePolicyDraft] = useState<string | null>(null);
	const [inspectedRequestID, setInspectedRequestID] = useState<string | null>(null);
	const [actionFeedback, setActionFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
	} | null>(null);
	const [fixPackage, setFixPackage] = useState(() => searchParams.get("package") ?? "");
	const [fixEcosystem, setFixEcosystem] = useState(() => searchParams.get("ecosystem") ?? "npm");
	const [fixTargetVersion, setFixTargetVersion] = useState(
		() => searchParams.get("target_version") ?? "",
	);
	const [fixSourcePath, setFixSourcePath] = useState(() => searchParams.get("source_path") ?? "");
	const [workerName, setWorkerName] = useState("");
	const [workerScope, setWorkerScope] = useState<"plan" | "plan,apply">("plan");
	const [issuedWorkerToken, setIssuedWorkerToken] = useState<string | null>(null);
	const [activeTab, setActiveTab] = useState<"inbox" | "planning" | "workers" | "history">(() =>
		searchParams.get("project") || searchParams.get("package") ? "planning" : "inbox",
	);

	const requestsQuery = useQuery({
		queryKey: ["update-requests", statusFilter],
		queryFn: () => {
			const params = new URLSearchParams({ limit: "100" });
			if (statusFilter) params.set("status", statusFilter);
			return api.get<UpdateRequestsResponse>(`/update-requests?${params.toString()}`);
		},
		refetchInterval: 15000,
	});

	const workersQuery = useQuery({
		queryKey: ["update-workers"],
		queryFn: () => api.get<UpdateWorkersResponse>("/update-workers"),
		refetchInterval: 10000,
	});

	const grantsQuery = useQuery({
		queryKey: ["credential-grants"],
		queryFn: () => api.get<CredentialGrantsResponse>("/credential-grants?limit=50"),
		refetchInterval: 10000,
	});

	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<ProjectsResponse>("/projects"),
	});

	const portfolioCampaignsQuery = useQuery({
		queryKey: ["portfolio-update-campaigns"],
		queryFn: () => api.get<PortfolioCampaignsResponse>("/updates/portfolio/campaigns?limit=15"),
		refetchInterval: 10000,
	});

	const detailQuery = useQuery({
		queryKey: ["update-request-detail", inspectedRequestID],
		enabled: Boolean(inspectedRequestID),
		queryFn: () => api.get<UpdateRequestDetail>(`/update-requests/${inspectedRequestID}`),
	});

	const refreshAll = () => {
		void qc.invalidateQueries({ queryKey: ["update-requests"] });
		void qc.invalidateQueries({ queryKey: ["update-workers"] });
		void qc.invalidateQueries({ queryKey: ["credential-grants"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-update-campaigns"] });
		if (effectiveProjectID) {
			void qc.invalidateQueries({ queryKey: ["project-workspaces", effectiveProjectID] });
		}
		if (inspectedRequestID) {
			void qc.invalidateQueries({ queryKey: ["update-request-detail", inspectedRequestID] });
		}
	};

	const activeProjects = (projectsQuery.data?.projects ?? []).filter(
		(p) => p.status === "active" && !p.archived,
	);
	const effectiveProjectID = selectedProjectID || activeProjects[0]?.id || "";
	const projectNames = new Map(
		(projectsQuery.data?.projects ?? []).map((p) => [p.id, p.repo_full_name]),
	);

	useEffect(() => {
		setScheduleIntervalChoice(null);
		setScheduleGroupingChoice(null);
		setScheduleEngineDraft(null);
		setSchedulePolicyDraft(null);
		setSelectedTargetPaths([]);
	}, [effectiveProjectID]);

	const workspacesQuery = useQuery({
		queryKey: ["project-workspaces", effectiveProjectID],
		enabled: Boolean(effectiveProjectID),
		queryFn: () =>
			api.get<ProjectWorkspacesResponse>(
				`/projects/${encodeURIComponent(effectiveProjectID)}/workspaces`,
			),
		refetchInterval: 15000,
	});

	const scheduleQuery = useQuery({
		queryKey: ["update-schedule", effectiveProjectID],
		enabled: Boolean(effectiveProjectID),
		queryFn: () =>
			api.get<UpdateScheduleResponse>(
				`/projects/${encodeURIComponent(effectiveProjectID)}/update-schedule`,
			),
		refetchInterval: 15000,
	});

	const queuePlan = useMutation({
		mutationFn: ({
			projectID,
			grouping,
			incremental,
			targetPaths,
			policy,
		}: {
			projectID: string;
			grouping: GroupingPolicy;
			incremental: boolean;
			targetPaths: string[];
			policy: Record<string, unknown>;
		}) =>
			api.post<QueuePlanResponse>(`/projects/${projectID}/updates/plan`, {
				grouping,
				incremental,
				target_paths: targetPaths,
				policy,
			}),
		onSuccess: (res) => {
			const warnNote =
				res.sanitization_warnings.length > 0
					? ` Sanitizer applied: ${res.sanitization_warnings.join(" ")}`
					: "";
			const scopeNote =
				res.update_request.target_paths && res.update_request.target_paths.length > 0
					? ` Scoped to ${res.update_request.target_paths.join(", ")}.`
					: "";
			setActionFeedback({
				tone: res.sanitization_warnings.length > 0 ? "warn" : "ok",
				message: `Queued dry-run update plan ${shortSHA(res.update_request.id, 8)}.${scopeNote}${warnNote}`,
			});
			setInspectedRequestID(res.update_request.id);
			setActiveTab("inbox");
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Could not queue plan.") });
		},
	});

	const queueSecurityFix = useMutation({
		mutationFn: () =>
			api.post<SecurityFixResponse>(`/projects/${effectiveProjectID}/updates/security-fix`, {
				package_name: fixPackage.trim(),
				ecosystem: fixEcosystem.trim(),
				target_version: fixTargetVersion.trim(),
				source_path: fixSourcePath.trim(),
			}),
		onSuccess: (res) => {
			setActionFeedback({
				tone: "ok",
				message: `Queued MIT lockfile-regen security fix ${shortSHA(res.update_request.id, 8)} for ${fixPackage.trim()}.`,
			});
			setInspectedRequestID(res.update_request.id);
			setActiveTab("inbox");
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not queue lockfile-regen security fix."),
			});
		},
	});

	const createPortfolioSweep = useMutation({
		mutationFn: () =>
			api.post<CreatePortfolioPlanResponse>("/updates/portfolio/plan", {
				name: portfolioName.trim() || "portfolio-incremental-sweep",
				grouping: portfolioGrouping,
				incremental: portfolioIncremental,
				max_projects: portfolioMaxProjects,
			}),
		onSuccess: (res) => {
			setLastDecisions(res.decisions);
			setActionFeedback({
				tone: res.campaign.queued_count > 0 ? "ok" : "warn",
				message: `Portfolio campaign "${res.campaign.name}": queued ${res.campaign.queued_count} of ${res.campaign.total_projects} projects (${res.campaign.skipped_unchanged_count} unchanged, ${res.campaign.skipped_active_count} active, ${res.campaign.skipped_ineligible_count} ineligible).`,
			});
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not launch portfolio update sweep."),
			});
		},
	});

	const saveSchedule = useMutation({
		mutationFn: ({
			projectID,
			enabled,
			intervalSeconds,
			engineVersion,
			grouping,
			policy,
		}: {
			projectID: string;
			enabled: boolean;
			intervalSeconds: number;
			engineVersion: string;
			grouping: GroupingPolicy;
			policy: Record<string, unknown>;
		}) =>
			api.put<UpsertUpdateScheduleResponse>(
				`/projects/${encodeURIComponent(projectID)}/update-schedule`,
				{
					enabled,
					interval_seconds: intervalSeconds,
					engine_version: engineVersion,
					grouping,
					policy,
				},
			),
		onSuccess: (res) => {
			setScheduleIntervalChoice(null);
			setScheduleGroupingChoice(null);
			setScheduleEngineDraft(null);
			setSchedulePolicyDraft(null);
			const warnNote =
				res.sanitization_warnings.length > 0
					? ` Sanitizer applied: ${res.sanitization_warnings.join(" ")}`
					: "";
			setActionFeedback({
				tone: res.sanitization_warnings.length > 0 ? "warn" : "ok",
				message: `Saved update schedule (${res.update_schedule.enabled ? "enabled" : "disabled"}, grouping: ${res.update_schedule.grouping}).${warnNote}`,
			});
			void qc.invalidateQueries({ queryKey: ["update-schedule", effectiveProjectID] });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not save update schedule."),
			});
		},
	});

	const approveRequest = useMutation({
		mutationFn: ({ id, planDigest }: { id: string; planDigest: string }) =>
			api.post(`/update-requests/${id}/approve`, { plan_digest: planDigest }),
		onSuccess: (_res, vars) => {
			setActionFeedback({
				tone: "ok",
				message: `Approved plan digest ${shortSHA(vars.planDigest, 12)} for apply.`,
			});
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Approval failed.") });
		},
	});

	const rejectRequest = useMutation({
		mutationFn: (id: string) =>
			api.post(`/update-requests/${id}/reject`, { note: "Rejected from control plane UI" }),
		onSuccess: () => {
			setActionFeedback({ tone: "ok", message: "Proposed update rejected." });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Rejection failed.") });
		},
	});

	const cancelRequest = useMutation({
		mutationFn: (id: string) =>
			api.post(`/update-requests/${id}/cancel`, { reason: "Cancelled from control plane UI" }),
		onSuccess: () => {
			setActionFeedback({ tone: "ok", message: "Update request cancelled." });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Cancellation failed.") });
		},
	});

	const createWorker = useMutation({
		mutationFn: () =>
			api.post<CreateWorkerResponse>("/update-workers", {
				name: workerName.trim(),
				capabilities: { phases: workerScope === "plan,apply" ? ["plan", "apply"] : ["plan"] },
			}),
		onSuccess: (res) => {
			setIssuedWorkerToken(res.token);
			setWorkerName("");
			setActionFeedback({
				tone: "ok",
				message: `Registered isolated update worker "${res.worker.name}". Copy its token now.`,
			});
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not register worker."),
			});
		},
	});

	const disableWorker = useMutation({
		mutationFn: (id: string) => api.post(`/update-workers/${id}/disable`),
		onSuccess: () => {
			setActionFeedback({ tone: "ok", message: "Update worker disabled." });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not disable worker."),
			});
		},
	});

	const requests = requestsQuery.data?.update_requests ?? [];
	const workers = workersQuery.data?.workers ?? [];
	const workspaces = workspacesQuery.data?.workspaces ?? [];
	const campaigns = portfolioCampaignsQuery.data?.campaigns ?? [];
	const credentialGrants = grantsQuery.data?.credential_grants ?? [];
	const proposed = requests.filter((r) => r.status === "proposed");
	const decided = requests.filter(
		(r) => r.status === "approved" || r.status === "rejected" || r.status === "pr_opened",
	);
	const prOpenedCount = requests.filter((r) => r.status === "pr_opened").length;
	const savedSchedule = scheduleQuery.data?.update_schedule ?? null;
	const shownInterval = scheduleIntervalChoice ?? savedSchedule?.interval_seconds ?? 86400;
	const shownGrouping: GroupingPolicy =
		scheduleGroupingChoice ?? (savedSchedule?.grouping as GroupingPolicy | undefined) ?? "none";
	const shownEngine = scheduleEngineDraft ?? savedSchedule?.engine_version ?? "39.0.0";
	const shownPolicyText =
		schedulePolicyDraft ?? (savedSchedule ? JSON.stringify(savedSchedule.policy, null, 2) : "{}");
	const intervalChoices = UPDATE_INTERVAL_OPTIONS.some((o) => o.value === shownInterval)
		? UPDATE_INTERVAL_OPTIONS
		: [{ value: shownInterval, label: `every ${shownInterval}s` }, ...UPDATE_INTERVAL_OPTIONS];
	const inspectedRequest = detailQuery.data?.update_request ?? null;

	const loading = requestsQuery.isLoading || workersQuery.isLoading;
	return {
		actionFeedback,
		activeProjects,
		activeTab,
		approveRequest,
		campaigns,
		canAdmin,
		cancelRequest,
		createPortfolioSweep,
		createWorker,
		credentialGrants,
		decided,
		detailQuery,
		disableWorker,
		effectiveProjectID,
		fixEcosystem,
		fixPackage,
		fixSourcePath,
		fixTargetVersion,
		grantsQuery,
		inspectedRequest,
		inspectedRequestID,
		intervalChoices,
		issuedWorkerToken,
		lastDecisions,
		planGrouping,
		planIncremental,
		planPolicyText,
		portfolioCampaignsQuery,
		portfolioGrouping,
		portfolioIncremental,
		portfolioMaxProjects,
		portfolioName,
		prOpenedCount,
		projectNames,
		projectsQuery,
		proposed,
		qc,
		queuePlan,
		queueSecurityFix,
		refreshAll,
		rejectRequest,
		requests,
		requestsQuery,
		saveSchedule,
		savedSchedule,
		scheduleEngineDraft,
		scheduleGroupingChoice,
		scheduleIntervalChoice,
		schedulePolicyDraft,
		scheduleQuery,
		selectedProjectID,
		selectedTargetPaths,
		setActionFeedback,
		setActiveTab,
		setFixEcosystem,
		setFixPackage,
		setFixSourcePath,
		setFixTargetVersion,
		setInspectedRequestID,
		setIssuedWorkerToken,
		setLastDecisions,
		setPlanGrouping,
		setPlanIncremental,
		setPlanPolicyText,
		setPortfolioGrouping,
		setPortfolioIncremental,
		setPortfolioMaxProjects,
		setPortfolioName,
		setScheduleEngineDraft,
		setScheduleGroupingChoice,
		setScheduleIntervalChoice,
		setSchedulePolicyDraft,
		setSelectedProjectID,
		setSelectedTargetPaths,
		setStatusFilter,
		setWorkerName,
		setWorkerScope,
		shownEngine,
		shownGrouping,
		shownInterval,
		shownPolicyText,
		statusFilter,
		user,
		workerName,
		workerScope,
		workers,
		workersQuery,
		workspaces,
		workspacesQuery,
		loading,
	};
}

export type UpdatesController = ReturnType<typeof useUpdatesController>;
