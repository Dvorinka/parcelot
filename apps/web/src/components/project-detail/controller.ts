import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { useDebouncedValue } from "../../lib/hooks";
import type {
	Inventory,
	PackagesResponse,
	PolicyEvaluations,
	ProjectDetailResponse,
	ProjectFindingsResponse,
	ProjectTab,
	PublishGateResult,
	ScansResponse,
	SupplyChainResponse,
} from "./model";

// Controller owns project-detail queries, mutations and tab state so each tab
// can render independently while sharing one source of truth.
export function useProjectDetailController(projectID: string) {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const navigate = useNavigate();
	const qc = useQueryClient();
	const [searchParams, setSearchParams] = useSearchParams();
	const rawTab = searchParams.get("tab");
	const activeTab: ProjectTab =
		rawTab === "packages" || rawTab === "scans" || rawTab === "automation" || rawTab === "settings"
			? rawTab
			: "fixes";
	const setActiveTab = (tab: ProjectTab) => {
		const next = new URLSearchParams(searchParams);
		if (tab === "fixes") next.delete("tab");
		else next.set("tab", tab);
		setSearchParams(next, { replace: true });
	};
	const projectQuery = useQuery({
		queryKey: ["project", projectID],
		queryFn: async () => {
			try {
				const res = await api.get<ProjectDetailResponse>(
					`/projects/${encodeURIComponent(projectID)}`,
				);
				return res.project;
			} catch (err) {
				if (err instanceof APIError && err.status === 404) return null;
				throw err;
			}
		},
		enabled: projectID.length > 0,
	});
	const [mgmtError, setMgmtError] = useState<string | null>(null);
	const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
	const [deleteError, setDeleteError] = useState<string | null>(null);
	const invalidateAllProjectViews = () => {
		void qc.invalidateQueries({ queryKey: ["project", projectID] });
		void qc.invalidateQueries({ queryKey: ["projects"] });
		void qc.invalidateQueries({ queryKey: ["project-exclusions"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		void qc.invalidateQueries({ queryKey: ["board-bootstrap"] });
		void qc.invalidateQueries({ queryKey: ["overview"] });
	};
	const updateProject = useMutation({
		mutationFn: (body: { hidden?: boolean; status?: "active" | "disabled" }) =>
			api.patch<ResponseOf<"/projects/{id}", "patch">>(
				`/projects/${encodeURIComponent(projectID)}`,
				body,
			),
		onSuccess: () => {
			setMgmtError(null);
			invalidateAllProjectViews();
		},
		onError: (err) => {
			setMgmtError(err instanceof APIError ? err.message : "Could not update project.");
		},
	});
	const deleteProject = useMutation({
		mutationFn: ({ blockResync, reason }: { blockResync: boolean; reason: string }) => {
			const q = new URLSearchParams({ block_resync: String(blockResync) });
			if (reason) q.set("reason", reason);
			return api.delete<ResponseOf<"/projects/{id}", "delete">>(
				`/projects/${encodeURIComponent(projectID)}?${q.toString()}`,
			);
		},
		onSuccess: () => {
			setDeleteDialogOpen(false);
			setDeleteError(null);
			invalidateAllProjectViews();
			navigate("/projects");
		},
		onError: (err) => {
			setDeleteError(err instanceof APIError ? err.message : "Could not delete project.");
		},
	});
	const packagesQuery = useQuery({
		queryKey: ["project-packages", projectID],
		queryFn: () =>
			api.get<PackagesResponse>(
				`/findings/packages?project_id=${encodeURIComponent(projectID)}&sort=impact&limit=200`,
			),
		enabled: projectID.length > 0,
		refetchInterval: 30000,
	});
	const scansQuery = useQuery({
		queryKey: ["project-scans", projectID],
		queryFn: () =>
			api.get<ScansResponse>(`/scan-requests?project_id=${encodeURIComponent(projectID)}&limit=25`),
		enabled: projectID.length > 0,
		refetchInterval: 30000,
	});
	const projectFindingsQuery = useQuery({
		queryKey: ["project-findings", projectID, 0, "summary"],
		queryFn: () =>
			api.get<ProjectFindingsResponse>(
				`/projects/${encodeURIComponent(projectID)}/findings?limit=1`,
			),
		enabled: projectID.length > 0,
	});
	const [depView, setDepView] = useState<"list" | "graph">("list");
	const policyQuery = useQuery({
		queryKey: ["project-policy-evaluations", projectID],
		queryFn: () =>
			api.get<PolicyEvaluations>(
				`/projects/${encodeURIComponent(projectID)}/policy/evaluations?limit=5`,
			),
		enabled: projectID.length > 0,
	});
	const signalsQuery = useQuery({
		queryKey: ["project-supply-chain", projectID],
		queryFn: () =>
			api.get<SupplyChainResponse>(
				`/projects/${encodeURIComponent(projectID)}/supply-chain-signals`,
			),
		enabled: projectID.length > 0 && activeTab === "fixes",
	});
	const [includeScorecard, setIncludeScorecard] = useState(false);
	const [signalFeedback, setSignalFeedback] = useState<string | null>(null);
	const [gatePrNumber, setGatePrNumber] = useState("");
	const [gateResult, setGateResult] = useState<PublishGateResult | null>(null);
	const [gateError, setGateError] = useState<string | null>(null);
	const publishGate = useMutation({
		mutationFn: () => {
			const body: { pr_number?: number } = {};
			const pr = Number(gatePrNumber.trim());
			if (gatePrNumber.trim() !== "" && Number.isFinite(pr) && pr > 0) {
				body.pr_number = pr;
			}
			return api.post<PublishGateResult>(
				`/projects/${encodeURIComponent(projectID)}/policy/publish-gate`,
				body,
			);
		},
		onSuccess: (res) => {
			setGateError(null);
			setGateResult(res);
		},
		onError: (err) => {
			setGateResult(null);
			setGateError(err instanceof APIError ? err.message : "Could not publish the policy gate.");
		},
	});
	const refreshSignals = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/projects/{id}/supply-chain-signals/refresh", "post">>(
				`/projects/${encodeURIComponent(projectID)}/supply-chain-signals/refresh`,
				{ include_scorecard: includeScorecard },
			),
		onSuccess: (res) => {
			setSignalFeedback(`Refreshed ${res.summary.total.toLocaleString()} supply-chain signals.`);
			void qc.invalidateQueries({ queryKey: ["project-supply-chain", projectID] });
			void qc.invalidateQueries({ queryKey: ["project-policy-evaluations", projectID] });
			void qc.invalidateQueries({ queryKey: ["project-policy", projectID] });
		},
	});
	const [dependencyOffset, setDependencyOffset] = useState(0);
	const [depPageSize, setDepPageSize] = useState(50);
	const [depSearch, setDepSearch] = useState("");
	const debouncedDepSearch = useDebouncedValue(depSearch.trim(), 220);
	const [depEcosystem, setDepEcosystem] = useState("");
	const [depRelationship, setDepRelationship] = useState<"" | "direct" | "transitive" | "unknown">(
		"",
	);
	const [depFileEntryId, setDepFileEntryId] = useState("");
	const [fileSearch, setFileSearch] = useState("");
	useEffect(() => {
		setDependencyOffset(0);
		setDepSearch("");
		setDepEcosystem("");
		setDepRelationship("");
		setDepFileEntryId("");
		setFileSearch("");
		setSignalFeedback(null);
		setGatePrNumber("");
		setGateResult(null);
		setGateError(null);
	}, [projectID]);
	useEffect(() => {
		setDependencyOffset(0);
	}, [debouncedDepSearch, depEcosystem, depRelationship, depFileEntryId, depPageSize]);
	const inventoryQuery = useQuery({
		queryKey: [
			"project-inventory",
			projectID,
			debouncedDepSearch,
			depEcosystem,
			depRelationship,
			depFileEntryId,
			depPageSize,
			dependencyOffset,
		],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(depPageSize),
				offset: String(dependencyOffset),
			});
			if (debouncedDepSearch) q.set("q", debouncedDepSearch);
			if (depEcosystem) q.set("ecosystem", depEcosystem);
			if (depRelationship) q.set("relationship", depRelationship);
			if (depFileEntryId) q.set("file_entry_id", depFileEntryId);
			return api.get<Inventory>(
				`/projects/${encodeURIComponent(projectID)}/inventory?${q.toString()}`,
			);
		},
		enabled: projectID.length > 0,
		refetchInterval: 20000,
		placeholderData: (prev) => prev,
	});
	const loading =
		(projectQuery.isLoading && projectQuery.data === undefined) ||
		(inventoryQuery.isLoading && !inventoryQuery.data);
	return {
		activeTab,
		canAdmin,
		debouncedDepSearch,
		deleteDialogOpen,
		deleteError,
		deleteProject,
		depEcosystem,
		depFileEntryId,
		depPageSize,
		depRelationship,
		depSearch,
		depView,
		dependencyOffset,
		fileSearch,
		gateError,
		gatePrNumber,
		gateResult,
		includeScorecard,
		inventoryQuery,
		mgmtError,
		packagesQuery,
		policyQuery,
		projectFindingsQuery,
		projectQuery,
		publishGate,
		qc,
		rawTab,
		refreshSignals,
		scansQuery,
		searchParams,
		setActiveTab,
		setDeleteDialogOpen,
		setDeleteError,
		setDepEcosystem,
		setDepFileEntryId,
		setDepPageSize,
		setDepRelationship,
		setDepSearch,
		setDepView,
		setDependencyOffset,
		setFileSearch,
		setGateError,
		setGatePrNumber,
		setGateResult,
		setIncludeScorecard,
		setSearchParams,
		setSignalFeedback,
		signalFeedback,
		signalsQuery,
		updateProject,
		user,
		loading,
	};
}

export type ProjectDetailController = ReturnType<typeof useProjectDetailController>;
