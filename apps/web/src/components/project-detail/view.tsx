import type { ProjectDetailController } from "./controller";
import type { Projects } from "./model";
import type { PackageGroup } from "../board";
import { countLabel } from "../../lib/format";

type ProjectRow = NonNullable<Projects["projects"]>[number];

export function buildProjectDetailView(
	controller: ProjectDetailController,
	projectID: string,
	project: ProjectRow,
) {
	const {
		depEcosystem,
		depFileEntryId,
		depRelationship,
		depSearch,
		fileSearch,
		inventoryQuery,
		packagesQuery,
		policyQuery,
		projectFindingsQuery,
		scansQuery,
	} = controller;
	const inventory = inventoryQuery.data;
	const snapshot = inventory?.snapshot ?? null;
	const entries = inventory?.entries ?? [];
	const ingestionByEntry = new Map((inventory?.ingestions ?? []).map((i) => [i.file_entry_id, i]));
	const entryByID = new Map(entries.map((e) => [e.id, e]));
	const ingestionCounts = inventory?.ingestion_counts;
	const dependencies = inventory?.dependencies ?? [];
	const dependencyCounts = inventory?.dependency_counts;
	const dependencyFileCounts = inventory?.dependency_file_counts ?? {};
	const dependencyTotal = inventory?.dependency_page?.total ?? 0;
	const inventoryError = inventoryQuery.error instanceof Error ? inventoryQuery.error.message : "";
	const faults = ingestionCounts ? ingestionCounts.skipped + ingestionCounts.errors : 0;
	const depEcosystems = Array.from(
		new Set(entries.map((e) => e.ecosystem).filter((eco): eco is string => Boolean(eco))),
	).sort();
	const depFiltersActive =
		depSearch.trim() !== "" ||
		depEcosystem !== "" ||
		depRelationship !== "" ||
		depFileEntryId !== "";
	const fileNeedle = fileSearch.trim().toLowerCase();
	const visibleEntries = entries.filter((e) => {
		if (!fileNeedle) return true;
		return (
			e.path.toLowerCase().includes(fileNeedle) ||
			(e.ecosystem ?? "").toLowerCase().includes(fileNeedle) ||
			(e.config_type ?? "").toLowerCase().includes(fileNeedle) ||
			e.file_kind.toLowerCase().includes(fileNeedle)
		);
	});
	const na = <span className="muted">—</span>;
	const projectGroups: PackageGroup[] = packagesQuery.data?.packages ?? [];
	const pkgSummary = packagesQuery.data?.summary;
	const latestEvidence = projectFindingsQuery.data?.evidence ?? null;
	const incompleteFiles = latestEvidence?.incomplete_file_count ?? 0;
	const posture = projectFindingsQuery.data?.posture ?? null;
	const postureOffBranch = Boolean(posture && !posture.counts_toward_posture);
	const scanRequests = scansQuery.data?.scan_requests ?? [];
	const latestScan =
		scanRequests.find(
			(x) => x.status === "succeeded" && x.scan_type === "dependency-vulnerabilities",
		) ??
		scanRequests.find((x) => x.status === "succeeded") ??
		scanRequests[0];
	const scanHistory = scansQuery.data?.scan_requests ?? [];
	const nextGroup = [...projectGroups].sort(
		(a, b) =>
			Number(b.kev_exploited) - Number(a.kev_exploited) || b.fixable_count - a.fixable_count,
	)[0];
	const policyEval = policyQuery.data?.evaluations[0];
	const headerTitle = (() => {
		const sum = packagesQuery.data?.summary;
		const pkgs = packagesQuery.data?.packages ?? [];
		if (sum && sum.total > 0) {
			const fixable = sum.fixable ?? 0;
			return `${countLabel(sum.total, "advisory", "advisories")} across ${countLabel(pkgs.length, "package")}. ${fixable.toLocaleString()} ${fixable === 1 ? "has" : "have"} a fixed version.`;
		}
		if (snapshot)
			return `${project.repo_full_name}: ${(snapshot.lockfile_count + snapshot.manifest_count).toLocaleString()} dependency files read, no known advisories.`;
		return project.repo_full_name;
	})();

	return {
		...controller,
		projectID,
		project,
		depEcosystems,
		depFiltersActive,
		dependencies,
		dependencyCounts,
		dependencyFileCounts,
		dependencyTotal,
		entries,
		entryByID,
		faults,
		fileNeedle,
		headerTitle,
		incompleteFiles,
		ingestionByEntry,
		ingestionCounts,
		inventory,
		inventoryError,
		latestEvidence,
		latestScan,
		na,
		nextGroup,
		pkgSummary,
		policyEval,
		posture,
		postureOffBranch,
		projectGroups,
		scanHistory,
		snapshot,
		visibleEntries,
	};
}

export type ProjectDetailView = ReturnType<typeof buildProjectDetailView>;
