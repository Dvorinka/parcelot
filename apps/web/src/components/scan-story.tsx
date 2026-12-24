import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { countLabel, containerTargetLabel, shortSHA, str, targetRef } from "../lib/format";
import type { Diff, Findings, Observations, Packages } from "./findings";
import { Time } from "./ui";
import "./scan-story.css";

type ScanDetail = ResponseOf<"/scan-requests/{id}", "get">;
export type StoryScan = ScanDetail["scan_request"];
export type StoryRun = ScanDetail["runs"][number];

const PAGE = 100;

/** Secret and misconfiguration scans persist observations, not package findings. */
export function isObservationScan(scanType: string): boolean {
	return scanType === "secret-detection" || scanType === "misconfiguration-detection";
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "unscored"] as const;

function severityRank(severity: string): number {
	const s = severity.trim().toUpperCase();
	if (s.startsWith("CRITICAL")) return 0;
	if (s.startsWith("HIGH")) return 1;
	if (s.startsWith("MEDIUM") || s.startsWith("MODERATE")) return 2;
	if (s.startsWith("LOW")) return 3;
	return 4;
}

/** Exact severity mix of a fully fetched page; empty when the page is partial. */
function severityMix(rows: { severity: string }[], total: number): string {
	if (rows.length === 0 || rows.length < total) return "";
	const counts = new Map<number, number>();
	for (const row of rows) {
		const rank = severityRank(row.severity);
		counts.set(rank, (counts.get(rank) ?? 0) + 1);
	}
	return SEVERITY_ORDER.map((label, i) => {
		const n = counts.get(i) ?? 0;
		return n > 0 ? `${n} ${label}` : "";
	})
		.filter(Boolean)
		.join(", ");
}

/** First page of rows grouped by source file, busiest file first. */
function topFiles(rows: { source_path: string }[], limit = 4): [string, number][] {
	const byFile = new Map<string, number>();
	for (const row of rows) byFile.set(row.source_path, (byFile.get(row.source_path) ?? 0) + 1);
	return [...byFile.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit);
}

type Step = { title: string; body: ReactNode; coral?: boolean };

/**
 * The vertical story of one scan (T-14): what was read, what could not be
 * read, what was found, what changed. Every number comes from the scan
 * request, its persisted evidence, or the previous-scan diff; raw artifacts
 * stay in their own card at the bottom of the page.
 *
 * The query keys intentionally match the evidence panels below so
 * react-query serves one request for both the story and the tables.
 */
export function ScanStory({ scan, runs }: { scan: StoryScan; runs: StoryRun[] }) {
	const scanId = scan.id;
	const succeeded = scan.status === "succeeded";
	const observationScan = isObservationScan(scan.scan_type);
	const lastRun = runs[runs.length - 1];
	const engine = `${str(scan.engine.name, "engine")} ${str(scan.engine.version, "")}`.trim();
	const target = containerTargetLabel(scan.target) ?? targetRef(scan.target);

	const findingsQuery = useQuery({
		queryKey: ["scan-evidence", scanId, "findings", 0],
		queryFn: () => api.get<Findings>(`/scan-requests/${scanId}/findings?limit=${PAGE}&offset=0`),
		retry: false,
		enabled: succeeded && !observationScan,
	});
	const packagesQuery = useQuery({
		queryKey: ["scan-evidence", scanId, "packages", 0],
		queryFn: () => api.get<Packages>(`/scan-requests/${scanId}/packages?limit=${PAGE}&offset=0`),
		retry: false,
		enabled: succeeded && !observationScan,
	});
	const observationsQuery = useQuery({
		queryKey: ["scan-observations", scanId, 0],
		queryFn: () =>
			api.get<Observations>(`/scan-requests/${scanId}/observations?limit=${PAGE}&offset=0`),
		retry: false,
		enabled: succeeded && observationScan,
	});
	const diffQuery = useQuery({
		queryKey: ["scan-diff", scanId],
		queryFn: () => api.get<Diff>(`/scan-requests/${scanId}/diff`),
		retry: false,
		enabled: succeeded && !observationScan,
	});

	const evidenceQuery = observationScan ? observationsQuery : findingsQuery;
	const evidence = succeeded ? evidenceQuery.data?.evidence : undefined;
	const evidenceLoading = succeeded && evidenceQuery.isLoading;
	const evidenceMissing = succeeded && evidenceQuery.isError;

	const targetLine = (
		<p>
			Target <code>{target}</code> on <code>{engine}</code>, pool <code>{scan.worker_pool}</code>.
		</p>
	);

	// Step 1: what was read.
	let read: Step;
	if (evidenceLoading) {
		read = { title: "Reading the target", body: <p>Loading scan evidence…</p> };
	} else if (evidence) {
		const filesRead = evidence.coverage?.files_read ?? 0;
		const commit = evidence.commit_sha ? shortSHA(evidence.commit_sha, 10) : "";
		if (observationScan) {
			const rows = observationsQuery.data?.observations ?? [];
			const total = observationsQuery.data?.page.total ?? rows.length;
			read = {
				title: filesRead > 0 ? `Read ${countLabel(filesRead, "file")}` : "Read the target",
				body: (
					<>
						<p>
							Scope <code>{str(evidence.input_scope, evidence.schema)}</code>, engine{" "}
							<code>{engine}</code>.
						</p>
						{topFiles(rows).map(([path, n]) => (
							<p key={path}>
								<code>{path}</code> gave {countLabel(n, "observation")}
							</p>
						))}
						{rows.length < total && (
							<p>
								First {rows.length} of {total.toLocaleString()} observations shown.
							</p>
						)}
					</>
				),
			};
		} else {
			const pkgs = packagesQuery.data?.packages ?? [];
			const total = packagesQuery.data?.page.total ?? pkgs.length;
			read = {
				title: `Read ${countLabel(evidence.package_count, "package")}`,
				body: (
					<>
						<p>
							{filesRead > 0 ? `From ${countLabel(filesRead, "file")} ` : ""}
							{commit ? (
								<>
									at commit <code>{commit}</code>
									{evidence.branch ? (
										<>
											{" "}
											on <code>{evidence.branch}</code>
										</>
									) : null}{" "}
								</>
							) : null}
							scanned by <code>{engine}</code>.
						</p>
						{topFiles(pkgs).map(([path, n]) => (
							<p key={path}>
								<code>{path}</code> gave {countLabel(n, "package")}
							</p>
						))}
						{pkgs.length < total && (
							<p>
								First {pkgs.length} of {total.toLocaleString()} packages shown.
							</p>
						)}
					</>
				),
			};
		}
	} else if (evidenceMissing) {
		read = {
			title: "No evidence was persisted",
			body: <p>The scan finished, but no persisted evidence could be loaded for it.</p>,
		};
	} else if (scan.status === "failed") {
		read = {
			title: "Tried to read the target",
			body: (
				<>
					{targetLine}
					<p>The run ended before any evidence was persisted.</p>
				</>
			),
		};
	} else if (scan.status === "cancelled") {
		read = {
			title: "Cancelled before finishing",
			body: (
				<>
					{targetLine}
					<p>Cancelled scans persist no evidence.</p>
				</>
			),
		};
	} else {
		read = {
			title: scan.status === "queued" ? "Queued to read the target" : "Reading the target now",
			body: (
				<>
					{targetLine}
					<p>
						{scan.status === "queued" ? (
							"A run is recorded when a worker claims this scan."
						) : lastRun?.started_at ? (
							<>
								Attempt {lastRun.attempt} started <Time value={lastRun.started_at} />.
							</>
						) : (
							"The run has not started yet."
						)}
					</p>
				</>
			),
		};
	}

	// Step 2: what could not be read.
	let unread: Step;
	const coverage = evidence?.coverage;
	const unreadFiles = [...(coverage?.failed ?? []), ...(coverage?.skipped ?? [])];
	const incomplete = evidence ? Math.max(evidence.incomplete_file_count, unreadFiles.length) : 0;
	if (evidenceLoading) {
		unread = { title: "Checking coverage", body: <p>Loading scan evidence…</p> };
	} else if (evidence) {
		if (incomplete > 0) {
			const shown = unreadFiles.slice(0, 5);
			unread = {
				title: `Could not read ${countLabel(incomplete, "file")}`,
				coral: true,
				body: (
					<>
						{shown.length > 0 && (
							<ul className="scan-story-files">
								{shown.map((f) => (
									<li key={`${f.path}:${f.kind ?? ""}:${f.reason}`}>
										<code>{f.path}</code>
										{f.kind ? ` (${f.kind})` : ""}: {f.reason}
									</li>
								))}
								{unreadFiles.length > shown.length && (
									<li>…and {unreadFiles.length - shown.length} more with the evidence below.</li>
								)}
							</ul>
						)}
						<p>This scan is incomplete, not clean.</p>
					</>
				),
			};
		} else {
			unread = {
				title: "Nothing was skipped",
				body: <p>Every file the scanner attempted was read and parsed.</p>,
			};
		}
	} else if (evidenceMissing) {
		unread = {
			title: "Coverage unavailable",
			body: <p>No persisted evidence exists for this scan.</p>,
		};
	} else if (scan.status === "failed") {
		unread = {
			title: "Coverage not recorded",
			body: <p>The run failed before coverage was persisted.</p>,
		};
	} else if (scan.status === "cancelled") {
		unread = {
			title: "Coverage not recorded",
			body: <p>Cancelled scans persist no evidence.</p>,
		};
	} else {
		unread = {
			title: "Nothing recorded yet",
			body: <p>Coverage is recorded when the run finishes.</p>,
		};
	}

	// Step 3: what was found.
	let found: Step;
	if (evidenceLoading) {
		found = { title: "Waiting for results", body: <p>Loading scan evidence…</p> };
	} else if (evidence) {
		const count = evidence.finding_count;
		if (observationScan) {
			const noun =
				scan.scan_type === "secret-detection"
					? (["secret detection", "secret detections"] as const)
					: (["misconfiguration", "misconfigurations"] as const);
			const rows = observationsQuery.data?.observations ?? [];
			const total = observationsQuery.data?.page.total ?? rows.length;
			const mix = severityMix(rows, total);
			found = {
				title: count > 0 ? `Found ${countLabel(count, noun[0], noun[1])}` : `Found no ${noun[1]}`,
				body: (
					<>
						{mix && <p>{mix}.</p>}
						{evidence.warnings.length > 0 && (
							<p>{countLabel(evidence.warnings.length, "warning")} recorded.</p>
						)}
						{evidence.truncated && <p>The scanner flagged its output as truncated.</p>}
						{count === 0 && !mix && <p>Nothing matched the files that were read.</p>}
					</>
				),
			};
		} else {
			const rows = findingsQuery.data?.findings ?? [];
			const total = findingsQuery.data?.page.total ?? rows.length;
			const mix = severityMix(rows, total);
			found = {
				title:
					count > 0
						? `Found ${countLabel(count, "advisory", "advisories")}`
						: "Found nothing known",
				body: (
					<>
						{mix && <p>{mix}.</p>}
						{evidence.warnings.length > 0 && (
							<p>{countLabel(evidence.warnings.length, "warning")} recorded.</p>
						)}
						{evidence.truncated && <p>The scanner flagged its output as truncated.</p>}
						{count === 0 && <p>No known advisory matched the packages that were read.</p>}
					</>
				),
			};
		}
	} else if (evidenceMissing) {
		found = {
			title: "No results recorded",
			body: <p>No persisted evidence exists for this scan.</p>,
		};
	} else if (scan.status === "failed") {
		const codes = lastRun?.errors.map((e) => e.code) ?? [];
		found = {
			title: "The run failed",
			coral: true,
			body: (
				<p>
					{codes.length > 0 ? (
						<>
							Errors <code>{codes.join(", ")}</code>. No findings were persisted.
						</>
					) : (
						"The run ended without a structured error. No findings were persisted."
					)}
				</p>
			),
		};
	} else if (scan.status === "cancelled") {
		found = {
			title: "Found nothing",
			body: <p>Cancelled scans persist no evidence.</p>,
		};
	} else {
		found = {
			title: "No results yet",
			body: <p>Results appear when the run finishes.</p>,
		};
	}

	// Step 4: what changed.
	let changed: Step;
	if (succeeded && !observationScan) {
		if (diffQuery.isLoading) {
			changed = {
				title: "Comparing with the previous scan",
				body: <p>Loading the comparison…</p>,
			};
		} else if (diffQuery.isError || !diffQuery.data) {
			changed = {
				title: "No comparison available",
				body: <p>The comparison with the previous scan could not be loaded.</p>,
			};
		} else {
			const diff = diffQuery.data;
			if (!diff.base) {
				changed = {
					title: "First persisted scan for this repository",
					body: <p>No earlier scan of this project and type exists to compare against.</p>,
				};
			} else {
				const base = diff.base;
				const baseLink = (
					<Link className="pn-link" to={`/scans/${base.scan_request_id}`}>
						<code>{shortSHA(base.scan_request_id, 8)}</code>
					</Link>
				);
				changed =
					diff.added_total === 0 && diff.resolved_total === 0
						? {
								title: "Nothing changed since the previous scan",
								body: (
									<p>
										Compared with scan {baseLink}, finished <Time value={base.finished_at} />.
										{diff.unchanged_total > 0 &&
											` ${countLabel(diff.unchanged_total, "finding")} unchanged.`}
									</p>
								),
							}
						: {
								title: `${countLabel(diff.added_total, "new finding")} and ${countLabel(diff.resolved_total, "resolved finding")} since the previous scan`,
								body: (
									<p>
										Compared with scan {baseLink}, finished <Time value={base.finished_at} />. New
										and resolved describe differences between two evidence sets: changed manifests
										or an updated vulnerability database.
									</p>
								),
							};
			}
		}
	} else if (succeeded) {
		changed = {
			title: "Each scan stands alone",
			body: <p>Secret and misconfiguration observations are not diffed against earlier scans.</p>,
		};
	} else if (scan.status === "failed" || scan.status === "cancelled") {
		changed = {
			title: "Nothing to compare",
			body: <p>No evidence was persisted for this scan.</p>,
		};
	} else {
		changed = {
			title: "Nothing to compare yet",
			body: <p>Changes appear once this scan finishes and an earlier scan exists.</p>,
		};
	}

	const steps = [read, unread, found, changed];
	return (
		<section className="pn-parcel scan-story" aria-label="Scan story" data-testid="scan-story">
			<h2 className="sr-only">Scan story</h2>
			<div className="pn-story">
				{steps.map((step, i) => (
					<StepRow key={i} step={step} last={i === steps.length - 1} />
				))}
			</div>
		</section>
	);
}

function StepRow({ step, last }: { step: Step; last: boolean }) {
	return (
		<>
			<i aria-hidden="true" className={step.coral ? "pn-f" : undefined} />
			<div style={last ? { paddingBottom: 2 } : undefined}>
				<h3>{step.title}</h3>
				{step.body}
			</div>
		</>
	);
}
