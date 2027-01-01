import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, APIError, apiErrorMessage, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, incompleteScanLabel } from "../lib/format";
import { squarify, type Box } from "../lib/treemap";
import { Knight } from "./brand";
import { ConfidenceFacts } from "./confidence-facts";
import { Severity } from "./findings";
import { Button, EmptyState, Notice } from "./ui";

type PackagesResponse = ResponseOf<"/findings/packages", "get">;
export type PackageGroup = PackagesResponse["packages"][number];
type BoardBootstrapResponse = ResponseOf<"/board/bootstrap", "get">;
type BoardPackage = BoardBootstrapResponse["packages"]["packages"][number];
type OpenPRResponse = ResponseOf<"/projects/{id}/automation/open-pr", "post">;
type OpenIssueResponse = ResponseOf<"/projects/{id}/automation/open-issue", "post">;
type SecurityFixResponse = ResponseOf<"/projects/{id}/updates/security-fix", "post">;
type BoardPlanResponse = ResponseOf<"/board/plan", "get">;
type BoardPlanItem = BoardPlanResponse["items"][number];

type Lens = "severity" | "effort" | "scope" | "shared" | "risky" | "exposed";
type RiskyPackagesResponse = ResponseOf<"/packages/risky", "get">;
type RiskyPackage = RiskyPackagesResponse["packages"][number];
type SecurityGraphResponse = ResponseOf<"/security-graph", "get">;
type AttackPath = SecurityGraphResponse["attack_paths"][number];
type Effort = "patch" | "minor" | "major" | "none";
type Result = { key: string; ok: boolean; text: string; url?: string; to?: string };

const LENSES: { id: Lens; label: string }[] = [
	{ id: "severity", label: "Severity" },
	{ id: "effort", label: "Upgrade size" },
	{ id: "scope", label: "Where it runs" },
	{ id: "shared", label: "Shared risk" },
	{ id: "risky", label: "Risky packages" },
	{ id: "exposed", label: "Reachable in production" },
];
const LEVELS = ["Unknown", "Low", "Medium", "High", "Critical"] as const;
const LENS_HELP: Record<Lens, string> = {
	severity: "Bigger blocks carry more advisories. Stronger blocks are worse.",
	effort: "The strongest blocks are the smallest upgrades. The faintest have no fix yet.",
	scope: "Strong blocks ship to production. Fainter ones are for development, or not known.",
	shared:
		"Strong blocks appear across multiple repositories. Fixing them removes blast radius fleet-wide.",
	risky: "Packages with active recorded risk signals, shaded by their worst signal severity.",
	exposed: "Attack paths that are reachable in production, ranked by runtime exposure and KEV.",
};
const EFFORT_TONE: Record<Effort, number> = { patch: 4, minor: 3, major: 2, none: 1 };
const EFFORT_LABEL: Record<Effort, string> = {
	patch: "Patch release",
	minor: "Same major version",
	major: "Major version, read the changelog",
	none: "No fix published yet",
};
const SCOPE_LABEL: Record<string, string> = {
	runtime: "Ships to production",
	development: "Used in development only",
};
const PLAN_SIZE = 10;

function planItem(g: BoardPackage): BoardPlanItem | null {
	if (g.vulnerability_ids.length === 0) return null;
	const target = route(g);
	return {
		key: g.key,
		project_id: g.project_id,
		package_name: g.package_name,
		package_version: g.package_version,
		ecosystem: g.ecosystem,
		source_path: g.source_path,
		suggested_version: g.suggested_version ?? "",
		vulnerability_ids: g.vulnerability_ids.slice(0, 200),
		...(target ? { target_route: target } : {}),
	};
}

const advisories = (n: number) => `${n.toLocaleString()} ${n === 1 ? "advisory" : "advisories"}`;

function level(g: BoardPackage): number {
	const value = (g.effective_severity || g.max_severity).toUpperCase();
	if (value === "MODERATE") return 2;
	return Math.max(
		0,
		LEVELS.findIndex((name) => name.toUpperCase() === value),
	);
}

function effort(g: BoardPackage): Effort {
	if (!g.suggested_version || g.fixable_count === 0) return "none";
	const parts = (v: string) => (v.match(/\d+/g) ?? []).map(Number);
	const from = parts(g.package_version);
	const to = parts(g.suggested_version);
	if (from[0] !== to[0]) return "major";
	// Below 1.0 a minor bump may break, so it counts as major.
	if ((from[1] ?? 0) !== (to[1] ?? 0)) return from[0] === 0 ? "major" : "minor";
	return "patch";
}

function pkgIdentity(g: BoardPackage): string {
	return `${g.ecosystem.toLowerCase()}\0${g.package_name.toLowerCase()}`;
}

function tone(g: BoardPackage, lens: Lens, repoCountByPkg: Map<string, number>): number {
	if (lens === "risky" || lens === "exposed") return 1;
	if (lens === "severity") return level(g) || 1;
	if (lens === "effort") return EFFORT_TONE[effort(g)];
	if (lens === "shared") {
		const count = repoCountByPkg.get(pkgIdentity(g)) ?? 1;
		return count >= 3 ? 4 : count === 2 ? 3 : 1;
	}
	return g.exposure === "runtime" ? 4 : g.exposure === "development" ? 1 : 2;
}

/** What the lockfile engine can regenerate. Mirrors RegenCommands in internal/remediation. */
const REGEN_FILES =
	/(^|\/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|go\.(mod|sum|work\.sum)|cargo\.lock|uv\.lock|poetry\.lock|pdm\.lock|pipfile\.lock|gemfile\.lock|composer\.lock|pubspec\.lock|packages\.lock\.json|paket\.lock)$/i;
const REGEN_ECOSYSTEMS = new Set([
	"npm",
	"cargo",
	"golang",
	"go",
	"rubygems",
	"gem",
	"bundler",
	"composer",
	"packagist",
	"nuget",
	"pub",
]);

/**
 * How the plan can carry this fix. Null means the plan cannot: `can_plan_update` alone
 * is a Renovate plan, which is set up per repository on the Updates page.
 */
function route(g: BoardPackage): "pr" | "update" | null {
	if (g.can_try_pr) return "pr";
	const regenerates =
		REGEN_FILES.test(g.source_path) || REGEN_ECOSYSTEMS.has(g.ecosystem.toLowerCase());
	return g.can_plan_update && regenerates ? "update" : null;
}

const fixable = (g: BoardPackage) => effort(g) !== "none";
const sum = (list: BoardPackage[]) => list.reduce((total, g) => total + g.fixable_count, 0);
/** Exploited packages first, then whatever clears the most. */
const byImpact = (a: BoardPackage, b: BoardPackage) =>
	Number(b.kev_exploited) - Number(a.kev_exploited) ||
	b.fixable_count - a.fixable_count ||
	level(b) - level(a);

async function submitFix(g: BoardPackage): Promise<Result> {
	const base = `/projects/${encodeURIComponent(g.project_id)}`;
	const body = {
		package_name: g.package_name,
		ecosystem: g.ecosystem,
		source_path: g.source_path,
		target_version: g.suggested_version,
	};
	const name = `${g.package_name} in ${g.project_name}`;
	try {
		if (route(g) === "pr") {
			const res = await api.post<OpenPRResponse>(`${base}/automation/open-pr`, {
				...body,
				vulnerability_ids: g.vulnerability_ids.slice(0, 200),
			});
			return {
				key: g.key,
				ok: true,
				text: `${res.updated ? "Updated" : "Opened"} pull request #${res.item.external_number} for ${name}.`,
				url: res.item.external_url,
			};
		}
		await api.post<SecurityFixResponse>(`${base}/updates/security-fix`, body);
		return {
			key: g.key,
			ok: true,
			text: `Queued an update for ${name}.`,
			to: `/updates?project=${g.project_id}`,
		};
	} catch (err) {
		return {
			key: g.key,
			ok: false,
			text: `${name}: ${err instanceof APIError ? err.message : "the request failed."}`,
		};
	}
}

function useWidth() {
	const [el, setEl] = useState<HTMLDivElement | null>(null);
	const [width, setWidth] = useState(0);
	useEffect(() => {
		if (!el) return;
		let settle = 0;
		const observer = new ResizeObserver(() => {
			// Follow a resize directly; only zooming and new data animate.
			el.dataset.still = "";
			setWidth(el.clientWidth);
			window.clearTimeout(settle);
			settle = window.setTimeout(() => delete el.dataset.still, 120);
		});
		observer.observe(el);
		return () => {
			window.clearTimeout(settle);
			observer.disconnect();
		};
	}, [el]);
	return [setEl, width] as const;
}

type Placed = Box & { g: BoardPackage };
type Area = { id: string; name: string; count: number; box: Box };

function place(groups: BoardPackage[], focus: string, width: number, height: number) {
	const cells = new Map<string, Placed>();
	const areas: Area[] = [];
	const fill = (list: BoardPackage[], box: Box) => {
		const items = list
			.map((g) => ({ g, weight: g.finding_count }))
			.sort((a, b) => b.weight - a.weight);
		for (const c of squarify(items, box)) cells.set(c.g.key, c);
	};
	const byProject = new Map<string, BoardPackage[]>();
	for (const g of groups) {
		byProject.set(g.project_id, [...(byProject.get(g.project_id) ?? []), g]);
	}
	if (focus) {
		fill(byProject.get(focus) ?? [], { x: -2, y: -2, w: width + 4, h: height + 4 });
		return { cells, areas };
	}
	const projects = [...byProject].map(([id, list]) => {
		const count = list.reduce((total, g) => total + g.finding_count, 0);
		// A floor on the area keeps a nearly clean repository clickable.
		return { id, list, count, weight: Math.max(count, 16) };
	});
	projects.sort((a, b) => b.weight - a.weight);
	for (const p of squarify(projects, { x: -5, y: -5, w: width + 10, h: height + 10 })) {
		const box = { x: p.x + 5, y: p.y + 5, w: p.w - 10, h: p.h - 10 };
		areas.push({ id: p.id, name: p.list[0]!.project_name, count: p.count, box });
		fill(p.list, { x: box.x - 2, y: box.y + 22, w: box.w + 4, h: box.h - 20 });
	}
	return { cells, areas };
}

const ARROWS: Record<string, [number, number]> = {
	ArrowLeft: [-1, 0],
	ArrowRight: [1, 0],
	ArrowUp: [0, -1],
	ArrowDown: [0, 1],
};

function neighbour(cells: Map<string, Placed>, from: Placed, [dx, dy]: [number, number]) {
	let best: Placed | undefined;
	let bestScore = Infinity;
	for (const c of cells.values()) {
		const ax = c.x + c.w / 2 - (from.x + from.w / 2);
		const ay = c.y + c.h / 2 - (from.y + from.h / 2);
		const along = ax * dx + ay * dy;
		if (along <= 1) continue;
		const score = along + Math.abs(ax * dy + ay * dx) * 2;
		if (score < bestScore) {
			bestScore = score;
			best = c;
		}
	}
	return best;
}

/**
 * The board: every vulnerable package as a block sized by its advisories.
 * Coral marks one block, the upgrade to do next: exploited first, then what clears the most. Nothing is sent until the plan is.
 */
export function Board({
	groups,
	total,
	packageTotal,
	exploited,
	canAdmin,
	incomplete,
}: {
	groups: BoardPackage[];
	total: number;
	packageTotal: number;
	exploited: number;
	canAdmin: boolean;
	incomplete?: { files: number; projects: number };
}) {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canPersistPlan = canAdmin && (user?.role === "owner" || user?.role === "admin");
	const [mapRef, width] = useWidth();
	const spotlightRef = useRef<HTMLInputElement>(null);
	const [lens, setLens] = useState<Lens>("severity");
	const [focus, setFocus] = useState("");
	const [selected, setSelected] = useState("");
	const [spotlight, setSpotlight] = useState("");
	const [previewAfter, setPreviewAfter] = useState(false);
	const [hidden, setHidden] = useState<ReadonlySet<number>>(new Set());
	const [plan, setPlan] = useState<string[]>([]);
	const planRef = useRef<string[]>([]);
	const [staleNotice, setStaleNotice] = useState<string | null>(null);
	const [planError, setPlanError] = useState<string | null>(null);
	const seededPlanRef = useRef(false);
	const saveChainRef = useRef<Promise<void>>(Promise.resolve());
	const [sent, setSent] = useState<ReadonlySet<string>>(new Set());
	const [progress, setProgress] = useState<number | null>(null);
	const [results, setResults] = useState<Result[]>([]);

	const planQuery = useQuery({
		queryKey: ["board-plan"],
		queryFn: () => api.get<BoardPlanResponse>("/board/plan"),
		enabled: canPersistPlan,
		staleTime: Infinity,
		refetchOnWindowFocus: false,
		retry: 0,
	});

	useEffect(() => {
		if (plan.length === 0 && previewAfter) setPreviewAfter(false);
	}, [plan.length, previewAfter]);

	useEffect(() => {
		const onGlobalKey = (e: globalThis.KeyboardEvent) => {
			if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
			const target = e.target as HTMLElement | null;
			if (target?.closest("input, textarea, select, [contenteditable='true']")) return;
			e.preventDefault();
			spotlightRef.current?.focus();
			spotlightRef.current?.select();
		};
		window.addEventListener("keydown", onGlobalKey);
		return () => window.removeEventListener("keydown", onGlobalKey);
	}, []);

	const height = width < 560 ? 560 : 500;
	const { cells, areas } = useMemo(
		() => place(groups, focus, width, height),
		[groups, focus, width, height],
	);
	const repoCountByPkg = useMemo(() => {
		const repos = new Map<string, Set<string>>();
		for (const g of groups) {
			const id = pkgIdentity(g);
			const set = repos.get(id) ?? new Set<string>();
			set.add(g.project_id);
			repos.set(id, set);
		}
		return new Map([...repos].map(([id, set]) => [id, set.size]));
	}, [groups]);
	const spotlightQuery = spotlight.trim().toLowerCase();
	const spotlightMatches = useMemo(() => {
		if (!spotlightQuery) return null;
		const matched = new Set<string>();
		for (const g of groups) {
			const hit =
				g.package_name.toLowerCase().includes(spotlightQuery) ||
				g.project_name.toLowerCase().includes(spotlightQuery) ||
				g.ecosystem.toLowerCase().includes(spotlightQuery) ||
				g.vulnerability_ids.some((id) => id.toLowerCase().includes(spotlightQuery));
			if (hit) matched.add(g.key);
		}
		return matched;
	}, [groups, spotlightQuery]);
	const byKey = useMemo(() => new Map(groups.map((g) => [g.key, g])), [groups]);

	useEffect(() => {
		if (!canPersistPlan || !planQuery.data || seededPlanRef.current) return;
		seededPlanRef.current = true;
		const saved = planQuery.data.items;
		const seen = new Set<string>();
		const valid: string[] = [];
		for (const item of saved) {
			if (byKey.has(item.key) && !seen.has(item.key)) {
				valid.push(item.key);
				seen.add(item.key);
			}
		}
		const stale = saved.length - valid.length;
		if (stale > 0) {
			setStaleNotice(
				`${stale} saved plan ${stale === 1 ? "item no longer matches" : "items no longer match"} current findings. ${stale === 1 ? "It" : "They"} will be dropped on the next save.`,
			);
		}
		if (planRef.current.length === 0 && valid.length > 0) {
			planRef.current = valid;
			setPlan(valid);
		}
	}, [canPersistPlan, planQuery.data, byKey]);

	const ranked = useMemo(() => groups.filter(fixable).sort(byImpact), [groups]);
	const handled = (g: BoardPackage) => g.open_pr_url !== "" || sent.has(g.key);
	const open = ranked.filter(
		(g) => !handled(g) && !plan.includes(g.key) && (!focus || g.project_id === focus),
	);
	const plannable = open.filter((g) => route(g) !== null);
	const next = open.find((g) => route(g) !== null || g.can_plan_update);
	const planned = plan.map((key) => byKey.get(key)).filter((g) => g !== undefined);
	const current = byKey.get(selected) ?? next ?? groups[0];
	const inUpdates = ranked.filter(handled);
	const cleared = sum(planned);
	const remainingAfterPlan = Math.max(0, total - cleared);
	const clearedPct = Math.round((cleared / Math.max(total, 1)) * 100);
	const focusName = groups.find((g) => g.project_id === focus)?.project_name;
	const focusTotal = groups
		.filter((g) => !focus || g.project_id === focus)
		.reduce((n, g) => n + g.finding_count, 0);
	const prs = planned.filter((g) => route(g) === "pr").length;
	const busy = progress !== null;

	const zoom = (id: string) => {
		setFocus(id);
		setSelected("");
	};
	const persistPlan = (nextKeys: string[]) => {
		if (!canPersistPlan) return;
		const items = nextKeys
			.map((key) => byKey.get(key))
			.map((g) => (g ? planItem(g) : null))
			.filter((item): item is BoardPlanItem => item !== null);
		setPlanError(null);
		saveChainRef.current = saveChainRef.current
			.then(async () => {
				try {
					if (items.length === 0) {
						await api.delete<BoardPlanResponse>("/board/plan");
					} else {
						await api.put<BoardPlanResponse>("/board/plan", { items });
					}
					setStaleNotice(null);
					void qc.invalidateQueries({ queryKey: ["board-plan"] });
				} catch (err) {
					setPlanError(apiErrorMessage(err, "Could not save your board plan."));
				}
			})
			.catch(() => {});
	};
	const applyPlan = (next: string[]) => {
		const unique = [...new Set(next)];
		planRef.current = unique;
		setPlan(unique);
		persistPlan(unique);
	};
	const add = (keys: string[]) => applyPlan([...planRef.current, ...keys]);
	const drop = (key: string) => applyPlan(planRef.current.filter((k) => k !== key));

	const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
		if (e.key === "Escape" && focus) return zoom("");
		const from = current && cells.get(current.key);
		const step = ARROWS[e.key];
		if (!step || !from) return;
		e.preventDefault();
		const to = neighbour(cells, from, step);
		if (!to) return;
		setSelected(to.g.key);
		e.currentTarget.querySelector<HTMLElement>(`[data-key="${CSS.escape(to.g.key)}"]`)?.focus();
	};

	const send = async () => {
		setResults([]);
		const done: Result[] = [];
		// One at a time: each request talks to the provider and can hit its rate limit.
		for (const [i, g] of planned.entries()) {
			setProgress(i + 1);
			// eslint-disable-next-line no-await-in-loop
			done.push(await submitFix(g));
		}
		const ok = done.filter((r) => r.ok).map((r) => r.key);
		setSent((s) => new Set([...s, ...ok]));
		if (ok.length > 0) {
			applyPlan(planRef.current.filter((key) => !ok.includes(key)));
		}
		setResults(done);
		setProgress(null);
		void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		void qc.invalidateQueries({ queryKey: ["automation-items"] });
		void qc.invalidateQueries({ queryKey: ["update-requests"] });
	};

	const track = async (g: BoardPackage) => {
		setProgress(1);
		try {
			const res = await api.post<OpenIssueResponse>(
				`/projects/${encodeURIComponent(g.project_id)}/automation/open-issue`,
				{
					mode: "package",
					package_name: g.package_name,
					ecosystem: g.ecosystem,
					source_path: g.source_path,
					vulnerability_ids: g.vulnerability_ids.slice(0, 200),
				},
			);
			const text = `${res.updated ? "Updated" : "Opened"} issue #${res.item.external_number} for ${g.package_name}.`;
			setResults([{ key: g.key, ok: true, text, url: res.item.external_url }]);
			void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		} catch (err) {
			const text = err instanceof APIError ? err.message : "Could not open the issue.";
			setResults([{ key: g.key, ok: false, text }]);
		}
		setProgress(null);
	};

	if (lens === "risky") {
		return (
			<section className="bd" aria-label="Board">
				<RiskyPackagesView lens={lens} onLens={setLens} />
			</section>
		);
	}
	if (lens === "exposed") {
		return (
			<section className="bd" aria-label="Board">
				<ExposedPathsView lens={lens} onLens={setLens} />
			</section>
		);
	}

	return (
		<section className="bd" aria-label="Board">
			{incomplete && incomplete.files > 0 && (
				<Notice tone="warn">
					<b>
						{incompleteScanLabel(incomplete.files)} in {incomplete.projects}{" "}
						{incomplete.projects === 1 ? "repository" : "repositories"}.
					</b>{" "}
					These repositories are incomplete, not clean. Fix the lockfiles or set{" "}
					<code>allow_incomplete: true</code> in <code>.parcelot.yml</code>.
				</Notice>
			)}
			<header className="bd-head">
				<h1>
					{previewAfter && planned.length > 0
						? `After plan: ${remainingAfterPlan.toLocaleString()} ${remainingAfterPlan === 1 ? "vulnerability" : "vulnerabilities"} remain (${clearedPct}% cleared).`
						: planned.length > 0
							? `Your plan clears ${clearedPct}% of the problem.`
							: `${(focus ? focusTotal : total).toLocaleString()} known ${(focus ? focusTotal : total) === 1 ? "vulnerability" : "vulnerabilities"}. ${
									next ? `Start with ${next.package_name}.` : "Every available fix is under way."
								}`}
				</h1>
				<p>
					{exploited > 0 && (
						<>
							<Link className="bd-kev" to="/vulnerabilities?kev=true">
								{exploited.toLocaleString()} known to be exploited in the wild.
							</Link>{" "}
						</>
					)}
					{LENS_HELP[lens]}
					{packageTotal > groups.length &&
						` Showing the ${groups.length} heaviest of ${packageTotal.toLocaleString()} packages.`}
				</p>
			</header>

			<div className="bd-grid">
				<div>
					<div className="bd-bar">
						<div className="bd-crumb">
							{focus ? (
								<>
									<button type="button" onClick={() => zoom("")}>
										All repositories
									</button>
									<b>{focusName}</b>
									<Link to={`/projects/${focus}`}>Open project</Link>
								</>
							) : (
								<>
									<b>All repositories</b>
									<span>Click a repository name to zoom in</span>
								</>
							)}
						</div>
						<div className="bd-spotlight-wrap">
							<input
								ref={spotlightRef}
								type="search"
								className="bd-spotlight"
								value={spotlight}
								onChange={(e) => setSpotlight(e.target.value)}
								onKeyDown={(e) => {
									if (e.key === "Escape") {
										e.preventDefault();
										setSpotlight("");
										e.currentTarget.blur();
									}
								}}
								placeholder="Spotlight package or repo (/)"
								aria-label="Spotlight packages on board"
								spellCheck={false}
							/>
							{spotlightMatches && (
								<span className="bd-spotlight-count pn-num" aria-live="polite">
									{spotlightMatches.size} of {groups.length} matching
								</span>
							)}
						</div>
						<div className="bd-lens" role="group" aria-label="Shade the board by">
							{LENSES.map((l) => (
								<button
									key={l.id}
									type="button"
									aria-pressed={lens === l.id}
									onClick={() => setLens(l.id)}
								>
									{l.label}
								</button>
							))}
						</div>
					</div>
					<div
						ref={mapRef}
						className="bd-map"
						style={{ height }}
						role="group"
						aria-label="Map of vulnerable packages. Use the arrow keys to move."
						onKeyDown={onKeyDown}
					>
						{areas.map((a) => (
							<button
								key={a.id}
								type="button"
								className="bd-area"
								title={`Zoom into ${a.name}`}
								style={{ left: a.box.x, top: a.box.y, width: a.box.w }}
								onClick={() => zoom(a.id)}
							>
								{a.box.w < 200 ? a.name.split("/").at(-1) : a.name} <span>{a.count}</span>
							</button>
						))}
						{width > 0 &&
							groups.map((g) => (
								<Cell
									key={g.key}
									g={g}
									box={cells.get(g.key)}
									tone={tone(g, lens, repoCountByPkg)}
									zoomed={focus !== ""}
									next={g === next}
									current={g === current}
									preview={previewAfter && plan.includes(g.key)}
									status={
										plan.includes(g.key)
											? previewAfter
												? "Cleared by plan"
												: "On your plan"
											: handled(g)
												? "In updates"
												: undefined
									}
									dim={
										(lens === "severity" && hidden.has(level(g) || 1)) ||
										(spotlightMatches !== null && !spotlightMatches.has(g.key))
									}
									onPick={() => setSelected(g.key)}
								/>
							))}
					</div>
					<Legend
						groups={groups}
						lens={lens}
						repoCountByPkg={repoCountByPkg}
						hidden={hidden}
						onToggle={(n) =>
							setHidden((h) => {
								const copy = new Set(h);
								if (!copy.delete(n)) copy.add(n);
								return copy;
							})
						}
					/>
				</div>
				{current && (
					<Inspector g={current} sharedRepos={repoCountByPkg.get(pkgIdentity(current)) ?? 1}>
						{handled(current) ? (
							current.open_pr_url ? (
								<a className="btn" href={current.open_pr_url} target="_blank" rel="noreferrer">
									Open pull request #{current.open_pr_number}
								</a>
							) : (
								<Link className="btn" to={`/updates?project=${current.project_id}`}>
									See it in Updates
								</Link>
							)
						) : plan.includes(current.key) ? (
							<Button disabled={busy} onClick={() => drop(current.key)}>
								Take off the plan
							</Button>
						) : (
							fixable(current) &&
							(route(current) !== null ? (
								<Button
									variant="primary"
									className={current === next ? "btn-next" : ""}
									disabled={busy}
									onClick={() => {
										add([current.key]);
										setSelected("");
									}}
								>
									Add to plan
								</Button>
							) : (
								current.can_plan_update && (
									<Link
										className={current === next ? "btn btn-next" : "btn"}
										to={`/updates?project=${current.project_id}`}
									>
										Plan it in Updates
									</Link>
								)
							))
						)}
						<Link
							className="btn"
							to={`/vulnerabilities?project=${current.project_id}&q=${encodeURIComponent(current.package_name)}`}
						>
							Read the advisories
						</Link>
						{canAdmin && current.can_track_issue && !current.open_issue_url && (
							<Button variant="ghost" disabled={busy} onClick={() => void track(current)}>
								Track in an issue
							</Button>
						)}
						{current.open_issue_url && (
							<a
								className="btn btn-ghost"
								href={current.open_issue_url}
								target="_blank"
								rel="noreferrer"
							>
								Open issue #{current.open_issue_number}
							</a>
						)}
					</Inspector>
				)}
			</div>

			<div className="bd-dock">
				<div
					className="bd-meter"
					role="group"
					aria-label={`${cleared} of ${total} advisories cleared by your plan`}
				>
					{inUpdates.map((g) => (
						<i
							key={g.key}
							style={{ flexGrow: g.fixable_count }}
							title={`${g.package_name}, in updates`}
						/>
					))}
					{planned.map((g) => (
						<button
							key={g.key}
							type="button"
							disabled={busy}
							style={{ flexGrow: g.fixable_count }}
							title={`Take ${g.package_name} off the plan`}
							aria-label={`Take ${g.package_name} off the plan`}
							onClick={() => drop(g.key)}
						>
							{g.fixable_count / Math.max(total, 1) > 0.025 && g.package_name}
						</button>
					))}
					<span style={{ flexGrow: Math.max(0, total - cleared - sum(inUpdates)) }} />
				</div>
				<div className="bd-dock-row">
					<p>
						{planned.length > 0 ? (
							<>
								<b>
									{planned.length} {planned.length === 1 ? "upgrade" : "upgrades"} on your plan
								</b>{" "}
								{[
									prs > 0 && `${prs} by pull request`,
									planned.length > prs && `${planned.length - prs} by lockfile update`,
								]
									.filter(Boolean)
									.join(", ")}
							</>
						) : (
							<>
								<b>Your plan is empty</b> Add blocks from the map, or start with the ones that clear
								the most.
							</>
						)}
						{!canPersistPlan && (
							<span className="muted">
								{" "}
								Saving plans requires an admin session; this plan stays local to this visit.
							</span>
						)}
					</p>
					<div className="bd-dock-actions">
						{planned.length > 0 && (
							<>
								<Button
									aria-pressed={previewAfter}
									disabled={busy}
									onClick={() => setPreviewAfter((v) => !v)}
								>
									{previewAfter ? "Exit preview" : "Preview after plan"}
								</Button>
								<Button disabled={busy} onClick={() => applyPlan([])}>
									Clear
								</Button>
							</>
						)}
						{planned.length < PLAN_SIZE && plannable.length > 0 && (
							<Button
								disabled={busy}
								onClick={() =>
									add(plannable.slice(0, PLAN_SIZE - planned.length).map((g) => g.key))
								}
							>
								{planned.length > 0 ? "Fill up to ten" : "Pick the best ten"}
							</Button>
						)}
						{canAdmin ? (
							<Button
								variant="primary"
								disabled={busy || planned.length === 0}
								onClick={() => void send()}
							>
								{busy
									? `Working on ${progress} of ${Math.max(planned.length, 1)}`
									: planned.length > 0
										? `Create ${planned.length} ${planned.length === 1 ? "update" : "updates"}`
										: "Create updates"}
							</Button>
						) : (
							<span className="bd-note">An admin can create the updates.</span>
						)}
					</div>
				</div>
			</div>

			<div aria-live="polite" className="bd-plan-notices">
				{staleNotice && <Notice tone="warn">{staleNotice}</Notice>}
				{planError && <Notice tone="err">{planError}</Notice>}
				{planQuery.isError && (
					<Notice tone="warn">
						{apiErrorMessage(planQuery.error, "Could not load your saved board plan.")}
					</Notice>
				)}
			</div>

			<div aria-live="polite">
				{results.length > 0 && (
					<Notice tone={results.every((r) => r.ok) ? "ok" : "err"}>
						<ul className="bd-results">
							{results.map((r) => (
								<li key={r.key}>
									{r.text}{" "}
									{r.url && (
										<a className="link" href={r.url} target="_blank" rel="noreferrer">
											Open
										</a>
									)}
									{r.to && (
										<Link className="link" to={r.to}>
											Review
										</Link>
									)}
								</li>
							))}
						</ul>
					</Notice>
				)}
			</div>
		</section>
	);
}

function riskTone(severity: string): number {
	switch (severity.toLowerCase()) {
		case "critical":
			return 4;
		case "high":
			return 3;
		case "medium":
			return 2;
		default:
			return 1;
	}
}

function riskWeight(pkg: RiskyPackage): number {
	const severity =
		{ critical: 5, high: 4, medium: 3, low: 2, unknown: 1 }[pkg.max_severity.toLowerCase()] ?? 1;
	return Math.max(1, pkg.signal_count) * severity;
}

function ExposedPathsView({ lens, onLens }: { lens: Lens; onLens: (lens: Lens) => void }) {
	const [mapRef, width] = useWidth();
	const [selected, setSelected] = useState("");
	const graph = useQuery({
		queryKey: ["security-graph-exposed"],
		queryFn: () =>
			api.get<SecurityGraphResponse>(
				"/security-graph?reachable_only=true&production_only=true&limit=200",
			),
	});
	const paths: AttackPath[] = graph.data?.attack_paths ?? [];
	const height = width < 560 ? 480 : 500;
	const cells = useMemo(
		() =>
			squarify(
				paths
					.map((path) => ({ path, weight: Math.max(10, path.risk_score) }))
					.sort((a, b) => b.weight - a.weight),
				{ x: -5, y: -5, w: width + 10, h: height + 10 },
			),
		[paths, width, height],
	);
	const current = paths.find((p) => p.id === selected) ?? paths[0];
	return (
		<>
			<header className="bd-head">
				<h1>
					{paths.length === 0
						? "No reachable production attack paths recorded."
						: `${paths.length.toLocaleString()} reachable production ${paths.length === 1 ? "attack path" : "attack paths"}.`}
				</h1>
				<p>{LENS_HELP.exposed} Select a block to trace repo to runtime workload and owner.</p>
			</header>
			<div className="bd-grid">
				<div>
					<div className="bd-bar">
						<div className="bd-crumb">
							<b>Reachable in production</b>
							<span>Seven-hop exposure chain</span>
						</div>
						<div className="bd-lens" role="group" aria-label="Shade the board by">
							{LENSES.map((item) => (
								<button
									key={item.id}
									type="button"
									aria-pressed={lens === item.id}
									onClick={() => onLens(item.id)}
								>
									{item.label}
								</button>
							))}
						</div>
					</div>
					{graph.isLoading ? (
						<div className="bd-map" style={{ height }}>
							<span className="note">Loading attack paths…</span>
						</div>
					) : graph.isError ? (
						<Notice tone="err">
							{apiErrorMessage(graph.error, "Could not load attack paths.")}
						</Notice>
					) : paths.length === 0 ? (
						<EmptyState
							title="No reachable production attack paths."
							hint="Paths appear once reachable findings link to production deployments or live cluster workloads."
						/>
					) : (
						<div
							ref={mapRef}
							className="bd-map"
							style={{ height }}
							role="group"
							aria-label="Map of reachable production attack paths."
						>
							{width > 0 &&
								cells.map((cell) => {
									const p = cell.path;
									const cw = Math.max(2, cell.w - 4);
									const ch = Math.max(2, cell.h - 4);
									const tiny = cw < 46 || ch < 27;
									const active = current?.id === p.id;
									return (
										<button
											key={p.id}
											type="button"
											className="bd-cell"
											data-key={p.id}
											data-tone={riskTone(p.severity)}
											data-tiny={tiny || undefined}
											aria-pressed={active}
											title={`${p.project_name}: ${p.vulnerability_id} (${p.package_name})`}
											style={{ left: cell.x + 2, top: cell.y + 2, width: cw, height: ch }}
											onClick={() => setSelected(p.id)}
										>
											{!tiny && <b>{p.vulnerability_id}</b>}
											{!tiny && ch > 47 && <span>{p.project_name}</span>}
										</button>
									);
								})}
						</div>
					)}
				</div>
				{current && (
					<aside className="bd-side" aria-live="polite">
						<div>
							<h2>{current.vulnerability_id}</h2>
							<span className="bd-repo mono">{current.project_name}</span>
						</div>
						<div className="bd-count">
							<strong>{current.risk_score}</strong>
							<span>
								risk score · {current.reachability} ({current.reachability_tier})
							</span>
						</div>
						<ul>
							<li>
								<b>Package:</b> {current.package_name}@{current.package_version}
							</li>
							{current.image_ref && (
								<li>
									<b>Image:</b> {current.image_ref}
									{current.attestation_status ? ` (${current.attestation_status})` : ""}
								</li>
							)}
							{current.deployment_name && (
								<li>
									<b>Deployment:</b> {current.deployment_name} ({current.deployment_env})
								</li>
							)}
							{current.runtime_workload && (
								<li>
									<b>Runtime:</b> {current.runtime_namespace}/{current.runtime_workload}
								</li>
							)}
							{current.owner && (
								<li>
									<b>Owner:</b> {current.owner}
								</li>
							)}
						</ul>
						<div className="bd-side-actions">
							{current.evidence_links.project && (
								<Link className="btn" to={current.evidence_links.project}>
									Project
								</Link>
							)}
							{current.evidence_links.scan && (
								<Link className="btn" to={current.evidence_links.scan}>
									Scan
								</Link>
							)}
						</div>
					</aside>
				)}
			</div>
		</>
	);
}

function RiskyPackagesView({ lens, onLens }: { lens: Lens; onLens: (lens: Lens) => void }) {
	const [mapRef, width] = useWidth();
	const [spotlight, setSpotlight] = useState("");
	const [selected, setSelected] = useState("");
	const risky = useQuery({
		queryKey: ["packages-risky"],
		queryFn: () => api.get<RiskyPackagesResponse>("/packages/risky?limit=200"),
	});
	const all = risky.data?.packages ?? [];
	const summary = risky.data?.summary;
	const q = spotlight.trim().toLowerCase();
	const packages = useMemo(() => {
		if (!q) return all;
		return all.filter((pkg) =>
			`${pkg.subject_key} ${pkg.namespace} ${pkg.name} ${pkg.version} ${pkg.signals.map((s) => `${s.signal_id} ${s.title}`).join(" ")}`
				.toLowerCase()
				.includes(q),
		);
	}, [all, q]);
	const height = width < 560 ? 480 : 500;
	const cells = useMemo(
		() =>
			squarify(
				packages
					.map((pkg) => ({ pkg, weight: riskWeight(pkg) }))
					.sort((a, b) => b.weight - a.weight),
				{ x: -5, y: -5, w: width + 10, h: height + 10 },
			),
		[packages, width, height],
	);
	const current = packages.find((pkg) => pkg.subject_key === selected) ?? packages[0];
	const headerTitle = summary
		? summary.total === 0
			? "No packages carry active risk signals."
			: `${summary.total.toLocaleString()} ${summary.total === 1 ? "package carries" : "packages carry"} active risk signals: ${summary.critical} critical, ${summary.high} high, ${summary.medium} medium.`
		: "Risky packages from recorded risk signals.";
	return (
		<>
			<header className="bd-head">
				<h1>{headerTitle}</h1>
				<p>
					{LENS_HELP.risky} Active signals only; expired signals are excluded. Each block opens its
					package risk page with versions, repositories and evidence.
				</p>
			</header>
			<div className="bd-grid">
				<div>
					<div className="bd-bar">
						<div className="bd-crumb">
							<b>Risky packages</b>
							<span>Click a block to inspect its signals</span>
						</div>
						<div className="bd-spotlight-wrap">
							<input
								type="search"
								className="bd-spotlight"
								value={spotlight}
								onChange={(event) => setSpotlight(event.target.value)}
								placeholder="Spotlight risky package"
								aria-label="Spotlight risky packages"
								spellCheck={false}
							/>
							{spotlight.trim() && (
								<span className="bd-spotlight-count pn-num" aria-live="polite">
									{packages.length} of {all.length} matching
								</span>
							)}
						</div>
						<div className="bd-lens" role="group" aria-label="Shade the board by">
							{LENSES.map((item) => (
								<button
									key={item.id}
									type="button"
									aria-pressed={lens === item.id}
									onClick={() => onLens(item.id)}
								>
									{item.label}
								</button>
							))}
						</div>
					</div>
					{risky.isLoading ? (
						<div className="bd-map" style={{ height }}>
							<span className="note">Loading risky packages…</span>
						</div>
					) : risky.isError ? (
						<Notice tone="err">
							{apiErrorMessage(risky.error, "Could not load risky packages.")}{" "}
							<Button size="sm" onClick={() => void risky.refetch()}>
								Retry
							</Button>
						</Notice>
					) : packages.length === 0 ? (
						<EmptyState
							title={
								all.length === 0
									? "No risky packages yet."
									: "No risky packages match this spotlight."
							}
							hint={
								all.length === 0
									? "Recorded package risk signals from advisory matches, malicious feeds, archive analysis and shield evaluations appear here."
									: "Clear the spotlight to see every package with active risk signals."
							}
						/>
					) : (
						<div
							ref={mapRef}
							className="bd-map"
							style={{ height }}
							role="group"
							aria-label="Map of risky packages. Use Tab to move between blocks."
						>
							{width > 0 &&
								cells.map((cell) => {
									const pkg = cell.pkg;
									const cw = Math.max(2, cell.w - 4);
									const ch = Math.max(2, cell.h - 4);
									const tiny = cw < 46 || ch < 27;
									const active = current?.subject_key === pkg.subject_key;
									return (
										<button
											key={pkg.subject_key}
											type="button"
											className="bd-cell"
											data-key={pkg.subject_key}
											data-tone={riskTone(pkg.max_severity)}
											data-tiny={tiny || undefined}
											aria-pressed={active}
											title={`${pkg.name || pkg.subject_key}: ${pkg.signal_count} ${pkg.signal_count === 1 ? "signal" : "signals"}, worst ${pkg.max_severity}`}
											style={{ left: cell.x + 2, top: cell.y + 2, width: cw, height: ch }}
											onClick={() => setSelected(pkg.subject_key)}
										>
											{!tiny && <b>{pkg.name || pkg.subject_key}</b>}
											{!tiny && ch > 47 && (
												<span>
													{pkg.signal_count} {pkg.signal_count === 1 ? "signal" : "signals"}
												</span>
											)}
										</button>
									);
								})}
						</div>
					)}
					<div className="bd-key">
						{[
							[4, "Critical", summary?.critical ?? 0],
							[3, "High", summary?.high ?? 0],
							[2, "Medium", summary?.medium ?? 0],
							[1, "Low or unknown", (summary?.low ?? 0) + (summary?.unknown ?? 0)],
						].map(([shade, label, count]) => (
							<span key={String(label)}>
								<i data-tone={shade} />
								{label} <span>{count}</span>
							</span>
						))}
					</div>
				</div>
				{current && (
					<aside className="bd-side" aria-live="polite">
						<div>
							<h2>{current.name || current.subject_key}</h2>
							<span className="bd-repo mono">
								{current.ecosystem}
								{current.version ? `@${current.version}` : ""}
							</span>
						</div>
						<div className="bd-count">
							<strong>{current.signal_count}</strong>
							<span>
								{current.signal_count === 1 ? "active signal" : "active signals"} ·{" "}
								{current.evidence_count} evidence {current.evidence_count === 1 ? "link" : "links"}
							</span>
						</div>
						<ul>
							{current.signals.map((signal) => (
								<li key={`${signal.signal_id}:${signal.signal_version}`}>
									<Severity value={signal.severity} /> <b>{signal.title || signal.signal_id}</b>{" "}
									<span className="muted">
										confidence {signal.confidence} · {signal.evidence_count} evidence
									</span>
								</li>
							))}
						</ul>
						<div className="bd-side-actions">
							<Link
								className="btn"
								to={`/packages/risk?subject_key=${encodeURIComponent(current.subject_key)}`}
							>
								Open risk page
							</Link>
							<Link
								className="btn"
								to={`/shield?subject=${encodeURIComponent(current.subject_key)}`}
							>
								Shield decisions
							</Link>
						</div>
					</aside>
				)}
			</div>
		</>
	);
}

function Cell({
	g,
	box,
	tone: shade,
	zoomed,
	next,
	current,
	preview,
	status,
	dim,
	onPick,
}: {
	g: BoardPackage;
	box?: Placed;
	tone: number;
	zoomed: boolean;
	next: boolean;
	current: boolean;
	preview: boolean;
	status?: string;
	dim: boolean;
	onPick: () => void;
}) {
	const w = Math.max(2, (box?.w ?? 4) - 4);
	const h = Math.max(2, (box?.h ?? 4) - 4);
	const tiny = w < 46 || h < 27;
	const large = w > 130 && h > 84 && (next || zoomed);
	const label = `${g.package_name} ${compactVersion(g.package_version)}, ${advisories(g.finding_count)}`;
	return (
		<button
			type="button"
			className="bd-cell"
			data-key={g.key}
			data-tone={shade}
			data-next={next || undefined}
			data-large={large || undefined}
			data-tiny={tiny || undefined}
			data-planned={status !== undefined || undefined}
			data-planned-preview={preview ? "true" : undefined}
			data-dim={dim || undefined}
			data-out={!box || undefined}
			aria-pressed={current}
			tabIndex={current && box ? 0 : -1}
			title={label}
			// Without a box the block keeps its last place and fades out there.
			style={box && { left: box.x + 2, top: box.y + 2, width: w, height: h }}
			onClick={onPick}
		>
			{!tiny && <b>{g.package_name}</b>}
			{!tiny && h > 47 && (
				<span>{status ?? (large ? advisories(g.finding_count) : g.finding_count)}</span>
			)}
		</button>
	);
}

function Legend({
	groups,
	lens,
	repoCountByPkg,
	hidden,
	onToggle,
}: {
	groups: BoardPackage[];
	lens: Lens;
	repoCountByPkg: Map<string, number>;
	hidden: ReadonlySet<number>;
	onToggle: (level: number) => void;
}) {
	if (lens === "severity") {
		const counts = [
			0,
			groups.reduce((n, g) => n + g.low + g.unknown, 0),
			groups.reduce((n, g) => n + g.medium, 0),
			groups.reduce((n, g) => n + g.high, 0),
			groups.reduce((n, g) => n + g.critical, 0),
		];
		const hasUnknown = groups.some((g) => g.unknown > 0);
		return (
			<div className="bd-key" role="group" aria-label="Severity filter">
				{[4, 3, 2, 1].map((n) => (
					<button key={n} type="button" aria-pressed={!hidden.has(n)} onClick={() => onToggle(n)}>
						<i data-tone={n} />
						{n === 1 && hasUnknown ? "Low or unrated" : LEVELS[n]} <span>{counts[n]}</span>
					</button>
				))}
			</div>
		);
	}
	const entries: [tone: number, label: string][] =
		lens === "effort"
			? [
					[4, "Patch"],
					[3, "Minor"],
					[2, "Major"],
					[1, "No fix yet"],
				]
			: lens === "shared"
				? [
						[4, "3+ repos"],
						[3, "2 repos"],
						[1, "1 repo"],
					]
				: [
						[4, "Ships to production"],
						[2, "Not known"],
						[1, "Development only"],
					];
	return (
		<div className="bd-key">
			{entries.map(([n, label]) => (
				<span key={n}>
					<i data-tone={n} />
					{label} <span>{groups.filter((g) => tone(g, lens, repoCountByPkg) === n).length}</span>
				</span>
			))}
		</div>
	);
}

function Inspector({
	g,
	sharedRepos,
	children,
}: {
	g: BoardPackage;
	sharedRepos: number;
	children: ReactNode;
}) {
	const parts = [
		{ n: g.critical, name: "critical", tone: 4 },
		{ n: g.high, name: "high", tone: 3 },
		{ n: g.medium, name: "medium", tone: 2 },
		{ n: g.low, name: "low", tone: 1 },
		{ n: g.unknown, name: "unrated", tone: 1 },
	].filter((p) => p.n > 0);
	const size = effort(g);
	return (
		<aside className="bd-side" aria-live="polite">
			<div>
				<h2>{g.package_name}</h2>
				<Link className="bd-repo" to={`/projects/${g.project_id}`}>
					{g.project_name}
				</Link>
			</div>
			<div className="bd-move">
				<div>
					<span>Now</span>
					<b title={g.package_version}>{compactVersion(g.package_version)}</b>
				</div>
				<div>
					<span>{size === "none" ? "Fix" : "Move to"}</span>
					<b title={g.suggested_version}>
						{size === "none" ? "Not yet" : compactVersion(g.suggested_version)}
					</b>
				</div>
			</div>
			{size !== "none" && g.suggested_version && (
				<ConfidenceFacts
					ecosystem={g.ecosystem}
					packageName={g.package_name}
					fromVersion={g.package_version}
					toVersion={g.suggested_version}
					excludeProjectID={g.project_id}
				/>
			)}
			<div>
				<div className="bd-count">
					<strong>{size === "none" ? g.finding_count : g.fixable_count}</strong>
					<span>
						{size === "none" ? "with no fix yet" : `of ${advisories(g.finding_count)} cleared`}
					</span>
				</div>
				<div className="bd-split" aria-hidden="true">
					{parts.map((p) => (
						<i key={p.name} data-tone={p.tone} style={{ flexGrow: p.n }} />
					))}
				</div>
				<ul>
					<li>{parts.map((p) => `${p.n} ${p.name}`).join(", ")}</li>
					{g.kev_exploited && <li className="bd-kev">Known to be exploited in the wild</li>}
					{sharedRepos >= 2 && <li>Shared across {sharedRepos} repositories</li>}
					<li>{EFFORT_LABEL[size]}</li>
					<li>{SCOPE_LABEL[g.exposure] ?? "Where it runs is not known"}</li>
					{size !== "none" && route(g) === null && (
						<li>{g.can_plan_update ? "Needs a Renovate plan" : g.pr_blocker || "To do by hand"}</li>
					)}
				</ul>
			</div>
			<div className="bd-side-actions">{children}</div>
		</aside>
	);
}

/** The board with nothing on it: before the first scan, when all clear, or when scans are incomplete. */
export function BoardEmpty({
	title,
	hint,
	action,
	incomplete,
}: {
	title: string;
	hint: string;
	action: ReactNode;
	incomplete?: { files: number; projects: number };
}) {
	return (
		<section className="bd-empty" data-knight-field aria-label="Board">
			<div>
				<h1>{title}</h1>
				<p>{hint}</p>
				{incomplete && incomplete.files > 0 && (
					<p className="errtext">
						<b>
							{incompleteScanLabel(incomplete.files)} in {incomplete.projects}{" "}
							{incomplete.projects === 1 ? "repository" : "repositories"}.
						</b>{" "}
						These repositories are incomplete, not clean.
					</p>
				)}
				{action}
			</div>
			<Knight size={240} calm />
		</section>
	);
}
