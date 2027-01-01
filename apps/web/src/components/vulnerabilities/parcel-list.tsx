import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "../ui";
import { ReachabilityBadge, Severity } from "../findings";
import { compactVersion } from "../../lib/format";
import type { PackageGroup } from "./package-drawer";
import { sevLevel } from "../parcel";
import { InlineFindingActions } from "./inline-actions";

function byImpact(a: PackageGroup, b: PackageGroup) {
	return (
		Number(b.kev_exploited) - Number(a.kev_exploited) ||
		b.fixable_count - a.fixable_count ||
		sevLevel(b.effective_severity || b.max_severity) -
			sevLevel(a.effective_severity || a.max_severity)
	);
}

/** The "By package" list, laid out as parcel rows (prototype vlist/vrow). */
export function GroupedParcelList({
	groups,
	canAdmin,
	selectedGroups,
	selectableOnPage,
	allPageSelected,
	mutationBusy,
	activeActionKey,
	focusedRow,
	onToggleGroup,
	onTogglePage,
	onInspect,
	onOpenPR,
}: {
	groups: PackageGroup[];
	canAdmin: boolean;
	selectedGroups: Record<string, PackageGroup>;
	selectableOnPage: PackageGroup[];
	allPageSelected: boolean;
	somePageSelected: boolean;
	mutationBusy: boolean;
	activeActionKey: string | null;
	focusedRow: number;
	onToggleGroup: (g: PackageGroup, checked: boolean) => void;
	onTogglePage: (checked: boolean) => void;
	onInspect: (g: PackageGroup) => void;
	onOpenPR: (g: PackageGroup) => void;
	onOpenIssue: (g: PackageGroup) => void;
}) {
	const hotKey = useMemo(() => [...groups].sort(byImpact)[0]?.key, [groups]);
	return (
		<div className="pn-list" data-testid="grouped-findings-table">
			<div className="pn-row pn-hd pn-cols-v">
				<span>
					{canAdmin ? (
						<label style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
							<input
								type="checkbox"
								aria-label="Select all patchable packages on this page"
								checked={allPageSelected}
								disabled={selectableOnPage.length === 0}
								onChange={(e) => onTogglePage(e.target.checked)}
							/>
							Package
						</label>
					) : (
						"Package"
					)}
				</span>
				<span>Version</span>
				<span>Worst</span>
				<span>Advisories</span>
				<span />
			</div>
			{groups.map((g, index) => {
				const hot = g.key === hotKey;
				const prBusy = activeActionKey === `pr:${g.key}`;
				return (
					<div
						key={g.key}
						className={`pn-row pn-hover pn-cols-v${hot ? " pn-hot" : ""}`}
						style={focusedRow === index ? { boxShadow: "inset 3px 0 0 var(--text)" } : undefined}
					>
						<span style={{ minWidth: 0 }}>
							<span style={{ display: "flex", alignItems: "center", gap: 8 }}>
								{canAdmin && (
									<input
										type="checkbox"
										aria-label={`Select ${g.package_name} in ${g.project_name}`}
										checked={Boolean(selectedGroups[g.key])}
										disabled={!g.can_try_pr}
										title={
											!g.can_try_pr
												? g.pr_blocker || "No fixed version reported for grouped PR patching"
												: "Include in grouped PR"
										}
										onChange={(e) => onToggleGroup(g, e.target.checked)}
									/>
								)}
								<button
									type="button"
									className="pn-link"
									style={{ background: "none", border: 0, padding: 0, textAlign: "left" }}
									data-testid={`inspect-pkg-${g.package_name}`}
									onClick={() => onInspect(g)}
								>
									<b>{g.package_name}</b>
								</button>
								{g.kev_exploited && (
									<span
										style={{
											fontSize: 11.5,
											fontWeight: 700,
											padding: "1px 5px",
											borderRadius: 2,
											background: hot ? "#1c1e22" : "var(--coral)",
											color: hot ? "#edeef0" : "var(--on-coral)",
										}}
									>
										exploited
									</span>
								)}
							</span>
							<small>
								<Link className="pn-link" to={`/projects/${g.project_id}`}>
									{g.project_name}
								</Link>
								{" · "}
								{g.ecosystem}
								{" · "}
								<span className="pn-mono" title={g.source_path}>
									{g.source_path}
								</span>
							</small>
							{g.reachability && g.reachability !== "unknown" && (
								<ReachabilityBadge
									value={g.reachability}
									tier={g.reachability_tier}
									source={g.reachability_source}
								/>
							)}
						</span>
						<span className="pn-ver">
							<em>{compactVersion(g.package_version)} to</em>{" "}
							{g.suggested_version ? compactVersion(g.suggested_version) : "no fix yet"}
						</span>
						<Severity
							value={g.effective_severity || g.max_severity}
							baseSeverity={g.max_severity}
						/>
						<span className="pn-num">
							<b style={{ fontSize: 15 }}>{g.finding_count}</b>
							<span className="pn-muted" style={{ fontSize: 12.5 }}>
								{" "}
								advisories
							</span>
						</span>
						<span className="pn-right" style={{ display: "grid", gap: 3, justifyItems: "end" }}>
							{canAdmin && g.suggested_version && g.can_try_pr ? (
								<Button
									size="sm"
									variant="accent"
									disabled={mutationBusy}
									onClick={() => onOpenPR(g)}
								>
									{prBusy ? "Opening…" : g.open_pr_url ? "Update PR" : "Fix PR"}
								</Button>
							) : canAdmin && g.can_plan_update ? (
								<Link className="pn-link" to={`/updates?project=${g.project_id}`}>
									Plan update
								</Link>
							) : null}
							{g.open_pr_url ? (
								<a className="pn-link" href={g.open_pr_url} target="_blank" rel="noreferrer">
									PR #{g.open_pr_number}
								</a>
							) : g.open_issue_url ? (
								<a className="pn-link" href={g.open_issue_url} target="_blank" rel="noreferrer">
									Issue #{g.open_issue_number}
								</a>
							) : null}
							<button
								type="button"
								className="pn-link"
								style={{ background: "none", border: 0, padding: 0, fontSize: 12.5 }}
								onClick={() => onInspect(g)}
							>
								Inspect
							</button>
							{!g.suggested_version && (
								<span className="pn-muted" style={{ fontSize: 12.5 }}>
									No fix yet
								</span>
							)}
						</span>
					</div>
				);
			})}
		</div>
	);
}

/** "One at a time": a card deck over the filtered packages (prototype triage). */
const DECK_STORAGE_KEY = "parcelot-triage-deck-v1";

type DeckState = {
	skipped: string[];
	decided: number;
	pos: number;
};

function emptyDeck(): DeckState {
	return { skipped: [], decided: 0, pos: 0 };
}

function readDeckState(): DeckState {
	try {
		const raw = localStorage.getItem(DECK_STORAGE_KEY);
		if (!raw) return emptyDeck();
		const parsed: unknown = JSON.parse(raw);
		if (!parsed || typeof parsed !== "object") return emptyDeck();
		const record = parsed as { skipped?: unknown; decided?: unknown; pos?: unknown };
		const skipped = Array.isArray(record.skipped)
			? [...new Set(record.skipped.filter((value): value is string => typeof value === "string"))]
			: [];
		const decided =
			typeof record.decided === "number" && Number.isFinite(record.decided) && record.decided >= 0
				? Math.floor(record.decided)
				: 0;
		const pos =
			typeof record.pos === "number" && Number.isFinite(record.pos) && record.pos >= 0
				? Math.floor(record.pos)
				: 0;
		return { skipped, decided, pos };
	} catch {
		return emptyDeck();
	}
}

function writeDeckState(state: DeckState) {
	try {
		if (state.skipped.length === 0 && state.decided === 0 && state.pos === 0) {
			localStorage.removeItem(DECK_STORAGE_KEY);
		} else {
			localStorage.setItem(DECK_STORAGE_KEY, JSON.stringify(state));
		}
	} catch {
		// Storage unavailable: the deck still works for this visit.
	}
}

function clearDeckState() {
	try {
		localStorage.removeItem(DECK_STORAGE_KEY);
	} catch {
		// Storage unavailable.
	}
}

export function TriageDeck({
	groups,
	canAdmin,
	onInspect,
	onOpenPR,
	onChanged,
}: {
	groups: PackageGroup[];
	canAdmin: boolean;
	onInspect: (g: PackageGroup) => void;
	onOpenPR: (g: PackageGroup) => void;
	onChanged: () => void;
}) {
	const queue = useMemo(
		() => groups.filter((g) => g.suggested_version && !g.open_pr_url).sort(byImpact),
		[groups],
	);
	const [deck, setDeck] = useState<DeckState>(readDeckState);
	const skipStack = deck.skipped;
	const decidedCount = deck.decided;
	const pos = deck.pos;
	const skippedSet = useMemo(() => new Set(skipStack), [skipStack]);
	const open = queue.filter((g) => !skippedSet.has(g.key));
	const current = open[pos % Math.max(open.length, 1)];

	useEffect(() => {
		writeDeckState(deck);
	}, [deck]);

	useEffect(() => {
		if (groups.length === 0) return;
		const queueKeys = new Set(queue.map((g) => g.key));
		setDeck((prev) => {
			const filtered = prev.skipped.filter(
				(key, index) => queueKeys.has(key) && prev.skipped.indexOf(key) === index,
			);
			const openCount = Math.max(1, queue.length - filtered.length);
			const clampedPos = Math.min(prev.pos, openCount - 1);
			if (filtered.length === prev.skipped.length && clampedPos === prev.pos) return prev;
			return { ...prev, skipped: filtered, pos: Math.max(0, clampedPos) };
		});
	}, [groups.length, queue]);

	const skip = (g: PackageGroup) => {
		setDeck((prev) =>
			prev.skipped.includes(g.key) ? prev : { ...prev, skipped: [...prev.skipped, g.key] },
		);
	};
	const undoSkip = () => {
		setDeck((prev) => {
			if (prev.skipped.length === 0) return prev;
			const restoredKey = prev.skipped[prev.skipped.length - 1]!;
			const nextStack = prev.skipped.slice(0, -1);
			const nextSkipped = new Set(nextStack);
			const nextOpen = queue.filter((g) => !nextSkipped.has(g.key));
			const idx = nextOpen.findIndex((g) => g.key === restoredKey);
			return { ...prev, skipped: nextStack, pos: idx >= 0 ? idx : 0 };
		});
	};
	const next = () => setDeck((prev) => ({ ...prev, pos: prev.pos + 1 }));
	const bumpDecided = () => setDeck((prev) => ({ ...prev, decided: prev.decided + 1 }));
	const resetDeck = () => {
		clearDeckState();
		setDeck(emptyDeck());
	};

	const totalDeck = Math.max(1, queue.length);
	const decidedPct = (Math.min(decidedCount, totalDeck) / totalDeck) * 100;
	const skippedPct = (skipStack.length / totalDeck) * 100;

	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.metaKey || e.ctrlKey || e.altKey) return;
			const target = e.target as HTMLElement | null;
			if (target?.closest("input, textarea, select, [contenteditable='true']")) return;
			if (document.querySelector('[role="dialog"], .drawer-layer, .cmdk-backdrop')) return;
			const key = e.key.toLowerCase();
			if (key === "z" && skipStack.length > 0) {
				e.preventDefault();
				undoSkip();
				return;
			}
			if (!current) return;
			if (key === "s") {
				e.preventDefault();
				skip(current);
			} else if (key === "i" || key === "a" || key === "enter") {
				e.preventDefault();
				onInspect(current);
			} else if (key === "r" && canAdmin) {
				e.preventDefault();
				onOpenPR(current);
				bumpDecided();
				next();
			}
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [current, canAdmin, onInspect, onOpenPR, skipStack.length, queue]);

	const progressBar = (
		<div className="triage-progress" data-testid="triage-progress">
			<div className="triage-progress-meta">
				<span className="pn-num">
					<b>{decidedCount}</b> decided
				</span>
				<span className="pn-num">
					<b>{skipStack.length}</b> skipped
				</span>
				<span className="pn-num">
					<b>{open.length}</b> remaining
				</span>
				<Button size="sm" variant="ghost" disabled={skipStack.length === 0} onClick={undoSkip}>
					<kbd>Z</kbd> Undo skip
				</Button>
			</div>
			<div className="triage-progress-bar" aria-hidden="true">
				{decidedCount > 0 && (
					<span className="triage-seg-decided" style={{ width: `${decidedPct}%` }} />
				)}
				{skipStack.length > 0 && (
					<span className="triage-seg-skipped" style={{ width: `${skippedPct}%` }} />
				)}
			</div>
		</div>
	);

	if (!current) {
		return (
			<div className="stack-sm">
				{progressBar}
				<div className="pn-parcel">
					<div className="pn-empty">
						<h2>Nothing left in the deck</h2>
						<p>Every package with a fix has been reviewed or skipped for now.</p>
						<div className="row-actions" style={{ marginTop: 12 }}>
							{skipStack.length > 0 && (
								<Button size="sm" onClick={undoSkip}>
									<kbd>Z</kbd> Undo last skip
								</Button>
							)}
							<Button size="sm" variant="ghost" onClick={resetDeck}>
								Start the deck over
							</Button>
						</div>
					</div>
				</div>
			</div>
		);
	}

	const version = compactVersion(current.package_version);
	const target = compactVersion(current.suggested_version);
	return (
		<div className="stack-sm">
			{progressBar}
			<div className="pn-tric">
				<div className="pn-deck">
					<i />
					<i />
					<div className="pn-card" role="group" aria-label="Package to decide">
						<div className="pn-card-top">
							<span className="pn-muted pn-mono">
								{current.project_name} · {current.ecosystem}
							</span>
							<h2>{current.package_name}</h2>
							<div className="pn-ver">
								<em>{version} to</em> {target}
							</div>
							<p style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
								<Severity
									value={current.effective_severity || current.max_severity}
									baseSeverity={current.max_severity}
								/>
								<span>
									{current.fixable_count} of {current.finding_count} advisories cleared
								</span>
								{current.kev_exploited && <span>Known to be exploited in the wild</span>}
							</p>
						</div>
						<div className="pn-card-bottom">
							<p className="pn-muted">
								{open.length} {open.length === 1 ? "package" : "packages"} left in this deck.
								{current.reachability && current.reachability !== "unknown"
									? ` Reachability: ${current.reachability} (${current.reachability_tier}).`
									: ""}
							</p>
							<div
								className="pn-keyhint"
								style={{
									gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))",
									display: "grid",
									gap: 6,
								}}
							>
								<Button onClick={() => onInspect(current)}>
									<kbd>A</kbd> Inspect
								</Button>
								{canAdmin && current.can_try_pr && (
									<Button
										variant="primary"
										onClick={() => {
											onOpenPR(current);
											bumpDecided();
											next();
										}}
									>
										<kbd>R</kbd> Fix PR
									</Button>
								)}
								<Button
									onClick={() => {
										skip(current);
										next();
									}}
								>
									<kbd>S</kbd> Skip
								</Button>
							</div>
							<div className="triage-inline-actions">
								<InlineFindingActions
									key={current.key}
									projectId={current.project_id}
									packageName={current.package_name}
									items={current.vulnerability_ids.map((vulnerabilityId) => ({
										vulnerability_id: vulnerabilityId,
										package_purl: current.package_purl,
										source_path: current.source_path,
									}))}
									canAdmin={canAdmin}
									onChanged={onChanged}
								/>
							</div>
						</div>
					</div>
				</div>
				<aside className="pn-parcel" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
					<h2>How this deck works</h2>
					<p className="pn-muted">
						One package at a time, ordered by what clears the most and what is exploited first.
					</p>
					<dl className="pn-dl" style={{ marginTop: 8 }}>
						<div>
							<dt>Missing a fix</dt>
							<dd>{groups.filter((g) => !g.suggested_version).length.toLocaleString()}</dd>
						</div>
						<div>
							<dt>Waiting on a PR</dt>
							<dd>{groups.filter((g) => g.open_pr_url).length.toLocaleString()}</dd>
						</div>
						<div>
							<dt>Skipped this visit</dt>
							<dd>{skipStack.length.toLocaleString()}</dd>
						</div>
					</dl>
					<Button size="sm" variant="ghost" className="pn-push" onClick={resetDeck}>
						Start the deck over
					</Button>
				</aside>
			</div>
		</div>
	);
}
