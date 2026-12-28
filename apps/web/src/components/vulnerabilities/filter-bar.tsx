import { Select } from "../controls";
import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, SlidersHorizontal, X } from "lucide-react";
import { Button, Input } from "../ui";
import { ecosystemLabel } from "../telemetry";
import { SeverityPills, TRIAGE_PRESETS } from "./package-drawer";

export interface FilterSummary {
	total: number;
	critical: number;
	high: number;
	medium: number;
	low: number;
	unknown: number;
	fixable: number;
	kev: number;
	unassessed: number;
	exposure_runtime: number;
	exposure_development: number;
	exposure_unknown: number;
	reachability_reachable: number;
	reachability_imported: number;
	reachability_unreachable: number;
	reachability_unknown: number;
	environment_production: number;
	environment_staging: number;
	environment_development: number;
	environment_unknown: number;
}

export interface FilterBarProps {
	searchInput: string;
	onSearchInput: (value: string) => void;
	severityFilter: string;
	severityCount: (key: string) => number | undefined;
	onSeveritySelect: (key: string) => void;
	ecosystemFilter: string;
	exposureFilter: string;
	reachabilityFilter: string;
	environmentFilter: string;
	selectedProjectId: string;
	sourceFilter: string;
	hasPRFilter: string;
	sortBy: string;
	fixableOnly: boolean;
	kevOnly: boolean;
	unassessedOnly: boolean;
	ecoItems: { ecosystem: string; count: number }[];
	projects: { id: string; repo_full_name: string }[];
	intelSources: { key: string; name: string; matched_findings: number }[];
	sortOptions: { value: string; label: string }[];
	activeSummary: FilterSummary | undefined;
	activePreset: string | null;
	showKeysHelp: boolean;
	onToggleKeysHelp: () => void;
	onPatch: (patch: Record<string, string | null>) => void;
	onApplyPreset: (patch: Record<string, string | null>) => void;
	onResetAll: () => void;
}

const EXPOSURE_OPTIONS = [
	{ value: "runtime", label: "Runtime", count: "exposure_runtime" as const },
	{ value: "development", label: "Dev, test & build only", count: "exposure_development" as const },
	{ value: "unknown", label: "Scope unknown", count: "exposure_unknown" as const },
];

const REACHABILITY_OPTIONS = [
	{ value: "reachable", label: "Reachable", count: "reachability_reachable" as const },
	{ value: "imported", label: "Imported", count: "reachability_imported" as const },
	{ value: "unreachable", label: "Unreachable", count: "reachability_unreachable" as const },
	{ value: "unknown", label: "Unknown", count: "reachability_unknown" as const },
];

const ENVIRONMENT_OPTIONS = [
	{ value: "production", label: "Production", count: "environment_production" as const },
	{ value: "staging", label: "Staging", count: "environment_staging" as const },
	{ value: "development", label: "Development", count: "environment_development" as const },
	{ value: "unknown", label: "No known deployment", count: "environment_unknown" as const },
];

function MenuSelect({
	label,
	value,
	onChange,
	options,
	title,
}: {
	label: string;
	value: string;
	onChange: (value: string) => void;
	options: { value: string; label: string }[];
	title?: string;
}) {
	return (
		<label className="filter-menu-field">
			<span className="filter-menu-label">{label}</span>
			<Select
				className="input"
				aria-label={label}
				title={title}
				value={value}
				onChange={(e) => onChange(e.target.value)}
			>
				{options.map((o) => (
					<option key={o.value} value={o.value}>
						{o.label}
					</option>
				))}
			</Select>
		</label>
	);
}

export function FilterBar({
	searchInput,
	onSearchInput,
	severityFilter,
	severityCount,
	onSeveritySelect,
	ecosystemFilter,
	exposureFilter,
	reachabilityFilter,
	environmentFilter,
	selectedProjectId,
	sourceFilter,
	hasPRFilter,
	sortBy,
	fixableOnly,
	kevOnly,
	unassessedOnly,
	ecoItems,
	projects,
	intelSources,
	sortOptions,
	activeSummary,
	activePreset,
	showKeysHelp,
	onToggleKeysHelp,
	onPatch,
	onApplyPreset,
	onResetAll,
}: FilterBarProps) {
	const [menuOpen, setMenuOpen] = useState(false);
	const menuRef = useRef<HTMLDivElement>(null);
	const buttonRef = useRef<HTMLButtonElement>(null);

	useEffect(() => {
		if (!menuOpen) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				setMenuOpen(false);
				buttonRef.current?.focus();
			}
		};
		const onClick = (e: MouseEvent) => {
			if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
				setMenuOpen(false);
			}
		};
		document.addEventListener("keydown", onKey);
		document.addEventListener("mousedown", onClick);
		return () => {
			document.removeEventListener("keydown", onKey);
			document.removeEventListener("mousedown", onClick);
		};
	}, [menuOpen]);

	const summary = activeSummary;
	const countFor = (key: keyof FilterSummary): string =>
		summary ? ` (${summary[key].toLocaleString()})` : "";

	const chips: { key: string; label: string; remove: () => void }[] = [];
	if (ecosystemFilter) {
		chips.push({
			key: "ecosystem",
			label: `Ecosystem: ${ecosystemLabel(ecosystemFilter)}`,
			remove: () => onPatch({ ecosystem: null }),
		});
	}
	if (exposureFilter) {
		const opt = EXPOSURE_OPTIONS.find((o) => o.value === exposureFilter);
		chips.push({
			key: "exposure",
			label: `Scope: ${opt?.label ?? exposureFilter}`,
			remove: () => onPatch({ exposure: null }),
		});
	}
	if (reachabilityFilter) {
		const opt = REACHABILITY_OPTIONS.find((o) => o.value === reachabilityFilter);
		chips.push({
			key: "reachability",
			label: `Reachability: ${opt?.label ?? reachabilityFilter}`,
			remove: () => onPatch({ reachability: null }),
		});
	}
	if (environmentFilter) {
		const opt = ENVIRONMENT_OPTIONS.find((o) => o.value === environmentFilter);
		chips.push({
			key: "environment",
			label: `Environment: ${opt?.label ?? environmentFilter}`,
			remove: () => onPatch({ environment: null }),
		});
	}
	if (selectedProjectId) {
		const proj = projects.find((p) => p.id === selectedProjectId);
		chips.push({
			key: "project",
			label: `Repository: ${proj?.repo_full_name ?? selectedProjectId}`,
			remove: () => onPatch({ project: null }),
		});
	}
	if (sourceFilter) {
		const src = intelSources.find((s) => s.key === sourceFilter);
		chips.push({
			key: "source",
			label: `Source: ${src?.name ?? sourceFilter}`,
			remove: () => onPatch({ source: null }),
		});
	}
	if (hasPRFilter) {
		chips.push({
			key: "has_pr",
			label: hasPRFilter === "true" ? "Has open PR" : "Needs PR",
			remove: () => onPatch({ has_pr: null }),
		});
	}
	if (fixableOnly) {
		chips.push({
			key: "fixable",
			label: "Fixable",
			remove: () => onPatch({ fixable: null }),
		});
	}
	if (kevOnly) {
		chips.push({
			key: "kev",
			label: "KEV",
			remove: () => onPatch({ kev: null }),
		});
	}
	if (unassessedOnly) {
		chips.push({
			key: "unassessed",
			label: "Unassessed",
			remove: () => onPatch({ unassessed: null }),
		});
	}
	if (sortBy !== "risk") {
		const opt = sortOptions.find((o) => o.value === sortBy);
		chips.push({
			key: "sort",
			label: opt?.label.replace(/^Sort: /, "") ?? sortBy,
			remove: () => onPatch({ sort: null }),
		});
	}

	const menuFilterCount = chips.length + (severityFilter ? 1 : 0) + (searchInput.trim() ? 1 : 0);

	return (
		<div className="filter-bar-wrap" ref={menuRef}>
			<div className="filter-bar" role="group" aria-label="Filter vulnerabilities">
				<Input
					id="vuln-search"
					type="search"
					className="filter-bar-search"
					aria-label="Search vulnerabilities"
					placeholder="Search CVE, GHSA, package, or repository…"
					value={searchInput}
					onChange={(e) => onSearchInput(e.target.value)}
				/>
				<SeverityPills
					severityFilter={severityFilter}
					severityCount={severityCount}
					onSelect={onSeveritySelect}
				/>
				<div className="filter-menu-anchor">
					<button
						ref={buttonRef}
						type="button"
						className={menuOpen ? "btn btn-sm" : "btn btn-sm btn-ghost"}
						aria-expanded={menuOpen}
						aria-haspopup="true"
						aria-controls="filter-menu-panel"
						onClick={() => setMenuOpen((v) => !v)}
					>
						<SlidersHorizontal size={13} strokeWidth={1.8} aria-hidden="true" />
						Filters
						{menuFilterCount > 0 && <span className="filter-menu-count">{menuFilterCount}</span>}
						<ChevronDown size={13} strokeWidth={1.8} aria-hidden="true" />
					</button>
					{menuOpen && (
						<div
							id="filter-menu-panel"
							className="filter-menu"
							role="dialog"
							aria-label="Filter options"
						>
							<div className="filter-menu-grid">
								{ecoItems.length > 0 && (
									<MenuSelect
										label="Ecosystem"
										value={ecosystemFilter}
										onChange={(v) => onPatch({ ecosystem: v || null })}
										options={[
											{ value: "", label: "All ecosystems" },
											...ecoItems.map((eco) => ({
												value: eco.ecosystem,
												label: `${ecosystemLabel(eco.ecosystem)} (${eco.count.toLocaleString()})`,
											})),
										]}
									/>
								)}
								<MenuSelect
									label="Dependency scope"
									title="Runtime: shipped with the app, including optional and peer dependencies. Dev, test & build: never shipped. Unknown: the lockfile does not record a scope."
									value={exposureFilter}
									onChange={(v) => onPatch({ exposure: v || null })}
									options={[
										{ value: "", label: "All dependency scopes" },
										...EXPOSURE_OPTIONS.map((opt) => ({
											value: opt.value,
											label: `${opt.label}${exposureFilter === "" ? countFor(opt.count) : ""}`,
										})),
									]}
								/>
								<MenuSelect
									label="Reachability"
									title="Static and callgraph evidence: Reachable has callstack proof, Imported has an import edge, Unreachable is absent from analyzed code, Unknown lacks analysis."
									value={reachabilityFilter}
									onChange={(v) => onPatch({ reachability: v || null })}
									options={[
										{ value: "", label: "All reachability" },
										...REACHABILITY_OPTIONS.map((opt) => ({
											value: opt.value,
											label: `${opt.label}${reachabilityFilter === "" ? countFor(opt.count) : ""}`,
										})),
									]}
								/>
								<MenuSelect
									label="Environment"
									title="Deployment environments extracted from repository Compose/Kubernetes config. Production means the project deploys to production."
									value={environmentFilter}
									onChange={(v) => onPatch({ environment: v || null })}
									options={[
										{ value: "", label: "All environments" },
										...ENVIRONMENT_OPTIONS.map((opt) => ({
											value: opt.value,
											label: `${opt.label}${environmentFilter === "" ? countFor(opt.count) : ""}`,
										})),
									]}
								/>
								<MenuSelect
									label="Repository"
									value={selectedProjectId}
									onChange={(v) => onPatch({ project: v || null })}
									options={[
										{ value: "", label: `All repositories (${projects.length})` },
										...projects.map((p) => ({
											value: p.id,
											label: p.repo_full_name,
										})),
									]}
								/>
								{intelSources.length > 0 && (
									<MenuSelect
										label="Intelligence source"
										value={sourceFilter}
										onChange={(v) => onPatch({ source: v || null })}
										options={[
											{ value: "", label: "All intel sources" },
											...intelSources.map((src) => ({
												value: src.key,
												label: `${src.name}${src.matched_findings > 0 ? ` (${src.matched_findings.toLocaleString()})` : ""}`,
											})),
										]}
									/>
								)}
								<MenuSelect
									label="PR status"
									value={hasPRFilter}
									onChange={(v) => onPatch({ has_pr: v || null })}
									options={[
										{ value: "", label: "All PR states" },
										{ value: "false", label: "Needs PR" },
										{ value: "true", label: "Has open PR" },
									]}
								/>
								<MenuSelect
									label="Sort"
									value={sortBy}
									onChange={(v) => onPatch({ sort: v === "risk" ? null : v })}
									options={sortOptions}
								/>
							</div>
							<div className="filter-menu-toggles" role="group" aria-label="Quick filters">
								{(
									[
										{
											label: "Fixable",
											pressed: fixableOnly,
											count: summary?.fixable,
											patch: { fixable: fixableOnly ? null : "true" },
										},
										{
											label: "KEV",
											pressed: kevOnly,
											count: summary?.kev,
											patch: { kev: kevOnly ? null : "true" },
										},
										{
											label: "Reachable",
											pressed: reachabilityFilter === "reachable",
											count: summary?.reachability_reachable,
											patch: {
												reachability: reachabilityFilter === "reachable" ? null : "reachable",
											},
										},
										{
											label: "Unassessed",
											pressed: unassessedOnly,
											count: summary?.unassessed,
											patch: { unassessed: unassessedOnly ? null : "true" },
										},
									] as {
										label: string;
										pressed: boolean;
										count: number | undefined;
										patch: Record<string, string | null>;
									}[]
								).map((chip) => (
									<button
										key={chip.label}
										type="button"
										className="facet-chip"
										aria-pressed={chip.pressed}
										onClick={() => onPatch(chip.patch)}
									>
										{chip.pressed && <Check size={12} strokeWidth={2} aria-hidden="true" />}
										<span>{chip.label}</span>{" "}
										{summary && chip.count !== undefined && (
											<span className="facet-count">{chip.count.toLocaleString()}</span>
										)}
									</button>
								))}
							</div>
							<div className="filter-menu-section">
								<span className="filter-menu-label">Saved triage presets</span>
								<div className="filter-menu-toggles">
									{TRIAGE_PRESETS.map((preset) => (
										<button
											key={preset.id}
											type="button"
											className="facet-chip"
											aria-pressed={activePreset === preset.id}
											onClick={() => onApplyPreset(preset.patch)}
										>
											<span>{preset.label}</span>
										</button>
									))}
								</div>
							</div>
							<div className="filter-menu-footer">
								<Button
									size="sm"
									variant="ghost"
									onClick={onToggleKeysHelp}
									aria-pressed={showKeysHelp}
								>
									Keyboard shortcuts (?)
								</Button>
							</div>
						</div>
					)}
				</div>
			</div>
			{chips.length > 0 && (
				<div className="filter-chips" role="group" aria-label="Active filters">
					{chips.map((chip) => (
						<span key={chip.key} className="filter-chip">
							<span>{chip.label}</span>
							<button
								type="button"
								aria-label={`Remove filter: ${chip.label}`}
								onClick={chip.remove}
							>
								<X size={12} strokeWidth={2} aria-hidden="true" />
							</button>
						</span>
					))}
					<Button size="sm" variant="ghost" onClick={onResetAll}>
						Reset all
					</Button>
				</div>
			)}
		</div>
	);
}
