import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, SlidersHorizontal, X } from "lucide-react";
import { Button, Input } from "../ui";
import { ecosystemLabel } from "../telemetry";

export type DependencySort = "projects" | "vulns" | "occurrences" | "name";
export type DependencyRelationship = "" | "direct" | "transitive" | "unknown";

export interface DependencyFilterPatch {
	ecosystem?: string | null;
	project?: string | null;
	relationship?: string | null;
	sort?: string | null;
	vulnerable?: boolean;
	kev?: boolean;
	sprawl?: boolean;
}

export function DependencyFilterBar({
	searchInput,
	onSearchInput,
	ecosystem,
	projectFilter,
	relationshipFilter,
	sortBy,
	vulnerableOnly,
	kevOnly,
	sprawlOnly,
	projects,
	counts,
	onPatch,
	onResetAll,
}: {
	searchInput: string;
	onSearchInput: (value: string) => void;
	ecosystem: string;
	projectFilter: string;
	relationshipFilter: DependencyRelationship;
	sortBy: DependencySort;
	vulnerableOnly: boolean;
	kevOnly: boolean;
	sprawlOnly: boolean;
	projects: { id: string; repo_full_name: string }[];
	counts: { vulnerable: number; sprawl: number };
	onPatch: (patch: DependencyFilterPatch) => void;
	onResetAll: () => void;
}) {
	const [menuOpen, setMenuOpen] = useState(false);
	const menuRef = useRef<HTMLDivElement>(null);
	const buttonRef = useRef<HTMLButtonElement>(null);

	useEffect(() => {
		if (!menuOpen) return;
		const onKey = (event: KeyboardEvent) => {
			if (event.key === "Escape") {
				event.preventDefault();
				setMenuOpen(false);
				buttonRef.current?.focus();
			}
		};
		const onClick = (event: MouseEvent) => {
			if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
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

	const selectedProject = projects.find((project) => project.id === projectFilter);
	const chips: { key: string; label: string; remove: () => void }[] = [];
	if (ecosystem) {
		chips.push({
			key: "ecosystem",
			label: `Ecosystem: ${ecosystemLabel(ecosystem)}`,
			remove: () => onPatch({ ecosystem: null }),
		});
	}
	if (projectFilter) {
		chips.push({
			key: "project",
			label: `Repository: ${selectedProject?.repo_full_name ?? projectFilter}`,
			remove: () => onPatch({ project: null }),
		});
	}
	if (relationshipFilter) {
		const labels: Record<string, string> = {
			direct: "Direct only",
			transitive: "Transitive only",
			unknown: "Unspecified",
		};
		chips.push({
			key: "relationship",
			label: `Relationship: ${labels[relationshipFilter] ?? relationshipFilter}`,
			remove: () => onPatch({ relationship: null }),
		});
	}
	if (sortBy !== "projects") {
		const labels: Record<DependencySort, string> = {
			projects: "Blast radius",
			vulns: "Vulnerabilities",
			occurrences: "Occurrences",
			name: "Package A-Z",
		};
		chips.push({
			key: "sort",
			label: `Sort: ${labels[sortBy]}`,
			remove: () => onPatch({ sort: null }),
		});
	}
	if (vulnerableOnly) {
		chips.push({
			key: "vulnerable",
			label: "Vulnerable only",
			remove: () => onPatch({ vulnerable: false }),
		});
	}
	if (kevOnly) {
		chips.push({
			key: "kev",
			label: "KEV only",
			remove: () => onPatch({ kev: false }),
		});
	}
	if (sprawlOnly) {
		chips.push({
			key: "sprawl",
			label: "Version sprawl",
			remove: () => onPatch({ sprawl: false }),
		});
	}
	const menuFilterCount = chips.length + (searchInput.trim() ? 1 : 0);

	return (
		<div className="filter-bar-wrap" ref={menuRef}>
			<div className="filter-bar" role="group" aria-label="Filter dependencies">
				<Input
					id="dep-search"
					type="search"
					className="filter-bar-search"
					aria-label="Search dependencies"
					placeholder="Find a package"
					value={searchInput}
					onChange={(event) => onSearchInput(event.target.value)}
				/>
				<div className="filter-menu-anchor">
					<button
						ref={buttonRef}
						type="button"
						className={menuOpen ? "btn btn-sm" : "btn btn-sm btn-ghost"}
						aria-expanded={menuOpen}
						aria-haspopup="true"
						aria-controls="dep-filter-menu-panel"
						onClick={() => setMenuOpen((value) => !value)}
					>
						<SlidersHorizontal size={13} strokeWidth={1.8} aria-hidden="true" />
						Filters
						{menuFilterCount > 0 && <span className="filter-menu-count">{menuFilterCount}</span>}
						<ChevronDown size={13} strokeWidth={1.8} aria-hidden="true" />
					</button>
					{menuOpen && (
						<div
							id="dep-filter-menu-panel"
							className="filter-menu"
							role="dialog"
							aria-label="Dependency filter options"
						>
							<div className="filter-menu-grid">
								<label className="filter-menu-field">
									<span className="filter-menu-label">Repository</span>
									<select
										className="input"
										aria-label="Repository"
										value={projectFilter}
										onChange={(event) => onPatch({ project: event.target.value || null })}
									>
										<option value="">All repositories ({projects.length})</option>
										{projects.map((project) => (
											<option key={project.id} value={project.id}>
												{project.repo_full_name}
											</option>
										))}
									</select>
								</label>
								<label className="filter-menu-field">
									<span className="filter-menu-label">Relationship</span>
									<select
										className="input"
										aria-label="Relationship"
										value={relationshipFilter}
										onChange={(event) =>
											onPatch({
												relationship: event.target.value || null,
											})
										}
									>
										<option value="">Direct + transitive</option>
										<option value="direct">Direct only</option>
										<option value="transitive">Transitive only</option>
										<option value="unknown">Unspecified</option>
									</select>
								</label>
								<label className="filter-menu-field">
									<span className="filter-menu-label">Sort</span>
									<select
										className="input"
										aria-label="Sort"
										value={sortBy}
										onChange={(event) =>
											onPatch({
												sort: event.target.value === "projects" ? null : event.target.value,
											})
										}
									>
										<option value="projects">Blast radius</option>
										<option value="vulns">Vulnerabilities</option>
										<option value="occurrences">Occurrences</option>
										<option value="name">Package A-Z</option>
									</select>
								</label>
							</div>
							<div className="filter-menu-toggles" role="group" aria-label="Quick filters">
								<button
									type="button"
									className="facet-chip"
									aria-pressed={vulnerableOnly}
									data-testid="deps-vulnerable-toggle"
									onClick={() => onPatch({ vulnerable: !vulnerableOnly })}
								>
									{vulnerableOnly && <Check size={12} strokeWidth={2} aria-hidden="true" />}
									<span>Vulnerable only</span>
									<span className="facet-count">{counts.vulnerable.toLocaleString()}</span>
								</button>
								<button
									type="button"
									className="facet-chip"
									aria-pressed={kevOnly}
									data-testid="deps-kev-toggle"
									onClick={() => onPatch({ kev: !kevOnly })}
								>
									{kevOnly && <Check size={12} strokeWidth={2} aria-hidden="true" />}
									<span>KEV only</span>
								</button>
								<button
									type="button"
									className="facet-chip"
									aria-pressed={sprawlOnly}
									data-testid="deps-sprawl-toggle"
									title="Packages with more than one distinct version"
									onClick={() => onPatch({ sprawl: !sprawlOnly })}
								>
									{sprawlOnly && <Check size={12} strokeWidth={2} aria-hidden="true" />}
									<span>Sprawl only</span>
									<span className="facet-count">{counts.sprawl.toLocaleString()}</span>
								</button>
							</div>
							<div className="filter-menu-footer">
								<Button size="sm" variant="ghost" onClick={onResetAll}>
									Reset filters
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
