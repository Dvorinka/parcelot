import { Select } from "../controls";
import { Eye } from "lucide-react";
import { Link } from "react-router-dom";
import { compactVersion } from "../../lib/format";
import { Severity } from "../findings";
import { EPSSMeter, ecosystemLabel } from "../telemetry";
import { Button, Card, EmptyState, Input, PageLoading, Pager, Table, Tag } from "../ui";
import {
	PAGE_OPTIONS,
	likelihoodLabel,
	likelihoodTone,
	type Match,
	type MatchSort,
	type Source,
} from "./model";

export type MatchMode = "all" | "kev" | "high_epss" | "crit_high";

export type MatchesTabProps = {
	matches: {
		isLoading: boolean;
		hasData: boolean;
		isError: boolean;
		rows: Match[];
		total: number;
		debouncedQuery: string;
	};
	matchOffset: number;
	matchPageSize: number;
	onOffsetChange: (n: number) => void;
	onPageSizeChange: (n: number) => void;
	matchTotal: number;
	kevCount: number;
	highEPSSCount: number;
	critHighCount: number;
	matchMode: MatchMode;
	onMatchModeChange: (mode: MatchMode) => void;
	allSources: Source[];
	sourceFilter: string;
	onSourceFilterChange: (value: string) => void;
	matchEcosystems: string[];
	matchEcosystem: string;
	onMatchEcosystemChange: (value: string) => void;
	matchSort: MatchSort;
	onMatchSortChange: (value: MatchSort) => void;
	searchInput: string;
	onSearchChange: (value: string) => void;
	matchFiltersActive: boolean;
	onResetFilters: () => void;
	onInspect: (match: Match) => void;
};

export function MatchesTab({
	matches,
	matchOffset,
	matchPageSize,
	onOffsetChange,
	onPageSizeChange,
	matchTotal,
	kevCount,
	highEPSSCount,
	critHighCount,
	matchMode,
	onMatchModeChange,
	allSources,
	sourceFilter,
	onSourceFilterChange,
	matchEcosystems,
	matchEcosystem,
	onMatchEcosystemChange,
	matchSort,
	onMatchSortChange,
	searchInput,
	onSearchChange,
	matchFiltersActive,
	onResetFilters,
	onInspect,
}: MatchesTabProps) {
	const total = matches.total;
	const debouncedQuery = matches.debouncedQuery;
	return (
		<>
			{matches.isLoading && !matches.hasData ? (
				<PageLoading />
			) : matches.isError ? (
				<Card>
					<EmptyState
						title="Intelligence matches unavailable"
						hint="The control plane could not read the deterministic match index."
					/>
				</Card>
			) : (
				<Card
					title="Prioritized threat matches"
					sub={`${total.toLocaleString()} matching${debouncedQuery ? ` for "${debouncedQuery}"` : ""}`}
					actions={
						<Pager
							offset={matchOffset}
							total={total}
							page={matchPageSize}
							onChange={onOffsetChange}
							pageSizeOptions={PAGE_OPTIONS}
							onPageSizeChange={(n) => {
								onOffsetChange(0);
								onPageSizeChange(n);
							}}
						/>
					}
				>
					<div className="card-toolbar">
						<div className="toolbar-row">
							<div className="tab-strip" role="group" aria-label="Filter matches by risk signal">
								{(
									[
										{ id: "all", label: "All", count: matchTotal },
										{ id: "kev", label: "KEV", count: kevCount },
										{ id: "high_epss", label: "High EPSS", count: highEPSSCount },
										{ id: "crit_high", label: "Crit / High", count: critHighCount },
									] as const
								).map((item) => (
									<button
										key={item.id}
										type="button"
										className="tab-btn"
										aria-pressed={matchMode === item.id}
										onClick={() => {
											onOffsetChange(0);
											onMatchModeChange(item.id);
										}}
									>
										<span>{item.label}</span>
										<span className="tab-count">{item.count.toLocaleString()}</span>
									</button>
								))}
							</div>
							<Input
								type="search"
								className="toolbar-search"
								placeholder="Search CVE, CWE, package, or repository…"
								aria-label="Filter intelligence matches"
								spellCheck={false}
								value={searchInput}
								onChange={(e) => {
									onOffsetChange(0);
									onSearchChange(e.target.value);
								}}
							/>
							{allSources.length > 0 && (
								<Select
									className="input"
									aria-label="Filter matches by intelligence source"
									value={sourceFilter}
									onChange={(e) => onSourceFilterChange(e.target.value)}
								>
									<option value="">All sources</option>
									{allSources.map((src) => (
										<option key={src.key} value={src.key}>
											{src.name} ({src.matched_findings.toLocaleString()})
										</option>
									))}
								</Select>
							)}
							{matchEcosystems.length > 0 && (
								<Select
									className="input"
									aria-label="Filter matches by ecosystem"
									value={matchEcosystem}
									onChange={(e) => {
										onOffsetChange(0);
										onMatchEcosystemChange(e.target.value);
									}}
								>
									<option value="">All ecosystems</option>
									{matchEcosystems.map((eco) => (
										<option key={eco} value={eco}>
											{ecosystemLabel(eco)}
										</option>
									))}
								</Select>
							)}
							<Select
								className="input"
								aria-label="Sort threat matches"
								value={matchSort}
								onChange={(e) => {
									onOffsetChange(0);
									onMatchSortChange(e.target.value as MatchSort);
								}}
							>
								<option value="priority">Sort: Priority score</option>
								<option value="epss">Sort: Highest EPSS</option>
								<option value="severity">Sort: Severity</option>
								<option value="recent">Sort: Most recent</option>
							</Select>
							{matchFiltersActive && (
								<Button size="sm" variant="ghost" onClick={onResetFilters}>
									Reset
								</Button>
							)}
						</div>
					</div>
					{matches.rows.length === 0 ? (
						<EmptyState
							title={matchTotal === 0 ? "No intelligence matches" : "No matches pass filter"}
							hint={
								matchTotal === 0
									? "No scan finding IDs or aliases currently match synchronized threat mirrors."
									: "Clear filters or search query to inspect all matched signals."
							}
						/>
					) : (
						<Table<Match>
							rows={matches.rows}
							rowKey={(m) => m.scan_finding_id}
							minWidth={0}
							columns={[
								{
									key: "advisory",
									label: "Advisory & package",
									primary: true,
									render: (m) => (
										<>
											<div className="row-actions">
												<button
													type="button"
													className="link mono text-left bg-transparent border-0 p-0 cursor-pointer"
													onClick={() => onInspect(m)}
												>
													{m.vulnerability_id}
												</button>
												{m.kev_exploited && <Tag tone="err">KEV</Tag>}
											</div>
											{m.summary && (
												<div className="cell-sub max-w-[40ch]" title={m.summary}>
													{m.summary}
												</div>
											)}
											<div className="cell-sub max-w-[40ch]">
												<span className="font-medium text-(--text-2)">{m.package_name}</span>{" "}
												<code title={m.package_version}>{compactVersion(m.package_version)}</code> ·{" "}
												<Link className="link text-(--text-2)" to={`/projects/${m.project_id}`}>
													{m.project_name}
												</Link>
											</div>
										</>
									),
								},
								{
									key: "priority",
									label: "Priority",
									render: (m) => {
										const showLikelihood =
											m.exploitation_likelihood === "observed_exploitation" ||
											m.exploitation_likelihood === "high_probability" ||
											m.exploitation_likelihood === "elevated_probability";
										return (
											<div className="row-actions">
												<Severity value={m.effective_severity} />
												<div className="score-gauge" data-sev={m.effective_severity}>
													<strong className="num text-[12.5px]">{m.priority_score}</strong>
													<span className="score-track" aria-hidden="true">
														<span
															className="score-fill block"
															style={{
																width: `${Math.min(100, Math.max(4, m.priority_score))}%`,
															}}
														/>
													</span>
												</div>
												{showLikelihood && (
													<Tag tone={likelihoodTone(m.exploitation_likelihood)}>
														{likelihoodLabel(m.exploitation_likelihood)}
													</Tag>
												)}
											</div>
										);
									},
								},
								{
									key: "epss",
									label: "EPSS",
									nowrap: true,
									render: (m) => (
										<EPSSMeter score={m.max_epss} percentile={m.max_epss_percentile} compact />
									),
								},
								{
									key: "evidence",
									label: "Sources",
									align: "right" as const,
									nowrap: true,
									render: (m) => (
										<div className="actions-row">
											{m.signals.slice(0, 2).map((s) => (
												<Link
													key={`${s.source_key}-${s.external_id}`}
													className="tag mono text-[11px]"
													to={`/intelligence?tab=feed&source=${encodeURIComponent(s.source_key)}&q=${encodeURIComponent(s.external_id)}`}
													title={`View ${s.source_name || s.source_key} feed provenance`}
												>
													{s.source_key}
												</Link>
											))}
											{m.signals.length > 2 && (
												<span className="muted mono text-[12px]">+{m.signals.length - 2}</span>
											)}
											<Button
												size="sm"
												variant="ghost"
												data-testid={`inspect-match-${m.scan_finding_id}`}
												onClick={() => onInspect(m)}
											>
												<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
												Inspect
											</Button>
										</div>
									),
								},
							]}
						/>
					)}
				</Card>
			)}
		</>
	);
}
