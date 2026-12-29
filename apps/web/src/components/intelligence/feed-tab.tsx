import { Select } from "../controls";
import { ExternalLink, Eye } from "lucide-react";
import { Link } from "react-router-dom";
import { Severity } from "../findings";
import { EPSSMeter } from "../telemetry";
import { Button, Card, EmptyState, Input, PageLoading, Pager, Table, Tag, Time } from "../ui";
import {
	PAGE_OPTIONS,
	hostLabel,
	safeHttpURL,
	type FeedItem,
	type FeedKind,
	type FeedSort,
	type Source,
} from "./model";
import { feedItemHeadline } from "./feed-inspector";

export type FeedTabProps = {
	feedLoading: boolean;
	feedHasData: boolean;
	feedError: boolean;
	items: FeedItem[];
	feedTotal: number;
	feedOffset: number;
	feedPageSize: number;
	onOffsetChange: (n: number) => void;
	onPageSizeChange: (n: number) => void;
	feedSummary?: {
		total_advisories?: number;
		total_kev?: number;
		total_malware?: number;
		total_scores?: number;
		matched_items: number;
	};
	feedSourceFacets: { key: string; name: string; item_count: number }[];
	allSources: Source[];
	sourceFilter: string;
	onSourceFilterChange: (value: string) => void;
	feedKind: FeedKind;
	onFeedKindChange: (kind: FeedKind) => void;
	feedSort: FeedSort;
	onFeedSortChange: (value: FeedSort) => void;
	matchedOnly: boolean;
	onMatchedOnlyChange: (value: boolean) => void;
	searchInput: string;
	onSearchChange: (value: string) => void;
	feedFiltersActive: boolean;
	onResetFilters: () => void;
	onInspect: (item: FeedItem) => void;
};

export function FeedTab({
	feedLoading,
	feedHasData,
	feedError,
	items,
	feedTotal,
	feedOffset,
	feedPageSize,
	onOffsetChange,
	onPageSizeChange,
	feedSummary,
	feedSourceFacets,
	allSources,
	sourceFilter,
	onSourceFilterChange,
	feedKind,
	onFeedKindChange,
	feedSort,
	onFeedSortChange,
	matchedOnly,
	onMatchedOnlyChange,
	searchInput,
	onSearchChange,
	feedFiltersActive,
	onResetFilters,
	onInspect,
}: FeedTabProps) {
	return (
		<>
			{feedLoading && !feedHasData ? (
				<PageLoading />
			) : feedError ? (
				<Card>
					<EmptyState
						title="Advisory feed unavailable"
						hint="The control plane could not query customer-local mirrored intelligence records."
					/>
				</Card>
			) : (
				<Card
					title="Mirrored advisories & threat feeds"
					sub={`${feedTotal.toLocaleString()} matching records with upstream source provenance`}
					actions={
						<Pager
							offset={feedOffset}
							total={feedTotal}
							page={feedPageSize}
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
							<div className="tab-strip" role="group" aria-label="Filter feed by kind">
								{(
									[
										{
											id: "advisories",
											label: "Advisories",
											count: feedSummary?.total_advisories,
										},
										{ id: "kev", label: "KEV", count: feedSummary?.total_kev },
										{ id: "malware", label: "Malware", count: feedSummary?.total_malware },
										{ id: "scores", label: "EPSS scores", count: feedSummary?.total_scores },
										{ id: "all", label: "All" },
									] satisfies { id: FeedKind; label: string; count?: number }[]
								).map((item) => (
									<button
										key={item.id}
										type="button"
										className="tab-btn"
										aria-pressed={feedKind === item.id}
										onClick={() => onFeedKindChange(item.id)}
									>
										<span>{item.label}</span>
										{item.count !== undefined && (
											<span className="tab-count">{item.count.toLocaleString()}</span>
										)}
									</button>
								))}
							</div>
						</div>
						<div className="toolbar-row">
							<Input
								type="search"
								className="toolbar-search"
								placeholder="Search CVE, GHSA, CWE, vendor, product, or note…"
								aria-label="Search advisory feed"
								spellCheck={false}
								value={searchInput}
								onChange={(e) => {
									onOffsetChange(0);
									onSearchChange(e.target.value);
								}}
							/>
							<Select
								className="input"
								aria-label="Filter feed by source mirror"
								value={sourceFilter}
								onChange={(e) => onSourceFilterChange(e.target.value)}
							>
								<option value="">All mirrors</option>
								{(feedSourceFacets.length > 0
									? feedSourceFacets
									: allSources.map((s) => ({
											key: s.key,
											name: s.name,
											item_count: s.item_count,
										}))
								).map((src) => (
									<option key={src.key} value={src.key}>
										{src.name} ({src.item_count.toLocaleString()})
									</option>
								))}
							</Select>
							<button
								type="button"
								className="facet-chip"
								aria-pressed={matchedOnly}
								onClick={() => onMatchedOnlyChange(!matchedOnly)}
							>
								<span>Matched in repos</span>
								{feedSummary && (
									<span className="facet-count">{feedSummary.matched_items.toLocaleString()}</span>
								)}
							</button>
							<Select
								className="input"
								aria-label="Sort advisory feed"
								value={feedSort}
								onChange={(e) => {
									onOffsetChange(0);
									onFeedSortChange(e.target.value as FeedSort);
								}}
							>
								<option value="recent">Sort: Most recent</option>
								<option value="impact">Sort: Repo impact</option>
								<option value="due_date">Sort: KEV due date</option>
								<option value="epss">Sort: Highest EPSS</option>
								<option value="id">Sort: Advisory ID</option>
							</Select>
							{feedFiltersActive && (
								<Button size="sm" variant="ghost" onClick={onResetFilters}>
									Reset
								</Button>
							)}
						</div>
					</div>

					{items.length === 0 ? (
						<EmptyState
							title="No mirrored records match"
							hint="Sync upstream mirrors from Sources & mirrors or adjust your filters."
						/>
					) : (
						<Table<FeedItem>
							testId="advisory-feed-table"
							rows={items}
							rowKey={(item) => item.id}
							minWidth={0}
							columns={[
								{
									key: "advisory",
									label: "Advisory",
									primary: true,
									render: (item) => {
										const headline = feedItemHeadline(item);
										return (
											<>
												<div className="row-actions">
													<button
														type="button"
														className="link mono text-left bg-transparent border-0 p-0 cursor-pointer"
														onClick={() => onInspect(item)}
													>
														{item.external_id}
													</button>
													{item.kev_exploited && <Tag tone="err">KEV</Tag>}
												</div>
												{headline && (
													<div className="cell-sub max-w-[44ch]" title={headline}>
														{headline}
													</div>
												)}
												{item.aliases.length > 0 && (
													<div className="cell-sub mono max-w-[44ch]">
														{item.aliases.slice(0, 3).join(" · ")}
														{item.aliases.length > 3 ? ` +${item.aliases.length - 3}` : ""}
													</div>
												)}
											</>
										);
									},
								},
								{
									key: "source",
									label: "Source & origin",
									render: (item) => {
										const originHref = safeHttpURL(item.source_upstream_url);
										return (
											<>
												<div className="cell-main">{item.source_name || item.source_key}</div>
												<div className="cell-sub max-w-[30ch]">
													{originHref ? (
														<a
															className="link text-(--text-2) inline-flex items-center gap-1"
															href={originHref}
															target="_blank"
															rel="noreferrer"
															title={originHref}
														>
															{hostLabel(originHref)}
															<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
														</a>
													) : (
														<span>{item.source_key}</span>
													)}
													{item.source_license ? ` · ${item.source_license}` : ""}
												</div>
											</>
										);
									},
								},
								{
									key: "impact",
									label: "Signal & impact",
									render: (item) => (
										<div className="stack-xs">
											<div className="row-actions">
												{item.severity && <Severity value={item.severity} />}
												{item.epss_score !== null && item.epss_score !== undefined && (
													<EPSSMeter
														score={item.epss_score}
														percentile={item.epss_percentile}
														compact
													/>
												)}
											</div>
											<div>
												{item.matched_findings > 0 ? (
													<Link
														className="tag"
														data-tone="warn"
														to={`/vulnerabilities?q=${encodeURIComponent(item.external_id)}`}
													>
														{item.matched_projects} {item.matched_projects === 1 ? "repo" : "repos"}{" "}
														· {item.matched_findings}{" "}
														{item.matched_findings === 1 ? "finding" : "findings"}
													</Link>
												) : (
													<span className="muted text-[12px]">Not in repos</span>
												)}
											</div>
										</div>
									),
								},
								{
									key: "updated",
									label: "Updated",
									align: "right" as const,
									nowrap: true,
									render: (item) => (
										<div className="actions-row">
											<span className="text-[12.5px]">
												{item.due_date ? (
													<>
														<span className="muted">due </span>
														<Time value={item.due_date} />
													</>
												) : (
													<Time value={item.upstream_modified_at || item.date_added} />
												)}
											</span>
											<Button
												size="sm"
												variant="ghost"
												data-testid={`inspect-feed-${item.external_id}`}
												onClick={() => onInspect(item)}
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
