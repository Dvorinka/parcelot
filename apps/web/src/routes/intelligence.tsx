import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { ExternalLink, RefreshCw } from "lucide-react";
import { api } from "../lib/api";
import { useDebouncedValue } from "../lib/hooks";
import { Severity } from "../components/findings";
import { EPSSMeter } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	SlideDrawer,
	Tag,
	Time,
} from "../components/ui";
import { useAuth } from "../lib/auth";
import {
	DEFAULT_PAGE,
	FEED_ORDER,
	feedDescription,
	hostLabel,
	safeHttpURL,
	type FeedItem,
	type FeedKind,
	type FeedSort,
	type IntelligenceTab,
	type ItemsResponse,
	type Match,
	type MatchSort,
	type Matches,
	type OSVMirror,
	type PolicyResponse,
	type Source,
	type Sources,
} from "../components/intelligence/model";
import { SeverityPolicyCard } from "../components/intelligence/severity-policy-card";
import { FeedItemInspectorDrawer } from "../components/intelligence/feed-inspector";
import { CWETag } from "../components/intelligence/cwe-tag";
import { MatchesTab } from "../components/intelligence/matches-tab";
import { FeedTab } from "../components/intelligence/feed-tab";
import { MirrorsTab } from "../components/intelligence/mirrors-tab";
import { NewsFeedsTab } from "../components/intelligence/news-feeds-tab";

export function IntelligencePage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [params, setParams] = useSearchParams();
	const rawTab = params.get("tab");
	const activeTab: IntelligenceTab =
		rawTab === "feed" || rawTab === "news" || rawTab === "mirrors" || rawTab === "policy"
			? rawTab
			: "matches";
	const sourceFilter = params.get("source") ?? "";
	const rawKind = params.get("kind");
	const feedKind: FeedKind =
		rawKind === "all" || rawKind === "kev" || rawKind === "malware" || rawKind === "scores"
			? rawKind
			: "advisories";
	const matchedOnly = params.get("matched") === "true";
	const urlQ = params.get("q") ?? "";

	const [searchInput, setSearchInput] = useState(() => urlQ);
	const debouncedQuery = useDebouncedValue(searchInput.trim(), 220);

	const [matchMode, setMatchMode] = useState<"all" | "kev" | "high_epss" | "crit_high">("all");
	const [matchEcosystem, setMatchEcosystem] = useState("");
	const [matchSort, setMatchSort] = useState<MatchSort>("priority");
	const [matchOffset, setMatchOffset] = useState(0);
	const [matchPageSize, setMatchPageSize] = useState(DEFAULT_PAGE);
	const [inspectedMatch, setInspectedMatch] = useState<Match | null>(null);

	const [feedSort, setFeedSort] = useState<FeedSort>("recent");
	const [feedOffset, setFeedOffset] = useState(0);
	const [feedPageSize, setFeedPageSize] = useState(DEFAULT_PAGE);
	const [inspectedFeedItem, setInspectedFeedItem] = useState<FeedItem | null>(null);

	useEffect(() => {
		setSearchInput(urlQ);
	}, [urlQ]);

	useEffect(() => {
		setMatchOffset(0);
		setFeedOffset(0);
	}, [sourceFilter, feedKind, matchedOnly, debouncedQuery]);

	const updateParams = (patch: Record<string, string | null>) => {
		const next = new URLSearchParams(params);
		for (const [k, v] of Object.entries(patch)) {
			if (!v) next.delete(k);
			else next.set(k, v);
		}
		setMatchOffset(0);
		setFeedOffset(0);
		setParams(next, { replace: true });
	};

	const sources = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<Sources>("/intelligence/sources"),
		refetchInterval: (q) =>
			q.state.data?.sources.some((s) => s.status === "queued" || s.status === "running")
				? 3000
				: 15000,
	});
	const policyQuery = useQuery({
		queryKey: ["intelligence-policy"],
		queryFn: () => api.get<PolicyResponse>("/intelligence/policy"),
	});
	const osvMirrorQuery = useQuery({
		queryKey: ["intelligence-osv-mirror"],
		queryFn: () => api.get<OSVMirror>("/intelligence/osv-mirror"),
		enabled: activeTab === "mirrors",
		refetchInterval: 30000,
	});
	const matches = useQuery({
		queryKey: [
			"intelligence-matches",
			matchMode,
			sourceFilter,
			matchEcosystem,
			matchSort,
			debouncedQuery,
			matchPageSize,
			matchOffset,
		],
		queryFn: () => {
			const qs = new URLSearchParams({
				limit: String(matchPageSize),
				offset: String(matchOffset),
				signal: matchMode,
				sort: matchSort,
			});
			if (sourceFilter) qs.set("source", sourceFilter);
			if (matchEcosystem) qs.set("ecosystem", matchEcosystem);
			if (debouncedQuery) qs.set("q", debouncedQuery);
			return api.get<Matches>(`/intelligence/matches?${qs.toString()}`);
		},
	});
	const feedQuery = useQuery({
		queryKey: [
			"intelligence-items",
			sourceFilter,
			feedKind,
			matchedOnly,
			feedSort,
			debouncedQuery,
			feedPageSize,
			feedOffset,
		],
		queryFn: () => {
			const qs = new URLSearchParams({
				limit: String(feedPageSize),
				offset: String(feedOffset),
				kind: feedKind,
				sort: feedSort,
			});
			if (sourceFilter) qs.set("source", sourceFilter);
			if (matchedOnly) qs.set("matched_only", "true");
			if (debouncedQuery) qs.set("q", debouncedQuery);
			return api.get<ItemsResponse>(`/intelligence/items?${qs.toString()}`);
		},
		enabled: activeTab === "feed",
	});

	const sync = useMutation({
		mutationFn: (key: string) => api.post(`/intelligence/sources/${key}/sync`),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["intelligence-sources"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
	});
	const syncAll = useMutation({
		mutationFn: async (keys: string[]) => {
			for (const k of keys) {
				await api.post(`/intelligence/sources/${k}/sync`);
			}
		},
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["intelligence-sources"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
	});

	// T-15: lead with what is exploited. Default the match filter to KEV when any exist.
	const kevSummaryCount = matches.data?.summary?.kev ?? 0;
	useEffect(() => {
		if (kevSummaryCount > 0 && matchMode === "all") setMatchMode("kev");
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [kevSummaryCount]);

	if (sources.isLoading && !sources.data) return <PageLoading />;

	const allSources = sources.data?.sources ?? [];
	const lightweightIdleSourceKeys = allSources
		.filter((s) => s.key !== "osv" && s.status !== "queued" && s.status !== "running")
		.map((s) => s.key);
	const syncedSources = allSources.filter((s) => s.status === "succeeded").length;
	const newsSourceCount = allSources.filter((s) => s.key.startsWith("news-")).length;
	const indexedAdvisories = allSources.reduce((acc, s) => acc + s.item_count, 0);
	const advisoryFeedEstimate = allSources
		.filter((s) => s.key !== "first-epss")
		.reduce((acc, s) => acc + s.item_count, 0);
	const canManage = user?.role === "admin" || user?.role === "owner";

	const rows = matches.data?.matches ?? [];
	const total = matches.data?.page.total ?? 0;
	const summary = matches.data?.summary;
	const matchTotal = summary?.total ?? total;
	const kevCount = summary?.kev ?? 0;
	const highEPSSCount = summary?.high_epss ?? 0;
	const critHighCount = summary?.crit_high ?? 0;
	const matchEcosystems = summary?.ecosystems ?? [];

	const feedItems = feedQuery.data?.items ?? [];
	const feedTotal = feedQuery.data?.page.total ?? 0;
	const feedSummary = feedQuery.data?.summary;
	const feedSourceFacets = feedSummary?.sources ?? [];

	const matchFiltersActive =
		matchMode !== "all" ||
		sourceFilter !== "" ||
		matchEcosystem !== "" ||
		matchSort !== "priority" ||
		searchInput.trim() !== "";
	const feedFiltersActive =
		sourceFilter !== "" ||
		feedKind !== "advisories" ||
		matchedOnly ||
		feedSort !== "recent" ||
		searchInput.trim() !== "";

	// T-15: when no feed is synced, the getting-started state IS the page — no empty tables below it.
	// The News feeds tab stays reachable so operators can set up one-click news watching first.
	if (syncedSources === 0 && activeTab !== "news") {
		const orderedSources = FEED_ORDER.map((key) => allSources.find((x) => x.key === key))
			.filter((x): x is Source => Boolean(x))
			.concat(allSources.filter((x) => !FEED_ORDER.includes(x.key)));
		const firstIdle = orderedSources.find((s) => s.status === "idle");
		return (
			<>
				<PageHeader
					title="Nobody knows yet which findings are being exploited."
					desc="Parcelot needs an exploit feed for that. Feeds are copied to your server and matched there, so your package list never leaves it."
					actions={
						<Button size="sm" variant="primary" onClick={() => updateParams({ tab: "news" })}>
							Set up news feeds
						</Button>
					}
				/>
				<div className="pn-grid pn-g4" data-testid="intelligence-getting-started">
					{orderedSources.slice(0, 8).map((source) => {
						const active = source.status === "queued" || source.status === "running";
						const highlight = source.key === firstIdle?.key;
						return (
							<section
								key={source.key}
								className={`pn-parcel${highlight ? " pn-coral" : ""}`}
								style={{ display: "flex", flexDirection: "column", gap: 6, minHeight: 190 }}
							>
								<h2>{source.name}</h2>
								<p className={highlight ? "" : "pn-muted"}>
									{source.item_count > 0
										? `${source.item_count.toLocaleString()} items · ${source.matched_findings.toLocaleString()} match your packages`
										: (feedDescription(source.key) ??
											"Not synced yet. Sync to match this feed against your packages.")}
								</p>
								<div className="pn-actions pn-push">
									{canManage && (
										<Button
											size="sm"
											variant={highlight ? "primary" : "default"}
											disabled={sync.isPending || syncAll.isPending || active}
											onClick={() => sync.mutate(source.key)}
										>
											{active
												? "Syncing…"
												: source.status === "failed"
													? "Retry sync"
													: "Sync feed"}
										</Button>
									)}
								</div>
							</section>
						);
					})}
				</div>
				{(sync.isError || syncAll.isError) && (
					<Notice tone="err">{(sync.error ?? syncAll.error)?.message}</Notice>
				)}
			</>
		);
	}

	return (
		<>
			<PageHeader
				title={
					activeTab === "news"
						? newsSourceCount > 0
							? `${newsSourceCount} security news feed${newsSourceCount === 1 ? "" : "s"} configured.`
							: "Set up security news watching."
						: kevCount > 0
							? `${kevCount.toLocaleString()} matched finding${kevCount === 1 ? " is" : "s are"} known to be exploited in the wild.`
							: matchTotal > 0
								? `${matchTotal.toLocaleString()} findings match the intelligence feeds.`
								: "Feeds are synced. Nothing matches your packages yet."
				}
				desc={
					activeTab === "news"
						? "Add recommended publisher feeds or discover any RSS/Atom source. Headlines stay on your server and match packages only through explicit CVE/GHSA IDs."
						: `${syncedSources} of ${allSources.length} feeds are synced with ${indexedAdvisories.toLocaleString()} items. Matches and provenance stay on your server.`
				}
				actions={
					<div className="projects-toolbar">
						<Segmented<IntelligenceTab>
							label="Intelligence workspace tabs"
							value={activeTab}
							onChange={(nextTab) => {
								updateParams({ tab: nextTab === "matches" ? null : nextTab });
							}}
							options={[
								{ id: "matches", label: "Exploited & matched", count: matchTotal },
								{
									id: "feed",
									label: "Advisory feed",
									count: feedSummary?.total_advisories ?? advisoryFeedEstimate,
								},
								{ id: "news", label: "News feeds", count: newsSourceCount },
								{ id: "mirrors", label: "Sources & mirrors", count: allSources.length },
								{ id: "policy", label: "Scoring policy" },
							]}
						/>
						{canManage && (
							<Button
								size="sm"
								variant="primary"
								disabled={syncAll.isPending || lightweightIdleSourceKeys.length === 0}
								onClick={() => syncAll.mutate(lightweightIdleSourceKeys)}
							>
								<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
								{syncAll.isPending ? "Queuing syncs…" : "Sync core mirrors"}
							</Button>
						)}
					</div>
				}
			/>

			{(sync.isError || syncAll.isError) && (
				<Notice tone="err">{(sync.error ?? syncAll.error)?.message}</Notice>
			)}

			{activeTab === "matches" && (
				<MatchesTab
					matches={{
						isLoading: matches.isLoading,
						hasData: Boolean(matches.data),
						isError: matches.isError,
						rows,
						total,
						debouncedQuery,
					}}
					matchOffset={matchOffset}
					matchPageSize={matchPageSize}
					onOffsetChange={setMatchOffset}
					onPageSizeChange={setMatchPageSize}
					matchTotal={matchTotal}
					kevCount={kevCount}
					highEPSSCount={highEPSSCount}
					critHighCount={critHighCount}
					matchMode={matchMode}
					onMatchModeChange={setMatchMode}
					allSources={allSources}
					sourceFilter={sourceFilter}
					onSourceFilterChange={(value) => updateParams({ source: value || null })}
					matchEcosystems={matchEcosystems}
					matchEcosystem={matchEcosystem}
					onMatchEcosystemChange={setMatchEcosystem}
					matchSort={matchSort}
					onMatchSortChange={setMatchSort}
					searchInput={searchInput}
					onSearchChange={setSearchInput}
					matchFiltersActive={matchFiltersActive}
					onResetFilters={() => {
						setMatchOffset(0);
						setMatchMode("all");
						setMatchEcosystem("");
						setMatchSort("priority");
						setSearchInput("");
						updateParams({ source: null, q: null });
					}}
					onInspect={setInspectedMatch}
				/>
			)}

			{activeTab === "feed" && (
				<FeedTab
					feedLoading={feedQuery.isLoading}
					feedHasData={Boolean(feedQuery.data)}
					feedError={feedQuery.isError}
					items={feedItems}
					feedTotal={feedTotal}
					feedOffset={feedOffset}
					feedPageSize={feedPageSize}
					onOffsetChange={setFeedOffset}
					onPageSizeChange={setFeedPageSize}
					feedSummary={feedSummary}
					feedSourceFacets={feedSourceFacets}
					allSources={allSources}
					sourceFilter={sourceFilter}
					onSourceFilterChange={(value) => updateParams({ source: value || null })}
					feedKind={feedKind}
					onFeedKindChange={(kind) => updateParams({ kind: kind === "advisories" ? null : kind })}
					feedSort={feedSort}
					onFeedSortChange={setFeedSort}
					matchedOnly={matchedOnly}
					onMatchedOnlyChange={(next) => updateParams({ matched: next ? "true" : null })}
					searchInput={searchInput}
					onSearchChange={setSearchInput}
					feedFiltersActive={feedFiltersActive}
					onResetFilters={() => {
						setFeedOffset(0);
						setFeedSort("recent");
						setSearchInput("");
						updateParams({ source: null, kind: null, matched: null, q: null });
					}}
					onInspect={setInspectedFeedItem}
				/>
			)}

			{activeTab === "news" && (
				<NewsFeedsTab
					canManage={canManage}
					onBrowseFeed={(key) => updateParams({ tab: "feed", source: key, kind: null })}
				/>
			)}

			{activeTab === "mirrors" && (
				<MirrorsTab
					osvMirror={osvMirrorQuery.data}
					osvLoading={osvMirrorQuery.isLoading}
					osvError={osvMirrorQuery.isError}
					allSources={allSources}
					canManage={canManage}
					syncPending={sync.isPending || syncAll.isPending}
					onSync={(key) => sync.mutate(key)}
					onBrowseFeed={(key, defaultKind) =>
						updateParams({
							tab: "feed",
							source: key,
							kind: defaultKind === "advisories" ? null : defaultKind,
						})
					}
				/>
			)}

			{activeTab === "policy" && (
				<SeverityPolicyCard
					policy={policyQuery.data?.policy}
					isLoading={policyQuery.isLoading}
					error={policyQuery.error instanceof Error ? policyQuery.error : null}
					canEdit={user?.role === "admin" || user?.role === "owner"}
					onChanged={() => {
						void qc.invalidateQueries({ queryKey: ["intelligence-policy"] });
						void qc.invalidateQueries({ queryKey: ["intelligence-matches"] });
					}}
				/>
			)}

			<SlideDrawer
				open={inspectedMatch !== null}
				onClose={() => setInspectedMatch(null)}
				testId="match-inspector-drawer"
				title={
					inspectedMatch ? (
						<span className="inline-flex items-center gap-2 flex-wrap">
							<span className="mono">{inspectedMatch.vulnerability_id}</span>
							<Severity value={inspectedMatch.effective_severity} />
							{inspectedMatch.kev_exploited && <Tag tone="err">CISA KEV</Tag>}
						</span>
					) : (
						"Match inspector"
					)
				}
				subtitle={
					inspectedMatch && (
						<>
							<Link className="link" to={`/projects/${inspectedMatch.project_id}`}>
								{inspectedMatch.project_name}
							</Link>{" "}
							·{" "}
							<code>
								{inspectedMatch.package_name}@{inspectedMatch.package_version}
							</code>{" "}
							· <code className="path">{inspectedMatch.source_path}</code>
						</>
					)
				}
			>
				{inspectedMatch && (
					<>
						<div className="figures">
							<div className="figure">
								<span>Priority score</span>
								<strong className="figure-text">
									<div className="score-gauge" data-sev={inspectedMatch.effective_severity}>
										<strong className="num text-[14px]">{inspectedMatch.priority_score}</strong>
										<span className="score-track" aria-hidden="true">
											<span
												className="score-fill block"
												style={{
													width: `${Math.min(100, Math.max(4, inspectedMatch.priority_score))}%`,
												}}
											/>
										</span>
									</div>
								</strong>
							</div>
							<div className="figure">
								<span>Effective severity</span>
								<strong className="figure-text">
									<Severity value={inspectedMatch.effective_severity} />
								</strong>
							</div>
							<div className="figure">
								<span>Scanner severity</span>
								<strong className="figure-text">
									<Severity value={inspectedMatch.severity} />
								</strong>
							</div>
							<div className="figure">
								<span>EPSS probability</span>
								<strong className="figure-text">
									<EPSSMeter
										score={inspectedMatch.max_epss}
										percentile={inspectedMatch.max_epss_percentile}
									/>
								</strong>
							</div>
						</div>

						{inspectedMatch.summary && <p className="note">{inspectedMatch.summary}</p>}

						<div className="row-actions">
							<ButtonLink
								size="sm"
								variant="primary"
								to={`/vulnerabilities?q=${encodeURIComponent(inspectedMatch.vulnerability_id)}`}
							>
								Triage in Vulnerabilities
							</ButtonLink>
							<ButtonLink size="sm" to={`/scans/${inspectedMatch.scan_request_id}`}>
								Inspect scan
							</ButtonLink>
							<ButtonLink size="sm" to={`/projects/${inspectedMatch.project_id}`}>
								Repository
							</ButtonLink>
						</div>

						{inspectedMatch.score_breakdown.length > 0 && (
							<div className="stack-xs">
								<div className="section-label">Score breakdown</div>
								<KV
									rows={inspectedMatch.score_breakdown.map((f) => [
										f.factor.replaceAll("_", " "),
										<span key={f.factor} className="num">
											+{f.points} · <span className="muted">{f.detail}</span>
										</span>,
									])}
								/>
							</div>
						)}

						{inspectedMatch.priority_explanation.length > 0 && (
							<div className="stack-xs">
								<div className="section-label">Priority rationale</div>
								<ul className="list">
									{inspectedMatch.priority_explanation.map((line) => (
										<li key={line} className="list-row">
											<span className="note">{line}</span>
										</li>
									))}
								</ul>
							</div>
						)}

						<div className="stack-xs">
							<div className="section-label">
								Matched intelligence signals ({inspectedMatch.signals.length})
							</div>
							<div>
								{inspectedMatch.signals.map((signal) => {
									const evidenceHref = safeHttpURL(signal.evidence_url);
									const refLinks = (signal.reference_urls ?? [])
										.map((u) => safeHttpURL(u))
										.filter((u): u is string => u !== null);
									return (
										<div key={`${signal.source_key}-${signal.external_id}`} className="drawer-item">
											<div className="row-actions">
												<strong>{signal.source_name || signal.source_key}</strong>
												<code className="muted text-[12px]">{signal.external_id}</code>
												<span className="muted text-[12px]">
													{signal.confidence.replaceAll("_", " ")}
												</span>
												{signal.kev_exploited && <Tag tone="err">KEV exploited</Tag>}
											</div>
											{signal.vulnerability_name && (
												<div className="text-[13px] font-medium">{signal.vulnerability_name}</div>
											)}
											{(signal.cwes ?? []).length > 0 && (
												<div className="row-actions mt-1">
													{(signal.cwes ?? []).map((cwe) => (
														<CWETag key={cwe} cwe={cwe} />
													))}
												</div>
											)}
											{signal.due_date && (
												<div className="cell-sub wrap">
													Remediation due: <Time value={signal.due_date} />
												</div>
											)}
											{signal.required_action && (
												<div className="note">{signal.required_action}</div>
											)}
											<div className="row-actions">
												{evidenceHref && (
													<a
														className="link text-[12.5px] inline-flex items-center gap-1"
														href={evidenceHref}
														target="_blank"
														rel="noreferrer"
													>
														Source evidence ({signal.source_key})
														<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
													</a>
												)}
												{refLinks.map((refHref) => (
													<a
														key={refHref}
														className="link text-[12.5px] inline-flex items-center gap-1"
														href={refHref}
														target="_blank"
														rel="noreferrer"
														title={refHref}
													>
														{hostLabel(refHref)}
														<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
													</a>
												))}
											</div>
										</div>
									);
								})}
							</div>
						</div>
					</>
				)}
			</SlideDrawer>

			<FeedItemInspectorDrawer
				item={inspectedFeedItem}
				onClose={() => setInspectedFeedItem(null)}
			/>
		</>
	);
}
