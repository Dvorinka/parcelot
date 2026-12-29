import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
	ExternalLink,
	Eye,
	Pause,
	Pencil,
	Play,
	Plus,
	RefreshCw,
	Search,
	Sparkles,
	Trash2,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { api } from "../../lib/api";
import { confirmDialog, Switch } from "../controls";
import {
	Button,
	Card,
	EmptyState,
	Input,
	Notice,
	PageLoading,
	SlideDrawer,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../ui";
import {
	hostLabel,
	safeHttpURL,
	type CreateNewsFeedBody,
	type DiscoveredNewsFeed,
	type NewsDiscovery,
	type NewsFeedView,
	type NewsFeedsResponse,
	type NewsPreset,
	type NewsPresetSkip,
	type NewsPresetsResponse,
	type UpdateNewsFeedBody,
} from "./model";

function feedOriginLabel(feed: NewsFeedView) {
	return feed.origin === "custom" ? "Custom" : "Environment";
}

function skipSummary(skipped: NewsPresetSkip[]) {
	if (skipped.length === 0) return "";
	const counts = new Map<string, number>();
	for (const item of skipped) counts.set(item.reason, (counts.get(item.reason) ?? 0) + 1);
	const parts: string[] = [];
	for (const [reason, count] of counts) {
		const label =
			reason === "already_configured"
				? "already configured"
				: reason === "limit_reached"
					? "feed limit reached"
					: reason === "unknown_preset"
						? "unknown preset"
						: reason.replaceAll("_", " ");
		parts.push(`${count} ${label}`);
	}
	return parts.join(", ");
}

function CandidatePreview({
	candidate,
	canManage,
	pending,
	onAdd,
}: {
	candidate: DiscoveredNewsFeed;
	canManage: boolean;
	pending: boolean;
	onAdd: () => void;
}) {
	const siteHref = safeHttpURL(candidate.site_url);
	const feedHref = safeHttpURL(candidate.feed_url);
	return (
		<Card
			title={candidate.title || hostLabel(candidate.feed_url)}
			sub={
				<span className="inline-flex items-center gap-2 flex-wrap">
					{feedHref ? (
						<a className="link mono text-[12px]" href={feedHref} target="_blank" rel="noreferrer">
							{hostLabel(candidate.feed_url)}
						</a>
					) : (
						<span className="mono text-[12px]">{candidate.feed_url}</span>
					)}
					{siteHref && candidate.site_url !== candidate.feed_url && (
						<a className="link text-[12px]" href={siteHref} target="_blank" rel="noreferrer">
							publisher site <ExternalLink size={10} strokeWidth={1.8} aria-hidden="true" />
						</a>
					)}
				</span>
			}
			actions={
				<Button size="sm" variant="primary" disabled={!canManage || pending} onClick={onAdd}>
					<Plus size={13} strokeWidth={1.8} aria-hidden="true" />
					Add &amp; sync
				</Button>
			}
		>
			<div className="pad stack-sm">
				<div className="actions-row">
					<Tag>{candidate.item_count.toLocaleString()} items in feed</Tag>
					<Tag tone={candidate.identifier_item_count > 0 ? "live" : "outline"}>
						{candidate.identifier_item_count.toLocaleString()} mention CVE/GHSA IDs
					</Tag>
					{candidate.latest_published_at && (
						<Tag>
							latest <Time value={candidate.latest_published_at} />
						</Tag>
					)}
				</div>
				{candidate.samples.length > 0 && (
					<ul className="list">
						{candidate.samples.map((sample) => (
							<li key={sample.link} className="list-row">
								<span className="note">{sample.title}</span>
								{sample.identifiers.length > 0 && (
									<span className="mono text-[11px] muted">
										{sample.identifiers.slice(0, 3).join(", ")}
									</span>
								)}
							</li>
						))}
					</ul>
				)}
				<p className="note">
					Parcelot saves only headline metadata and matches packages through explicit identifiers;
					the linked article is never fetched.
				</p>
			</div>
		</Card>
	);
}

export function NewsFeedsTab({
	canManage,
	onBrowseFeed,
}: {
	canManage: boolean;
	onBrowseFeed: (key: string) => void;
}) {
	const qc = useQueryClient();
	const [sourceURL, setSourceURL] = useState("");
	const [discovery, setDiscovery] = useState<NewsDiscovery | null>(null);
	const [presetResult, setPresetResult] = useState<{
		added: number;
		skipped: NewsPresetSkip[];
	} | null>(null);
	const [notice, setNotice] = useState<string | null>(null);
	const [editing, setEditing] = useState<NewsFeedView | null>(null);
	const [editName, setEditName] = useState("");
	const [editFeedURL, setEditFeedURL] = useState("");
	const [editSiteURL, setEditSiteURL] = useState("");
	const [editEnabled, setEditEnabled] = useState(true);

	const feedsQuery = useQuery({
		queryKey: ["intelligence-feeds"],
		queryFn: () => api.get<NewsFeedsResponse>("/intelligence/feeds"),
		refetchInterval: (q) =>
			q.state.data?.feeds.some((f) => f.status === "queued" || f.status === "running")
				? 3000
				: 15000,
	});
	const presetsQuery = useQuery({
		queryKey: ["intelligence-feed-presets"],
		queryFn: () => api.get<NewsPresetsResponse>("/intelligence/feeds/presets"),
	});

	const refresh = () => {
		void qc.invalidateQueries({ queryKey: ["intelligence-feeds"] });
		void qc.invalidateQueries({ queryKey: ["intelligence-feed-presets"] });
		void qc.invalidateQueries({ queryKey: ["intelligence-sources"] });
		void qc.invalidateQueries({ queryKey: ["intelligence-items"] });
		void qc.invalidateQueries({ queryKey: ["intelligence-matches"] });
		void qc.invalidateQueries({ queryKey: ["jobs"] });
	};

	const discoverFeed = useMutation({
		mutationFn: (url: string) => api.post<NewsDiscovery>("/intelligence/feeds/discover", { url }),
		onSuccess: (data) => {
			setDiscovery(data);
			setNotice(null);
			setPresetResult(null);
		},
	});
	const createFeed = useMutation({
		mutationFn: (body: CreateNewsFeedBody) => api.post("/intelligence/feeds", body),
		onSuccess: (_data, body) => {
			refresh();
			setDiscovery(null);
			setSourceURL("");
			setNotice(
				body.preset_key
					? "Feed added and its first sync was queued."
					: "Source added and its first sync was queued.",
			);
			setPresetResult(null);
		},
	});
	const applyPresets = useMutation({
		mutationFn: (keys: string[]) =>
			api.post<{ added: unknown[]; skipped: NewsPresetSkip[]; queued: number }>(
				"/intelligence/feeds/apply-presets",
				{ keys },
			),
		onSuccess: (data) => {
			refresh();
			setPresetResult({ added: data.added.length, skipped: data.skipped });
			setNotice(null);
		},
	});
	const updateFeed = useMutation({
		mutationFn: ({ id, body }: { id: string; body: UpdateNewsFeedBody }) =>
			api.patch(`/intelligence/feeds/${id}`, body),
		onSuccess: (_data, vars) => {
			refresh();
			setEditing(null);
			setNotice(
				vars.body.enabled === false
					? "Feed paused; existing items stay searchable."
					: "Feed updated.",
			);
			setPresetResult(null);
		},
	});
	const removeFeed = useMutation({
		mutationFn: (id: string) =>
			api.delete<{ deleted: boolean; key: string }>(`/intelligence/feeds/${id}`),
		onSuccess: () => {
			refresh();
			setEditing(null);
			setNotice("Feed and its local items were removed.");
			setPresetResult(null);
		},
	});
	const syncFeed = useMutation({
		mutationFn: (key: string) => api.post(`/intelligence/sources/${encodeURIComponent(key)}/sync`),
		onSuccess: () => {
			refresh();
			setNotice("Sync queued.");
			setPresetResult(null);
		},
	});

	if (feedsQuery.isLoading && !feedsQuery.data) return <PageLoading />;

	const feeds = feedsQuery.data?.feeds ?? [];
	const limits = feedsQuery.data?.limits;
	const presets = presetsQuery.data?.presets ?? [];
	const customFeeds = feeds.filter((f) => f.origin === "custom");
	const envFeeds = feeds.filter((f) => f.origin === "environment");
	const addablePresets = presets.filter((p) => !p.added);
	const mutationError =
		discoverFeed.error ||
		createFeed.error ||
		applyPresets.error ||
		updateFeed.error ||
		removeFeed.error ||
		syncFeed.error;
	const anyPending =
		discoverFeed.isPending ||
		createFeed.isPending ||
		applyPresets.isPending ||
		updateFeed.isPending ||
		removeFeed.isPending ||
		syncFeed.isPending;

	const submitDiscover = (event: FormEvent) => {
		event.preventDefault();
		const trimmed = sourceURL.trim();
		if (!trimmed) return;
		setNotice(null);
		setPresetResult(null);
		discoverFeed.mutate(trimmed);
	};
	const beginEdit = (feed: NewsFeedView) => {
		setEditing(feed);
		setEditName(feed.name);
		setEditFeedURL(feed.feed_url);
		setEditSiteURL(feed.site_url);
		setEditEnabled(feed.enabled);
	};
	const saveEdit = () => {
		if (!editing?.id) return;
		updateFeed.mutate({
			id: editing.id,
			body: {
				name: editName.trim(),
				feed_url: editFeedURL.trim(),
				site_url: editSiteURL.trim(),
				enabled: editEnabled,
			},
		});
	};
	const removeOne = async (feed: NewsFeedView) => {
		if (!feed.id) return;
		const ok = await confirmDialog({
			title: `Remove ${feed.name}?`,
			message:
				"This removes the feed configuration and its local mirrored headlines and matches. The remote publisher feed is not changed.",
			confirmLabel: "Remove feed",
			tone: "danger",
		});
		if (ok) removeFeed.mutate(feed.id);
	};

	return (
		<div className="stack-md" data-testid="news-feeds-tab">
			<Card
				title="Security news watching"
				sub="Parcelot copies headlines from the feeds you choose. Packages match only through explicit CVE or GHSA IDs in titles, categories, or summaries; linked articles are never fetched."
				actions={
					<Tag tone="live">
						<Sparkles size={12} strokeWidth={1.8} aria-hidden="true" /> hourly refresh
					</Tag>
				}
			>
				<div className="pad stack-sm">
					<p className="note">
						Add recommended publisher feeds below, or paste any publisher homepage or direct
						RSS/Atom URL. New sources appear in the Intelligence feed and Sources &amp; mirrors tabs
						with full provenance and match impact.
					</p>
					<div className="actions-row">
						<Tag>{customFeeds.length.toLocaleString()} custom feeds</Tag>
						<Tag>{envFeeds.length.toLocaleString()} environment feeds</Tag>
						{limits && (
							<Tag tone="outline">
								{customFeeds.length.toLocaleString()} / {limits.max_custom_feeds} custom limit
							</Tag>
						)}
						{!canManage && <Tag tone="warn">Admin role required to manage feeds</Tag>}
					</div>
				</div>
			</Card>

			{notice && <Notice tone="ok">{notice}</Notice>}
			{presetResult && (
				<Notice tone="ok">
					Added {presetResult.added} feed{presetResult.added === 1 ? "" : "s"}.
					{presetResult.skipped.length > 0 && (
						<>
							{" "}
							Skipped {presetResult.skipped.length}: {skipSummary(presetResult.skipped)}.
						</>
					)}
				</Notice>
			)}
			{mutationError && <Notice tone="err">{mutationError.message}</Notice>}

			<Card
				title="Add any source"
				sub="Paste a publisher homepage or direct RSS/Atom/RDF feed URL. Parcelot discovers candidate feeds and shows a preview before anything is saved."
				testId="news-feed-discover-card"
			>
				<div className="pad stack-sm">
					<form className="actions-row" onSubmit={submitDiscover}>
						<Input
							type="url"
							value={sourceURL}
							placeholder="https://publisher.example/security or https://publisher.example/feed.xml"
							aria-label="Publisher or feed URL"
							onChange={(e) => {
								setSourceURL(e.target.value);
								setDiscovery(null);
							}}
							disabled={!canManage || discoverFeed.isPending}
						/>
						<Button
							type="submit"
							variant="primary"
							disabled={!canManage || discoverFeed.isPending || !sourceURL.trim()}
						>
							<Search size={13} strokeWidth={1.8} aria-hidden="true" />
							{discoverFeed.isPending ? "Finding feeds…" : "Find feeds"}
						</Button>
					</form>
					<p className="note">
						Public URLs must be HTTPS; loopback and private-network feeds may use HTTP. Only the
						feed document is fetched for discovery, never linked articles.
					</p>
					{discovery && discovery.candidates.length > 0 && (
						<div className="grid-2" data-testid="news-discover-results">
							{discovery.candidates.map((candidate) => (
								<CandidatePreview
									key={candidate.feed_url}
									candidate={candidate}
									canManage={canManage}
									pending={createFeed.isPending}
									onAdd={() =>
										createFeed.mutate({
											feed_url: candidate.feed_url,
											name: candidate.title,
											site_url: candidate.site_url,
										})
									}
								/>
							))}
						</div>
					)}
				</div>
			</Card>

			<Card
				title="Recommended security news"
				sub="Curated public feeds. One click adds the source, creates its mirror, and queues the first sync."
				actions={
					canManage ? (
						<Button
							size="sm"
							variant="primary"
							disabled={anyPending || addablePresets.length === 0}
							onClick={() => applyPresets.mutate(addablePresets.map((p) => p.key))}
							data-testid="news-add-all-presets"
						>
							<Sparkles size={13} strokeWidth={1.8} aria-hidden="true" />
							{applyPresets.isPending
								? "Adding feeds…"
								: addablePresets.length === 0
									? "All recommended added"
									: `Add all recommended (${addablePresets.length})`}
						</Button>
					) : undefined
				}
				testId="news-feed-presets-card"
			>
				{presetsQuery.isLoading && !presetsQuery.data ? (
					<PageLoading />
				) : presetsQuery.isError ? (
					<div className="pad">
						<Notice tone="err">Recommended presets could not be loaded.</Notice>
					</div>
				) : (
					<Table<NewsPreset>
						rows={presets}
						rowKey={(p) => p.key}
						minWidth={0}
						columns={[
							{
								key: "source",
								label: "Source",
								primary: true,
								render: (p) => (
									<>
										<span className="cell-main">{p.name}</span>
										<div className="cell-sub">{p.description}</div>
										<div className="cell-sub">
											<a
												className="link mono text-[11px]"
												href={safeHttpURL(p.site_url) ?? "#"}
												target="_blank"
												rel="noreferrer"
											>
												{hostLabel(p.site_url)}
											</a>
										</div>
									</>
								),
							},
							{
								key: "category",
								label: "Type",
								nowrap: true,
								render: (p) => <Tag tone="outline">{p.category}</Tag>,
							},
							{
								key: "state",
								label: "State",
								nowrap: true,
								render: (p) =>
									p.added ? (
										<Tag tone="ok">{p.added_by === "environment" ? "environment" : "added"}</Tag>
									) : (
										<span className="muted">Not added</span>
									),
							},
							{
								key: "action",
								label: "Action",
								align: "right" as const,
								nowrap: true,
								render: (p) =>
									p.added ? (
										<Button size="sm" variant="ghost" disabled>
											{addablePresets.length === presets.length ? "Available" : "Added"}
										</Button>
									) : (
										<Button
											size="sm"
											disabled={!canManage || anyPending}
											onClick={() => createFeed.mutate({ preset_key: p.key })}
											data-testid={`news-add-preset-${p.key}`}
										>
											<Plus size={13} strokeWidth={1.8} aria-hidden="true" />
											Add
										</Button>
									),
							},
						]}
					/>
				)}
			</Card>

			<Card
				title="Configured news feeds"
				sub={`${customFeeds.length} custom · ${envFeeds.length} environment · hourly refresh unless paused`}
				testId="news-feeds-table-card"
			>
				{feedsQuery.isError ? (
					<div className="pad">
						<Notice tone="err">Configured news feeds could not be loaded.</Notice>
					</div>
				) : feeds.length === 0 ? (
					<EmptyState
						title="No news feeds configured yet"
						hint="Use the recommended sources above or discover any RSS/Atom feed. Environment feeds configured through PARCELOT_INTEL_NEWS_FEEDS also appear here as read-only."
					/>
				) : (
					<Table<NewsFeedView>
						rows={feeds}
						rowKey={(f) => f.key}
						minWidth={0}
						columns={[
							{
								key: "feed",
								label: "Feed",
								primary: true,
								render: (f) => {
									const siteHref = safeHttpURL(f.site_url);
									const feedHref = safeHttpURL(f.feed_url);
									return (
										<>
											<div className="actions-row">
												<span className="cell-main">{f.name}</span>
												<Tag tone={f.origin === "custom" ? "outline" : "live"}>
													{feedOriginLabel(f)}
												</Tag>
												{!f.enabled && <Tag tone="warn">paused</Tag>}
											</div>
											<div className="cell-sub">
												<code className="mono text-[11px]">{f.key}</code>
												{" · "}
												{feedHref ? (
													<a
														className="link mono text-[11px]"
														href={feedHref}
														target="_blank"
														rel="noreferrer"
														title={f.feed_url}
													>
														{hostLabel(f.feed_url)}
													</a>
												) : (
													f.feed_url
												)}
												{siteHref && f.site_url && f.site_url !== f.feed_url && (
													<>
														{" · "}
														<a
															className="link text-[11px]"
															href={siteHref}
															target="_blank"
															rel="noreferrer"
														>
															publisher
														</a>
													</>
												)}
											</div>
										</>
									);
								},
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (f) => (
									<div className="actions-row">
										<StatusTag status={f.status} />
										{f.enabled && f.stale && f.status === "succeeded" && (
											<Tag tone="warn">stale</Tag>
										)}
									</div>
								),
							},
							{
								key: "impact",
								label: "Items / matches",
								nowrap: true,
								render: (f) => (
									<>
										<div className="num">{f.item_count.toLocaleString()}</div>
										<div className="cell-sub">
											{f.matched_findings.toLocaleString()} findings ·{" "}
											{f.matched_projects.toLocaleString()} repos
										</div>
									</>
								),
							},
							{
								key: "sync",
								label: "Last successful sync",
								render: (f) => (
									<>
										<div>
											{f.last_succeeded_at ? (
												<Time value={f.last_succeeded_at} />
											) : (
												<span className="muted">Never</span>
											)}
										</div>
										{f.upstream_revision && (
											<div className="cell-sub mono text-[11px]">
												rev {f.upstream_revision.slice(0, 40)}
											</div>
										)}
										{f.last_error && <div className="cell-sub wrap errtext">{f.last_error}</div>}
									</>
								),
							},
							{
								key: "actions",
								label: "Actions",
								align: "right" as const,
								nowrap: true,
								render: (f) => {
									const busy = f.status === "queued" || f.status === "running";
									return (
										<div className="actions-row">
											<Button
												size="sm"
												variant="ghost"
												disabled={f.item_count === 0}
												onClick={() => onBrowseFeed(f.key)}
												title="Browse mirrored headlines"
											>
												<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
												Browse
											</Button>
											{canManage && (
												<Button
													size="sm"
													variant="ghost"
													disabled={busy || anyPending}
													onClick={() => syncFeed.mutate(f.key)}
													title="Sync this feed now"
													aria-label={`Sync ${f.name}`}
												>
													<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
												</Button>
											)}
											{canManage && f.editable && f.id && (
												<>
													<Button
														size="sm"
														variant="ghost"
														disabled={anyPending}
														onClick={() =>
															updateFeed.mutate({
																id: f.id ?? "",
																body: { enabled: !f.enabled },
															})
														}
														title={f.enabled ? "Pause hourly refresh" : "Resume hourly refresh"}
														aria-label={`${f.enabled ? "Pause" : "Resume"} ${f.name}`}
													>
														{f.enabled ? (
															<Pause size={13} strokeWidth={1.8} aria-hidden="true" />
														) : (
															<Play size={13} strokeWidth={1.8} aria-hidden="true" />
														)}
													</Button>
													<Button
														size="sm"
														variant="ghost"
														disabled={anyPending}
														onClick={() => beginEdit(f)}
														title="Edit feed"
														aria-label={`Edit ${f.name}`}
													>
														<Pencil size={13} strokeWidth={1.8} aria-hidden="true" />
													</Button>
													<Button
														size="sm"
														variant="danger"
														disabled={anyPending}
														onClick={() => void removeOne(f)}
														title="Remove feed"
														aria-label={`Remove ${f.name}`}
													>
														<Trash2 size={13} strokeWidth={1.8} aria-hidden="true" />
													</Button>
												</>
											)}
										</div>
									);
								},
							},
						]}
					/>
				)}
				<div className="pad stack-xs">
					<p className="note">
						Environment feeds come from <code>PARCELOT_INTEL_NEWS_FEEDS</code> and are read-only
						here. Custom feeds refresh hourly unless paused; pausing keeps existing items
						searchable. Removing a feed deletes its local mirrored headlines and matches.
					</p>
				</div>
			</Card>

			<SlideDrawer
				open={editing !== null}
				onClose={() => setEditing(null)}
				title="Edit news feed"
				subtitle={editing ? <code className="mono">{editing.key}</code> : undefined}
				testId="news-feed-edit-drawer"
			>
				{editing && (
					<div className="stack-sm">
						<label className="stack-xs">
							<span className="section-label">Display name</span>
							<Input
								value={editName}
								maxLength={120}
								onChange={(e) => setEditName(e.target.value)}
							/>
						</label>
						<label className="stack-xs">
							<span className="section-label">Feed URL (HTTPS RSS/Atom/RDF)</span>
							<Input
								type="url"
								value={editFeedURL}
								onChange={(e) => setEditFeedURL(e.target.value)}
							/>
						</label>
						<label className="stack-xs">
							<span className="section-label">Publisher site URL (optional)</span>
							<Input
								type="url"
								value={editSiteURL}
								onChange={(e) => setEditSiteURL(e.target.value)}
							/>
						</label>
						<Switch
							checked={editEnabled}
							onChange={setEditEnabled}
							label="Hourly automatic refresh"
							description="When paused, existing items stay searchable and manual sync remains available."
						/>
						<p className="note">
							Changing the feed URL re-fetches and validates the remote feed before saving and
							queues a new sync.
						</p>
						<div className="actions-row">
							<Button
								variant="primary"
								disabled={updateFeed.isPending || !editName.trim() || !editFeedURL.trim()}
								onClick={saveEdit}
							>
								{updateFeed.isPending ? "Saving…" : "Save feed"}
							</Button>
							<Button variant="ghost" onClick={() => setEditing(null)}>
								Cancel
							</Button>
						</div>
					</div>
				)}
			</SlideDrawer>
		</div>
	);
}
