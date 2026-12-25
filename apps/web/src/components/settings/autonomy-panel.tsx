import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { Button, Card, EmptyState, Notice, Tag, Time } from "../ui";
import {
	CONTROL_LABELS,
	CONTROL_TONE,
	groupByLayer,
	isInside,
	layerLabel,
	type AutonomyItem,
	type AutonomyResponse,
	type ControlFilter,
} from "./autonomy-model";
import { AutonomyDiagram } from "./autonomy-diagram";
import { AirgapCard, OsvMirrorCard } from "./autonomy-sovereignty";

function ComponentParcel({
	item,
	highlight,
	selected,
}: {
	item: AutonomyItem;
	highlight?: boolean;
	selected?: boolean;
}) {
	return (
		<div
			className={`pn-parcel autonomy-node${highlight ? " autonomy-node-next" : ""}${selected ? " autonomy-node-selected" : ""}`}
			data-testid={`autonomy-item-${item.id}`}
			data-control={item.control}
			data-active={item.active ? "true" : "false"}
			data-selected={selected ? "true" : undefined}
		>
			<div className="autonomy-node-head">
				<b>{item.name}</b>
				<Tag tone={item.active ? CONTROL_TONE[item.control] : "outline"}>
					{item.active ? CONTROL_LABELS[item.control] : "Inactive"}
				</Tag>
			</div>
			<div className="autonomy-node-meta">
				<span>{layerLabel(item.layer)}</span>
				{item.target && <code className="pn-mono">{item.target}</code>}
			</div>
			<p className="autonomy-node-detail">{item.detail}</p>
			<p className="autonomy-node-sub">
				<b>Offline:</b> {item.offline_fallback}
			</p>
			{item.remediation_hint && (
				<p className="autonomy-node-sub">
					<b>Next step:</b> {item.remediation_hint}
				</p>
			)}
		</div>
	);
}

type FreshnessEntry = {
	key: string;
	name: string;
	category: string;
	required: boolean;
	last_success_at?: string | null;
	stale: boolean;
	stale_after_seconds: number;
	detail: string;
};

function freshnessWindow(seconds: number): string {
	if (seconds >= 86400) {
		const days = Math.round(seconds / 86400);
		return `${days} ${days === 1 ? "day" : "days"}`;
	}
	const hours = Math.max(1, Math.round(seconds / 3600));
	return `${hours} ${hours === 1 ? "hour" : "hours"}`;
}

function FreshnessSection({ data }: { data?: AutonomyResponse }) {
	const entries =
		((data as (AutonomyResponse & { freshness?: FreshnessEntry[] }) | undefined)?.freshness ?? []);
	if (entries.length === 0) return null;
	return (
		<section
			className="pn-parcel autonomy-freshness"
			aria-labelledby="autonomy-freshness-heading"
			data-testid="autonomy-freshness"
		>
			<header className="autonomy-col-head">
				<div>
					<h3 id="autonomy-freshness-heading">External feeds and last successful sync</h3>
					<p className="muted text-[12.5px]">
						Every outbound feed and integration shows when its last successful refresh
						happened and whether that evidence is now stale.
					</p>
				</div>
			</header>
			<div className="freshness-list">
				{entries.map((entry) => {
					const never = !entry.last_success_at;
					return (
						<div key={entry.key} className="freshness-row" data-testid={`freshness-${entry.key}`}>
							<div className="freshness-main">
								<b>{entry.name}</b>
								{entry.required && <span className="freshness-req">required</span>}
								<p className="cell-sub">{entry.detail}</p>
							</div>
							<div className="freshness-meta">
								<span className="text-[12.5px]">
									{never ? (
										<span className="muted">Never synced</span>
									) : (
										<>
											<span className="muted">Last success </span>
											<Time value={entry.last_success_at} />
										</>
									)}
								</span>
								<Tag tone={never ? "warn" : entry.stale ? "warn" : "ok"}>
									{never ? "never" : entry.stale ? "stale" : "fresh"}
								</Tag>
								<span className="muted text-[11.5px]">
									stale after {freshnessWindow(entry.stale_after_seconds)}
								</span>
							</div>
						</div>
					);
				})}
			</div>
		</section>
	);
}

export function AutonomyPanel() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const [layerFilter, setLayerFilter] = useState("all");
	const [controlFilter, setControlFilter] = useState<ControlFilter>("all");
	const [selectedId, setSelectedId] = useState<string | null>(null);

	const query = useQuery({
		queryKey: ["system-autonomy"],
		queryFn: () => api.get<AutonomyResponse>("/system/autonomy"),
	});

	const items = query.data?.components ?? [];
	const summary = query.data?.summary;
	const offlineMode = Boolean(query.data?.offline_mode || summary?.offline_mode);

	const layers = useMemo(() => {
		const seen = new Set<string>();
		for (const item of items) seen.add(item.layer);
		return [...seen];
	}, [items]);

	const filtered = useMemo(() => {
		return items.filter((item) => {
			if (layerFilter !== "all" && item.layer !== layerFilter) return false;
			if (controlFilter === "inside" && !isInside(item)) return false;
			if (controlFilter === "external" && isInside(item)) return false;
			return true;
		});
	}, [items, layerFilter, controlFilter]);

	const insideItems = filtered.filter(isInside);
	const externalItems = filtered.filter((item) => !isInside(item));
	const insideLayers = groupByLayer(insideItems).length;
	const selectedItem = selectedId ? (items.find((item) => item.id === selectedId) ?? null) : null;
	const nextAction = summary?.next_action ?? "";

	if (query.isError) {
		return (
			<Card title="Autonomy & boundaries" sub="Live platform self-sufficiency map">
				<Notice tone="err">Could not load platform autonomy status.</Notice>
			</Card>
		);
	}

	if (query.isLoading || !summary) {
		return (
			<Card title="Autonomy & boundaries" sub="Inspecting runtime boundaries...">
				<div className="pad muted">Loading live component inventory...</div>
			</Card>
		);
	}

	const totalCore = Math.max(
		1,
		summary.self_hosted_count + summary.hybrid_cached_count + summary.external_active_count,
	);
	const selfPct = (summary.self_hosted_count / totalCore) * 100;
	const hybridPct = (summary.hybrid_cached_count / totalCore) * 100;
	const extPct = (summary.external_active_count / totalCore) * 100;

	return (
		<div className="stack-sm" data-testid="autonomy-panel">
			<section className="pn-parcel autonomy-hero">
				<div className="autonomy-hero-top">
					<div>
						<h2 className="autonomy-headline">
							{summary.airgap_ready_pct}% of core capabilities operate offline today.
						</h2>
						<p className="muted">
							{summary.self_hosted_count} self-hosted, {summary.hybrid_cached_count} hybrid cached,{" "}
							{summary.external_active_count} active external, and{" "}
							{summary.external_optional_inactive_count} optional external integrations inactive.
						</p>
						<div className="autonomy-hero-chips">
							<span data-testid="autonomy-offline-state" data-offline-mode={String(offlineMode)}>
								<Tag tone={offlineMode ? "ok" : "outline"}>
									{offlineMode ? "Sovereign offline mode active" : "Offline mode off"}
								</Tag>
							</span>
							<span className="muted text-[12.5px]">
								{offlineMode
									? "Public outbound HTTP(S) is blocked; only local mirrors and air-gap imports reach upstream advisories."
									: "Outbound access is permitted by the current egress policy."}
							</span>
						</div>
					</div>
					<div className="autonomy-hero-actions">
						<Link
							className="btn btn-sm btn-next"
							to="/docs?doc=docs%2Farchitecture%2Fexternal-dependencies.md"
						>
							Read architecture map
						</Link>
						<Button size="sm" onClick={() => void query.refetch()}>
							Refresh
						</Button>
					</div>
				</div>

				<div
					className="autonomy-meter"
					role="img"
					aria-label={`${summary.self_hosted_count} self-hosted, ${summary.hybrid_cached_count} hybrid cached, ${summary.external_active_count} active external components`}
				>
					{summary.self_hosted_count > 0 && (
						<span className="autonomy-seg-self" style={{ width: `${selfPct}%` }} />
					)}
					{summary.hybrid_cached_count > 0 && (
						<span className="autonomy-seg-hybrid" style={{ width: `${hybridPct}%` }} />
					)}
					{summary.external_active_count > 0 && (
						<span className="autonomy-seg-ext" style={{ width: `${extPct}%` }} />
					)}
				</div>

				<div className="autonomy-legend">
					<span>
						<i className="autonomy-dot autonomy-seg-self" aria-hidden="true" />
						Self-hosted ({summary.self_hosted_count})
					</span>
					<span>
						<i className="autonomy-dot autonomy-seg-hybrid" aria-hidden="true" />
						Hybrid cached ({summary.hybrid_cached_count})
					</span>
					<span>
						<i className="autonomy-dot autonomy-seg-ext" aria-hidden="true" />
						Active external ({summary.external_active_count})
					</span>
					<span>
						<i className="autonomy-dot autonomy-seg-off" aria-hidden="true" />
						Inactive opt-in ({summary.external_optional_inactive_count})
					</span>
				</div>

				{nextAction && (
					<div className="autonomy-next-bar">
						<b>Recommended step:</b> {nextAction}
					</div>
				)}
			</section>

			<section
				className="pn-parcel autonomy-diagram-card"
				aria-labelledby="autonomy-diagram-heading"
			>
				<div className="autonomy-diagram-head">
					<div>
						<h3 id="autonomy-diagram-heading">Live boundary flow</h3>
						<p className="muted text-[12.5px]">
							Filtered inventory: {insideItems.length} inside Parcelot across {insideLayers}{" "}
							{insideLayers === 1 ? "layer" : "layers"}, and {externalItems.length} at the external
							boundary. Select any node with a click or Enter to read its detail; layer and boundary
							filters update the component list below.
						</p>
					</div>
					<Button size="sm" disabled={!selectedId} onClick={() => setSelectedId(null)}>
						Clear selection
					</Button>
				</div>
				<AutonomyDiagram items={filtered} selectedId={selectedId} onSelect={setSelectedId} />
				{selectedItem && (
					<div className="autonomy-selected" data-testid="autonomy-selected-node">
						<div className="row-actions">
							<b>{selectedItem.name}</b>
							<Tag tone={selectedItem.active ? CONTROL_TONE[selectedItem.control] : "outline"}>
								{selectedItem.active ? CONTROL_LABELS[selectedItem.control] : "Inactive"}
							</Tag>
							<Tag tone="outline">{layerLabel(selectedItem.layer)}</Tag>
							<Tag tone="outline">
								{isInside(selectedItem) ? "Inside Parcelot" : "External boundary"}
							</Tag>
						</div>
						<p className="autonomy-node-detail">{selectedItem.detail}</p>
						<p className="autonomy-node-sub">
							<b>Offline:</b> {selectedItem.offline_fallback}
						</p>
						{selectedItem.target && (
							<p className="autonomy-node-sub">
								<b>Target:</b> <code className="pn-mono">{selectedItem.target}</code>
							</p>
						)}
						{selectedItem.remediation_hint && (
							<p className="autonomy-node-sub">
								<b>Next step:</b> {selectedItem.remediation_hint}
							</p>
						)}
						<div className="row-actions">
							<Button
								size="sm"
								onClick={() => {
									setLayerFilter(selectedItem.layer);
									setControlFilter("all");
								}}
							>
								Filter list to this layer
							</Button>
							<Button
								size="sm"
								onClick={() => {
									setControlFilter(isInside(selectedItem) ? "inside" : "external");
									setLayerFilter("all");
								}}
							>
								Filter list to this boundary
							</Button>
						</div>
					</div>
				)}
				<p className="cell-sub" data-testid="autonomy-diagram-summary">
					Boundary diagram text equivalent:{" "}
					{[...groupByLayer(filtered)]
						.map(
							(group) =>
								`${group.label} ${group.items.length} (${group.items
									.map(
										(item) =>
											`${item.name}: ${CONTROL_LABELS[item.control]}, ${item.active ? "active" : "inactive"}`,
									)
									.join("; ")})`,
						)
						.join(" | ") || "no components in this filter"}
					.
				</p>
			</section>

			<div className="autonomy-filters" role="group" aria-label="Filter autonomy map">
				<div className="pn-lens" role="group" aria-label="Boundary filter">
					<button
						type="button"
						aria-pressed={controlFilter === "all"}
						onClick={() => {
							setControlFilter("all");
							setSelectedId(null);
						}}
					>
						All ({items.length})
					</button>
					<button
						type="button"
						aria-pressed={controlFilter === "inside"}
						onClick={() => {
							setControlFilter("inside");
							setSelectedId(null);
						}}
					>
						Inside Parcelot
					</button>
					<button
						type="button"
						aria-pressed={controlFilter === "external"}
						onClick={() => {
							setControlFilter("external");
							setSelectedId(null);
						}}
					>
						External boundary
					</button>
				</div>
				<div className="autonomy-layer-pills" role="group" aria-label="Layer filter">
					<button
						type="button"
						className={`facet-chip${layerFilter === "all" ? " is-active" : ""}`}
						aria-pressed={layerFilter === "all"}
						onClick={() => {
							setLayerFilter("all");
							setSelectedId(null);
						}}
					>
						All layers
					</button>
					{layers.map((layer) => (
						<button
							key={layer}
							type="button"
							className={`facet-chip${layerFilter === layer ? " is-active" : ""}`}
							aria-pressed={layerFilter === layer}
							onClick={() => {
								setLayerFilter(layerFilter === layer ? "all" : layer);
								setSelectedId(null);
							}}
						>
							{layerLabel(layer)}
						</button>
					))}
				</div>
			</div>

			{filtered.length === 0 ? (
				<EmptyState
					title="No components match this filter"
					hint="Reset the boundary or layer filter to view the full map."
					action={
						<Button
							size="sm"
							onClick={() => {
								setLayerFilter("all");
								setControlFilter("all");
								setSelectedId(null);
							}}
						>
							Reset filters
						</Button>
					}
				/>
			) : (
				<div className="autonomy-grid">
					<section className="autonomy-col" aria-label="Inside Parcelot">
						<header className="autonomy-col-head">
							<h3>Inside Parcelot (you control)</h3>
							<span className="pn-num muted">{insideItems.length}</span>
						</header>
						<div className="autonomy-col-list">
							{insideItems.length === 0 ? (
								<div className="pn-parcel muted">No self-hosted components in this filter.</div>
							) : (
								insideItems.map((item) => (
									<ComponentParcel key={item.id} item={item} selected={selectedId === item.id} />
								))
							)}
						</div>
					</section>

					<section className="autonomy-col" aria-label="External boundary">
						<header className="autonomy-col-head">
							<h3>External boundary (outside Parcelot)</h3>
							<span className="pn-num muted">{externalItems.length}</span>
						</header>
						<div className="autonomy-col-list">
							{externalItems.length === 0 ? (
								<div className="pn-parcel muted">No external dependencies in this filter.</div>
							) : (
								externalItems.map((item) => (
									<ComponentParcel
										key={item.id}
										item={item}
										highlight={item.active && item.control === "external_default"}
										selected={selectedId === item.id}
									/>
								))
							)}
						</div>
					</section>
				</div>
			)}

			<FreshnessSection data={query.data} />

			<OsvMirrorCard canAdmin={canAdmin} offlineMode={offlineMode} />
			<AirgapCard canAdmin={canAdmin} />
		</div>
	);
}
