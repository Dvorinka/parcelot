import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../../lib/api";
import { Button, Card, EmptyState, Notice, Tag } from "../ui";

type AutonomyResponse = ResponseOf<"/system/autonomy", "get">;
type AutonomyItem = AutonomyResponse["components"][number];
type ControlFilter = "all" | "inside" | "external";

const CONTROL_LABELS: Record<AutonomyItem["control"], string> = {
	self_hosted: "Self-hosted",
	hybrid_cached: "Hybrid cached",
	external_default: "External default",
	external_opt_in: "Opt-in external",
};

const CONTROL_TONE: Record<AutonomyItem["control"], "ok" | "live" | "warn" | "outline"> = {
	self_hosted: "ok",
	hybrid_cached: "live",
	external_default: "warn",
	external_opt_in: "outline",
};

const LAYER_LABELS: Record<string, string> = {
	frontend: "Frontend",
	control_plane: "Control plane",
	database: "Database",
	intelligence: "Intelligence",
	registries: "Registries",
	forges: "Forges",
	workers: "Workers",
	observability: "Observability",
};

function isInside(item: AutonomyItem): boolean {
	return item.control === "self_hosted" || item.control === "hybrid_cached";
}

function ComponentParcel({ item, highlight }: { item: AutonomyItem; highlight?: boolean }) {
	return (
		<div
			className={`pn-parcel autonomy-node${highlight ? " autonomy-node-next" : ""}`}
			data-testid={`autonomy-item-${item.id}`}
			data-control={item.control}
			data-active={item.active ? "true" : "false"}
		>
			<div className="autonomy-node-head">
				<b>{item.name}</b>
				<Tag tone={item.active ? CONTROL_TONE[item.control] : "outline"}>
					{item.active ? CONTROL_LABELS[item.control] : "Inactive"}
				</Tag>
			</div>
			<div className="autonomy-node-meta">
				<span>{LAYER_LABELS[item.layer] ?? item.layer}</span>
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

export function AutonomyPanel() {
	const [layerFilter, setLayerFilter] = useState("all");
	const [controlFilter, setControlFilter] = useState<ControlFilter>("all");

	const query = useQuery({
		queryKey: ["system-autonomy"],
		queryFn: () => api.get<AutonomyResponse>("/system/autonomy"),
	});

	const items = query.data?.components ?? [];
	const summary = query.data?.summary;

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

			<div className="autonomy-filters" role="group" aria-label="Filter autonomy map">
				<div className="pn-lens" role="group" aria-label="Boundary filter">
					<button
						type="button"
						aria-pressed={controlFilter === "all"}
						onClick={() => setControlFilter("all")}
					>
						All ({items.length})
					</button>
					<button
						type="button"
						aria-pressed={controlFilter === "inside"}
						onClick={() => setControlFilter("inside")}
					>
						Inside Parcelot
					</button>
					<button
						type="button"
						aria-pressed={controlFilter === "external"}
						onClick={() => setControlFilter("external")}
					>
						External boundary
					</button>
				</div>
				<div className="autonomy-layer-pills" role="group" aria-label="Layer filter">
					<button
						type="button"
						className={`facet-chip${layerFilter === "all" ? " is-active" : ""}`}
						aria-pressed={layerFilter === "all"}
						onClick={() => setLayerFilter("all")}
					>
						All layers
					</button>
					{layers.map((layer) => (
						<button
							key={layer}
							type="button"
							className={`facet-chip${layerFilter === layer ? " is-active" : ""}`}
							aria-pressed={layerFilter === layer}
							onClick={() => setLayerFilter(layerFilter === layer ? "all" : layer)}
						>
							{LAYER_LABELS[layer] ?? layer}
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
								insideItems.map((item) => <ComponentParcel key={item.id} item={item} />)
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
									/>
								))
							)}
						</div>
					</section>
				</div>
			)}
		</div>
	);
}
