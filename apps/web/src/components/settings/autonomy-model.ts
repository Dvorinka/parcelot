import type { ResponseOf } from "../../lib/api";

export type AutonomyResponse = ResponseOf<"/system/autonomy", "get">;
export type AutonomyItem = AutonomyResponse["components"][number];
export type ControlFilter = "all" | "inside" | "external";

export const CONTROL_LABELS: Record<AutonomyItem["control"], string> = {
	self_hosted: "Self-hosted",
	hybrid_cached: "Hybrid cached",
	external_default: "External default",
	external_opt_in: "Opt-in external",
};

export const CONTROL_TONE: Record<AutonomyItem["control"], "ok" | "live" | "warn" | "outline"> = {
	self_hosted: "ok",
	hybrid_cached: "live",
	external_default: "warn",
	external_opt_in: "outline",
};

export const LAYER_LABELS: Record<string, string> = {
	frontend: "Frontend",
	control_plane: "Control plane",
	database: "Database",
	intelligence: "Intelligence",
	registries: "Registries",
	forges: "Forges",
	workers: "Workers",
	observability: "Observability",
};

export const LAYER_ORDER = Object.keys(LAYER_LABELS);

export function layerLabel(layer: string): string {
	return LAYER_LABELS[layer] ?? layer;
}

export function isInside(item: AutonomyItem): boolean {
	return item.control === "self_hosted" || item.control === "hybrid_cached";
}

export type LayerGroup = {
	layer: string;
	label: string;
	items: AutonomyItem[];
};

export function groupByLayer(items: AutonomyItem[]): LayerGroup[] {
	const buckets = new Map<string, AutonomyItem[]>();
	for (const item of items) {
		const bucket = buckets.get(item.layer);
		if (bucket) bucket.push(item);
		else buckets.set(item.layer, [item]);
	}
	return [...buckets.entries()]
		.map(([layer, list]) => ({ layer, label: layerLabel(layer), items: list }))
		.sort((a, b) => {
			const ai = LAYER_ORDER.indexOf(a.layer);
			const bi = LAYER_ORDER.indexOf(b.layer);
			if (ai !== bi) return (ai < 0 ? LAYER_ORDER.length : ai) - (bi < 0 ? LAYER_ORDER.length : bi);
			return a.label.localeCompare(b.label);
		});
}

export function truncateLabel(value: string, maxChars: number): string {
	if (maxChars <= 1) return "";
	if (value.length <= maxChars) return value;
	return `${value.slice(0, Math.max(1, maxChars - 1))}…`;
}
