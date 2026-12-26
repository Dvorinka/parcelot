import { useMemo, type ReactNode } from "react";
import { Search } from "lucide-react";
import { countLabel } from "../lib/format";
import { squarify } from "../lib/treemap";
import type { PackageGroup } from "./board";

/** Shared parcel-page pieces. Layout follows docs/product/visual-system.md. */

export function Tabs<T extends string>({
	value,
	options,
	onChange,
	label,
}: {
	value: T;
	options: { id: T; label: string; count?: number }[];
	onChange: (id: T) => void;
	label: string;
}) {
	return (
		<div className="pn-tabs" role="group" aria-label={label}>
			{options.map((o) => (
				<button
					key={o.id}
					type="button"
					aria-pressed={value === o.id}
					onClick={() => onChange(o.id)}
				>
					{o.label}
					{o.count !== undefined && <span className="pn-count">{o.count.toLocaleString()}</span>}
				</button>
			))}
		</div>
	);
}

export function SearchBox({
	value,
	onChange,
	placeholder,
	label,
	flex = true,
}: {
	value: string;
	onChange: (value: string) => void;
	placeholder: string;
	label?: string;
	flex?: boolean;
}) {
	return (
		<label className="pn-field" style={flex ? undefined : { flex: "0 0 auto", minWidth: 220 }}>
			<Search size={15} strokeWidth={1.8} aria-hidden="true" />
			<input
				type="search"
				value={value}
				onChange={(e) => onChange(e.target.value)}
				placeholder={placeholder}
				aria-label={label ?? placeholder}
				spellCheck={false}
				autoComplete="off"
			/>
		</label>
	);
}

export function ToneBar({
	parts,
	height,
}: {
	parts: { tone: 1 | 2 | 3 | 4; n: number }[];
	height?: number;
}) {
	const total = parts.reduce((sum, p) => sum + p.n, 0);
	if (total <= 0) return <div className="pn-bar" style={height ? { height } : undefined} />;
	return (
		<div
			className="pn-bar"
			style={height ? { height } : undefined}
			role="img"
			aria-label={parts
				.map((p) => `${p.n} ${["", "low", "medium", "high", "critical"][p.tone]}`)
				.join(", ")}
		>
			{parts
				.filter((p) => p.n > 0)
				.map((p) => (
					<u key={p.tone} className={`pn-t${p.tone}`} style={{ flexGrow: p.n, flexBasis: 0 }} />
				))}
		</div>
	);
}

export function sevLevel(value?: string | null): 1 | 2 | 3 | 4 {
	const v = (value ?? "").toUpperCase();
	if (v === "CRITICAL") return 4;
	if (v === "HIGH") return 3;
	if (v === "MEDIUM" || v === "MODERATE") return 2;
	return 1;
}

export function groupLevel(
	g: Pick<PackageGroup, "effective_severity" | "max_severity">,
): 1 | 2 | 3 | 4 {
	return sevLevel(g.effective_severity || g.max_severity);
}

/** A small copy of one repository's map, used on project tiles. */
export function MiniMap({
	groups,
	hot,
	knight,
	showLabels = false,
}: {
	groups: Pick<
		PackageGroup,
		"key" | "package_name" | "finding_count" | "effective_severity" | "max_severity"
	>[];
	hot?: string;
	knight?: ReactNode;
	showLabels?: boolean;
}) {
	// Match the prototype thumb: a 160x100 squarify box scaled to percentages,
	// with calc()-based gaps between cells.
	const placed = useMemo(() => {
		const items = groups
			.map((g) => ({ weight: Math.max(g.finding_count, 1), g }))
			.sort((a, b) => b.weight - a.weight);
		return squarify(items, { x: 0, y: 0, w: 160, h: 100 });
	}, [groups]);
	if (groups.length === 0) {
		return (
			<div className="pn-tile-map" style={{ display: "grid", placeItems: "center" }}>
				{knight}
			</div>
		);
	}
	return (
		<div className={`pn-tile-map${showLabels ? " pn-tile-map-detail" : ""}`} aria-hidden="true">
			{placed.map((c) => (
				<u
					key={c.g.key}
					className={`pn-t${groupLevel(c.g)}${hot && c.g.package_name === hot ? " pn-go" : ""}`}
					style={{
						left: `${(c.x / 160) * 100}%`,
						top: `${c.y}%`,
						width: `calc(${(c.w / 160) * 100}% - 2px)`,
						height: `calc(${c.h}% - 2px)`,
					}}
				>
					{showLabels && c.w * c.h >= 900 && (
						<span className="pn-map-label">
							<b>{c.g.package_name}</b>
							<em>{countLabel(c.g.finding_count, "advisory", "advisories")}</em>
						</span>
					)}
				</u>
			))}
		</div>
	);
}

/** Status label that reads as a sentence rather than a colored chip. */
export function stateWords(value: string): string {
	switch (value) {
		case "pr_opened":
			return "Pull request open";
		case "proposed":
			return "Waiting for you";
		case "queued":
			return "Queued";
		case "running":
			return "Running";
		case "approved":
			return "Approved";
		case "rejected":
			return "Rejected";
		case "failed":
			return "Failed";
		case "succeeded":
			return "Finished";
		case "pending":
			return "Pending";
		default:
			return value.replaceAll("_", " ");
	}
}
