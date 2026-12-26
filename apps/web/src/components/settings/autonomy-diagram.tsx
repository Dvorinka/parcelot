import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
	CONTROL_LABELS,
	groupByLayer,
	isInside,
	layerLabel,
	truncateLabel,
	type AutonomyItem,
	type LayerGroup,
} from "./autonomy-model";

type PlacedNode = {
	item: AutonomyItem;
	x: number;
	y: number;
	w: number;
	h: number;
};

type PlacedHeader = {
	layer: string;
	label: string;
	count: number;
	x: number;
	y: number;
};

type SummaryBox = {
	layer: string;
	label: string;
	count: number;
	x: number;
	y: number;
	w: number;
	h: number;
};

type EdgePath = {
	d: string;
	kind: "external" | "internal";
	marker?: boolean;
};

type FrameRect = {
	x: number;
	y: number;
	w: number;
	h: number;
	kind: "external" | "inside" | "data";
};

type ColumnTitle = {
	x: number;
	countX: number;
	y: number;
	label: string;
	count: number;
};

type DiagramLayout = {
	width: number;
	height: number;
	nodes: PlacedNode[];
	headers: PlacedHeader[];
	summaries: SummaryBox[];
	edges: EdgePath[];
	frames: FrameRect[];
	titles: ColumnTitle[];
	empty: boolean;
};

const NODE_H = 34;
const NODE_GAP = 6;
const GROUP_HEADER_H = 18;
const GROUP_GAP = 10;
const SECTION_GAP = 34;

function layoutSection(
	groups: LayerGroup[],
	x: number,
	startY: number,
	w: number,
): {
	nodes: PlacedNode[];
	headers: PlacedHeader[];
	endY: number;
	groupRanges: { layer: string; firstY: number; lastY: number; centerY: number }[];
} {
	const nodes: PlacedNode[] = [];
	const headers: PlacedHeader[] = [];
	const groupRanges: { layer: string; firstY: number; lastY: number; centerY: number }[] = [];
	let y = startY;
	for (const group of groups) {
		headers.push({
			layer: group.layer,
			label: group.label,
			count: group.items.length,
			x,
			y,
		});
		y += GROUP_HEADER_H;
		const firstY = y;
		for (const item of group.items) {
			nodes.push({ item, x, y, w, h: NODE_H });
			y += NODE_H + NODE_GAP;
		}
		const lastY = y - NODE_GAP;
		groupRanges.push({
			layer: group.layer,
			firstY,
			lastY,
			centerY: (firstY + lastY) / 2,
		});
		y += GROUP_GAP;
	}
	return { nodes, headers, endY: Math.max(startY, y - GROUP_GAP), groupRanges };
}

function buildLayout(items: AutonomyItem[], width: number): DiagramLayout {
	const external = items.filter((item) => !isInside(item));
	const local = items.filter(isInside);
	const externalGroups = groupByLayer(external);
	const localGroups = groupByLayer(local);
	const empty = external.length === 0 && local.length === 0;

	if (width < 640) {
		const pad = 10;
		const frameW = Math.max(120, width - pad * 2);
		const x = pad;
		const frames: FrameRect[] = [];
		const titles: ColumnTitle[] = [];
		const edges: EdgePath[] = [];
		const nodes: PlacedNode[] = [];
		const headers: PlacedHeader[] = [];
		const summaries: SummaryBox[] = [];

		let y = pad;
		// External boundary frame
		const extStart = y;
		titles.push({
			x: x + 10,
			countX: x + frameW - 10,
			y: y + 18,
			label: "External boundary",
			count: external.length,
		});
		y += 30;
		const extSection = layoutSection(externalGroups, x + 10, y, frameW - 20);
		nodes.push(...extSection.nodes);
		headers.push(...extSection.headers);
		y = extSection.endY + 12;
		frames.push({ x, y: extStart, w: frameW, h: y - extStart, kind: "external" });

		// Connector external -> inside
		const extBottom = y;
		if (external.length > 0 && local.length > 0) {
			edges.push({
				d: `M ${width / 2} ${extBottom} L ${width / 2} ${extBottom + SECTION_GAP - 4}`,
				kind: "external",
				marker: true,
			});
		}
		y += SECTION_GAP;

		// Inside Parcelot frame
		const insideStart = y;
		titles.push({
			x: x + 10,
			countX: x + frameW - 10,
			y: y + 18,
			label: "Inside Parcelot",
			count: local.length,
		});
		y += 30;
		const insideSection = layoutSection(localGroups, x + 10, y, frameW - 20);
		nodes.push(...insideSection.nodes);
		headers.push(...insideSection.headers);
		y = insideSection.endY + 12;
		frames.push({ x, y: insideStart, w: frameW, h: y - insideStart, kind: "inside" });

		// Connector inside -> data/control
		const insideBottom = y;
		if (local.length > 0) {
			edges.push({
				d: `M ${width / 2} ${insideBottom} L ${width / 2} ${insideBottom + SECTION_GAP - 4}`,
				kind: "internal",
				marker: true,
			});
		}
		y += SECTION_GAP;

		// Data & control summary frame
		const dataStart = y;
		titles.push({
			x: x + 10,
			countX: x + frameW - 10,
			y: y + 18,
			label: "Data & control",
			count: local.length,
		});
		y += 30;
		if (localGroups.length === 0) {
			summaries.push({
				layer: "none",
				label: "No local components in this filter",
				count: 0,
				x: x + 10,
				y,
				w: frameW - 20,
				h: 36,
			});
			y += 36 + 8;
		} else {
			for (const group of localGroups) {
				summaries.push({
					layer: group.layer,
					label: group.label,
					count: group.items.length,
					x: x + 10,
					y,
					w: frameW - 20,
					h: 36,
				});
				y += 36 + 8;
			}
		}
		y = y - 8 + 12;
		frames.push({ x, y: dataStart, w: frameW, h: y - dataStart, kind: "data" });

		return {
			width,
			height: y + pad,
			nodes,
			headers,
			summaries,
			edges,
			frames,
			titles,
			empty,
		};
	}

	const pad = 14;
	const colGap = 30;
	const headerH = 34;
	const usable = Math.max(480, width - pad * 2 - colGap * 2);
	const colW = usable / 3;
	const x1 = pad;
	const x2 = x1 + colW + colGap;
	const x3 = x2 + colW + colGap;
	const contentStart = pad + headerH;

	const extSection = layoutSection(externalGroups, x1, contentStart, colW);
	const insideSection = layoutSection(localGroups, x2, contentStart, colW);

	const summaries: SummaryBox[] = [];
	let summaryY = contentStart;
	if (localGroups.length === 0) {
		summaries.push({
			layer: "none",
			label: "No local components in this filter",
			count: 0,
			x: x3,
			y: summaryY,
			w: colW,
			h: 40,
		});
		summaryY += 48;
	} else {
		for (const group of localGroups) {
			summaries.push({
				layer: group.layer,
				label: group.label,
				count: group.items.length,
				x: x3,
				y: summaryY,
				w: colW,
				h: 40,
			});
			summaryY += 48;
		}
	}
	const summaryEnd = summaryY - 8;

	const nodes = [...extSection.nodes, ...insideSection.nodes];
	const headers = [...extSection.headers, ...insideSection.headers];
	const edges: EdgePath[] = [];

	// External boundary bus -> Inside Parcelot boundary
	if (extSection.nodes.length > 0 && insideSection.nodes.length > 0) {
		const midX = x1 + colW + colGap / 2;
		const ys = extSection.nodes.map((n) => n.y + n.h / 2);
		const minY = Math.min(...ys);
		const maxY = Math.max(...ys);
		for (const node of extSection.nodes) {
			const py = node.y + node.h / 2;
			edges.push({
				d: `M ${node.x + node.w} ${py} L ${midX} ${py}`,
				kind: "external",
			});
		}
		if (maxY > minY) {
			edges.push({ d: `M ${midX} ${minY} L ${midX} ${maxY}`, kind: "external" });
		}
		const insideCenter =
			insideSection.nodes.length > 0
				? (insideSection.nodes[0]!.y +
						insideSection.nodes[0]!.h / 2 +
						insideSection.nodes[insideSection.nodes.length - 1]!.y +
						insideSection.nodes[insideSection.nodes.length - 1]!.h / 2) /
					2
				: contentStart + 16;
		edges.push({
			d: `M ${midX} ${insideCenter} L ${x2 - 2} ${insideCenter}`,
			kind: "external",
			marker: true,
		});
	}

	// Inside layer groups -> matching data/control summary box
	if (insideSection.nodes.length > 0) {
		const midX = x2 + colW + colGap / 2;
		for (const range of insideSection.groupRanges) {
			const box = summaries.find((s) => s.layer === range.layer);
			if (!box) continue;
			for (const node of insideSection.nodes.filter((n) => n.item.layer === range.layer)) {
				const py = node.y + node.h / 2;
				edges.push({
					d: `M ${node.x + node.w} ${py} L ${midX} ${py}`,
					kind: "internal",
				});
			}
			if (range.lastY > range.firstY) {
				edges.push({
					d: `M ${midX} ${range.firstY + NODE_H / 2} L ${midX} ${range.lastY - NODE_H / 2}`,
					kind: "internal",
				});
			}
			const sy = box.y + box.h / 2;
			const startY = range.centerY;
			edges.push({
				d: `M ${midX} ${startY} C ${midX} ${startY}, ${midX} ${sy}, ${box.x - 2} ${sy}`,
				kind: "internal",
				marker: true,
			});
		}
	}

	const contentEnd = Math.max(extSection.endY, insideSection.endY, summaryEnd, contentStart + 60);
	const bottom = contentEnd + pad;
	const frames: FrameRect[] = [
		{ x: x1 - 6, y: pad - 4, w: colW + 12, h: bottom - pad, kind: "external" },
		{ x: x2 - 6, y: pad - 4, w: colW + 12, h: bottom - pad, kind: "inside" },
		{ x: x3 - 6, y: pad - 4, w: colW + 12, h: bottom - pad, kind: "data" },
	];
	const titles: ColumnTitle[] = [
		{ x: x1, countX: x1 + colW, y: pad + 18, label: "External boundary", count: external.length },
		{ x: x2, countX: x2 + colW, y: pad + 18, label: "Inside Parcelot", count: local.length },
		{ x: x3, countX: x3 + colW, y: pad + 18, label: "Data & control", count: local.length },
	];

	return {
		width,
		height: bottom + pad,
		nodes,
		headers,
		summaries,
		edges,
		frames,
		titles,
		empty,
	};
}

function useContainerWidth<T extends HTMLElement>() {
	const ref = useRef<T>(null);
	const [width, setWidth] = useState(0);
	useEffect(() => {
		const el = ref.current;
		if (!el) return;
		setWidth(el.clientWidth);
		const observer = new ResizeObserver(() => {
			setWidth(el.clientWidth);
		});
		observer.observe(el);
		return () => observer.disconnect();
	}, []);
	return [ref, width] as const;
}

export function AutonomyDiagram({
	items,
	selectedId,
	onSelect,
}: {
	items: AutonomyItem[];
	selectedId: string | null;
	onSelect: (id: string | null) => void;
}) {
	const [wrapRef, measuredWidth] = useContainerWidth<HTMLDivElement>();
	const width = Math.max(280, measuredWidth || 720);
	const layout = useMemo(() => buildLayout(items, width), [items, width]);
	const titleId = useId();
	const descId = useId();
	const markerIdRef = useRef(`aut-arrow-${Math.random().toString(36).slice(2, 9)}`);
	const markerId = markerIdRef.current;
	const outsideCount = items.filter((item) => !isInside(item)).length;
	const insideCount = items.length - outsideCount;

	return (
		<div className="aut-diagram-wrap" ref={wrapRef} data-testid="autonomy-diagram-wrap">
			<svg
				className="aut-diagram"
				viewBox={`0 0 ${layout.width} ${layout.height}`}
				width={layout.width}
				height={layout.height}
				role="group"
				aria-labelledby={titleId}
				aria-describedby={descId}
				data-testid="autonomy-diagram"
			>
				<title id={titleId}>Autonomy boundary flow diagram</title>
				<desc id={descId}>
					{`Live boundary diagram: ${outsideCount} external boundary ${
						outsideCount === 1 ? "component" : "components"
					} feed into ${insideCount} ${insideCount === 1 ? "component" : "components"} inside Parcelot, which connect to local data and control. Use Tab and Enter to select a node.`}
				</desc>
				<defs>
					<marker
						id={markerId}
						viewBox="0 0 8 8"
						refX="7"
						refY="4"
						markerWidth="6"
						markerHeight="6"
						orient="auto-start-reverse"
					>
						<path className="aut-arrow-head" d="M0,0 L8,4 L0,8 z" />
					</marker>
				</defs>

				{layout.frames.map((frame) => (
					<rect
						key={`frame-${frame.kind}`}
						className={`aut-frame aut-frame-${frame.kind}`}
						x={frame.x}
						y={frame.y}
						width={frame.w}
						height={frame.h}
						rx={3}
					/>
				))}

				{layout.titles.map((title) => (
					<g key={`title-${title.label}-${title.x}`} aria-hidden="true">
						<text className="aut-col-title" x={title.x} y={title.y}>
							{title.label}
						</text>
						<text className="aut-col-count" x={title.countX} y={title.y} textAnchor="end">
							{title.count}
						</text>
					</g>
				))}

				{layout.headers.map((header) => (
					<text
						key={`header-${header.layer}-${header.x}-${header.y}`}
						className="aut-group-title"
						x={header.x}
						y={header.y + 12}
						aria-hidden="true"
					>
						{`${header.label} (${header.count})`}
					</text>
				))}

				{layout.edges.map((edge, index) => (
					<path
						key={`edge-${index}`}
						className={edge.kind === "external" ? "aut-edge" : "aut-edge-arrow"}
						d={edge.d}
						markerEnd={edge.marker ? `url(#${markerId})` : undefined}
					/>
				))}

				{layout.summaries.map((box) => (
					<g key={`summary-${box.layer}-${box.y}`} className="aut-summary">
						<rect
							className="aut-summary-box"
							x={box.x}
							y={box.y}
							width={box.w}
							height={box.h}
							rx={2}
						/>
						<text className="aut-summary-title" x={box.x + 10} y={box.y + 16}>
							{truncateLabel(box.label, Math.max(10, Math.floor((box.w - 20) / 6.2)))}
						</text>
						<text className="aut-summary-meta" x={box.x + 10} y={box.y + 30}>
							{box.count === 0
								? "0 components"
								: `${box.count} local ${box.count === 1 ? "component" : "components"}`}
						</text>
					</g>
				))}

				{layout.nodes.map((node) => {
					const { item } = node;
					const selected = selectedId === item.id;
					const isExternal = !isInside(item);
					const maxName = Math.max(8, Math.floor((node.w - 26) / 6.1));
					const maxMeta = Math.max(8, Math.floor((node.w - 26) / 5.0));
					const shownName = truncateLabel(item.name, maxName);
					const meta = `${CONTROL_LABELS[item.control]} · ${item.active ? "active" : "inactive"}`;
					const shownMeta = truncateLabel(meta, maxMeta);
					const toggle = () => onSelect(selected ? null : item.id);
					return (
						<g
							key={item.id}
							className="aut-node"
							role="button"
							tabIndex={0}
							aria-label={`${shownName}. ${shownMeta}. ${layerLabel(item.layer)}, ${isExternal ? "external boundary" : "inside Parcelot"}. Full name: ${item.name}`}
							aria-pressed={selected}
							data-testid={`autonomy-diagram-node-${item.id}`}
							data-active={item.active ? "true" : "false"}
							data-control={item.control}
							onClick={toggle}
							onKeyDown={(e) => {
								if (e.key === "Enter" || e.key === " ") {
									e.preventDefault();
									toggle();
								}
							}}
						>
							<rect
								className="aut-node-box"
								x={node.x}
								y={node.y}
								width={node.w}
								height={node.h}
								rx={2}
							/>
							<circle
								className="aut-node-dot"
								cx={node.x + 11}
								cy={node.y + 12}
								r={3}
								data-active={item.active ? "true" : "false"}
								data-control={item.control}
							/>
							<text className="aut-node-name" x={node.x + 19} y={node.y + 16}>
								{shownName}
							</text>{" "}
							<text className="aut-node-meta" x={node.x + 19} y={node.y + 28}>
								{shownMeta}
							</text>
						</g>
					);
				})}

				{layout.empty && (
					<text
						className="aut-diagram-empty"
						x={width / 2}
						y={layout.height / 2}
						textAnchor="middle"
					>
						No components match this filter.
					</text>
				)}
			</svg>
		</div>
	);
}
