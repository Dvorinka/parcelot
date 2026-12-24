import { useEffect, useRef } from "react";

export const BRAND = "Parcelot";

type Point = [number, number];
type Rect = [x: number, y: number, w: number, h: number];

/* The mark is one silhouette cut by a treemap. Mirrored in docs/brand/mark.svg. */
function bezier(a: Point, b: Point, c: Point, d: Point): Point[] {
	return Array.from({ length: 20 }, (_, i) => {
		const t = (i + 1) / 20;
		const u = 1 - t;
		const at = (j: 0 | 1) =>
			u ** 3 * a[j] + 3 * u * u * t * b[j] + 3 * u * t * t * c[j] + t ** 3 * d[j];
		return [at(0), at(1)];
	});
}

const SILHOUETTE: Point[] = [
	[100, 16],
	[114, 36],
	[130, 10],
	[150, 42],
	...bezier([150, 42], [192, 58], [214, 104], [212, 204]),
	[68, 204],
	...bezier([68, 204], [68, 168], [92, 152], [118, 122]),
	[88, 134],
	[68, 154],
	[44, 152],
	[24, 130],
	[32, 104],
	[74, 60],
	[94, 40],
];

/** Sutherland-Hodgman: the part of the silhouette inside one rectangle. */
function clip([x, y, w, h]: Rect): Point[] {
	const edges: [axis: 0 | 1, value: number, sign: 1 | -1][] = [
		[0, x, 1],
		[0, x + w, -1],
		[1, y, 1],
		[1, y + h, -1],
	];
	return edges.reduce<Point[]>((poly, [axis, value, sign]) => {
		const out: Point[] = [];
		poly.forEach((b, i) => {
			const a = poly.at(i - 1)!;
			const aIn = (a[axis] - value) * sign >= 0;
			const bIn = (b[axis] - value) * sign >= 0;
			if (aIn !== bIn) {
				const t = (value - a[axis]) / (b[axis] - a[axis]);
				out.push([a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1])]);
			}
			if (bIn) out.push(b);
		});
		return out;
	}, SILHOUETTE);
}

type Piece = { d: string; mid: Point; coral?: boolean };

function piece(rect: Rect, extra: { eye?: string; coral?: boolean } = {}): Piece {
	const poly = clip(rect);
	const xs = poly.map((p) => p[0]);
	const ys = poly.map((p) => p[1]);
	return {
		d: `M${poly.map((p) => p.map((n) => n.toFixed(1)).join(" ")).join("L")}Z${extra.eye ?? ""}`,
		mid: [(Math.min(...xs) + Math.max(...xs)) / 2, (Math.min(...ys) + Math.max(...ys)) / 2],
		coral: extra.coral,
	};
}

const BASE: Piece = { d: "M52 214H224V232H52Z", mid: [138, 223] };
const FULL: Piece[] = [
	piece([0, 0, 68, 100]),
	piece([0, 108, 68, 54]),
	piece([76, 0, 70, 162], { eye: "M88 74L116 66L112 86Z" }),
	piece([154, 0, 90, 90]),
	piece([154, 98, 90, 44], { coral: true }),
	piece([0, 170, 104, 42]),
	piece([112, 170, 34, 42]),
	piece([154, 150, 24, 62]),
	piece([186, 150, 60, 62]),
	BASE,
];
/** Under 24px the thin cuts would blur, so the mark drops to four pieces. */
const SMALL: Piece[] = [
	piece([0, 0, 144, 212], { eye: "M84 74L118 62L113 90Z" }),
	piece([158, 0, 82, 84]),
	piece([158, 96, 82, 50], { coral: true }),
	piece([158, 158, 82, 54]),
	BASE,
];

/**
 * The knight. Its pieces slide away from the cursor, like the hero on the landing page.
 * They react to the pointer anywhere inside the nearest `data-knight-field` ancestor.
 * `calm` drops the coral piece: use it where there is nothing to do (empty, clean).
 */
export function Knight({
	size,
	title,
	calm = false,
	still = false,
	className = "",
}: {
	size?: number;
	title?: string;
	calm?: boolean;
	still?: boolean;
	className?: string;
}) {
	const ref = useRef<SVGSVGElement>(null);
	const pieces = size && size < 24 ? SMALL : FULL;

	useEffect(() => {
		const svg = ref.current;
		if (!svg || still || !matchMedia("(hover: hover) and (pointer: fine)").matches) return;
		if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
		const field = svg.closest<HTMLElement | SVGSVGElement>("[data-knight-field]") ?? svg;
		const paths = [...svg.querySelectorAll<SVGPathElement>("path")];
		const offsets: Point[] = paths.map(() => [0, 0]);
		let mouse: Point | null = null;
		let raf = 0;
		const frame = () => {
			raf = 0;
			const box = svg.getBoundingClientRect();
			const scale = box.width / 212;
			if (!scale) return;
			// Small marks get a wider reach and a longer push so the motion stays visible.
			const reach = Math.max(80, 26 / scale);
			const push = Math.min(24, Math.max(13, 3.2 / scale));
			let moving = false;
			paths.forEach((path, i) => {
				let want: Point = [0, 0];
				if (mouse) {
					const dx = pieces[i]!.mid[0] - ((mouse[0] - box.left) / scale + 16);
					const dy = pieces[i]!.mid[1] - ((mouse[1] - box.top) / scale + 6);
					const dist = Math.hypot(dx, dy) || 1;
					const force = push * Math.exp(-((dist / reach) ** 2));
					want = [(dx / dist) * force, (dy / dist) * force];
				}
				const now = offsets[i]!;
				now[0] += (want[0] - now[0]) * 0.16;
				now[1] += (want[1] - now[1]) * 0.16;
				if (Math.hypot(want[0] - now[0], want[1] - now[1]) > 0.05) moving = true;
				path.style.transform = `translate(${now[0].toFixed(2)}px, ${now[1].toFixed(2)}px)`;
			});
			if (moving) kick();
		};
		const kick = () => {
			if (!raf) raf = requestAnimationFrame(frame);
		};
		const move: EventListener = (e) => {
			if (!(e instanceof PointerEvent) || e.pointerType === "touch") return;
			mouse = [e.clientX, e.clientY];
			kick();
		};
		const leave = () => {
			mouse = null;
			kick();
		};
		field.addEventListener("pointermove", move);
		field.addEventListener("pointerleave", leave);
		return () => {
			cancelAnimationFrame(raf);
			field.removeEventListener("pointermove", move);
			field.removeEventListener("pointerleave", leave);
		};
	}, [pieces, still]);

	return (
		<svg
			ref={ref}
			className={`knight ${className}`}
			width={size}
			height={size}
			viewBox="16 6 212 228"
			role={title ? "img" : undefined}
			aria-label={title}
			aria-hidden={title ? undefined : true}
		>
			{pieces.map((p) => (
				<path
					key={p.d}
					d={p.d}
					fillRule="evenodd"
					className={p.coral && !calm ? "knight-coral" : undefined}
				/>
			))}
		</svg>
	);
}

export function BrandMark({ size = 24, title }: { size?: number; title?: string }) {
	return <Knight size={size} title={title} className="mark" />;
}
