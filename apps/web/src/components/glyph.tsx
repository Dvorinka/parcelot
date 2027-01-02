/* Navigation icons, cut from the same rectangles as the mark. 16px grid: x, y, w, h. */
const GLYPHS = {
	board: [
		[1, 1, 8, 8],
		[10, 1, 5, 5],
		[10, 7, 5, 8],
		[1, 10, 8, 5],
	],
	projects: [
		[1, 2, 6, 3],
		[1, 6, 14, 8],
	],
	vulnerabilities: [
		[6, 1, 4, 9],
		[6, 11, 4, 4],
	],
	intelligence: [
		[1, 10, 4, 5],
		[6, 6, 4, 9],
		[11, 1, 4, 14],
	],
	dependencies: [
		[5, 1, 6, 5],
		[7, 7, 2, 2],
		[1, 10, 6, 5],
		[9, 10, 6, 5],
	],
	scans: [
		[1, 1, 5, 2],
		[1, 3, 2, 3],
		[10, 1, 5, 2],
		[13, 3, 2, 3],
		[1, 13, 5, 2],
		[1, 10, 2, 3],
		[10, 13, 5, 2],
		[13, 10, 2, 3],
		[5, 7, 6, 2],
	],
	sbom: [
		[1, 1, 9, 2.5],
		[1, 5, 14, 2.5],
		[1, 9, 6, 2.5],
		[8, 9, 7, 2.5],
		[1, 13, 11, 2],
	],
	updates: [
		[7, 1, 2, 2],
		[5, 3, 6, 2],
		[3, 5, 10, 2],
		[6, 8, 4, 7],
	],
	agents: [
		[7, 1, 2, 2],
		[2, 4, 12, 3],
		[2, 7, 3, 3],
		[7, 7, 2, 3],
		[11, 7, 3, 3],
		[2, 10, 12, 4],
	],
	jobs: [
		[1, 2, 3, 3],
		[5, 2, 10, 3],
		[1, 6.5, 3, 3],
		[5, 6.5, 10, 3],
		[1, 11, 3, 3],
		[5, 11, 6, 3],
	],
	integrations: [
		[4, 1, 2, 4],
		[10, 1, 2, 4],
		[2, 6, 12, 4],
		[6, 11, 4, 4],
	],
	notifications: [
		[6, 1, 4, 2],
		[4, 4, 8, 6],
		[2, 11, 12, 2],
		[6, 14, 4, 1.5],
	],
	connect: [
		[1, 3, 5, 3],
		[10, 3, 5, 3],
		[7, 1, 2, 6],
		[7, 9, 2, 6],
	],
	settings: [
		[1, 3, 8, 2],
		[10, 1, 3, 6],
		[14, 3, 1, 2],
		[1, 11, 2, 2],
		[4, 9, 3, 6],
		[8, 11, 7, 2],
	],
	shield: [
		[3, 1, 10, 2],
		[2, 3, 12, 6],
		[4, 9, 8, 3],
		[6, 12, 4, 3],
	],
	watchtower: [
		[7, 1, 2, 2],
		[5, 4, 6, 2],
		[4, 7, 8, 2],
		[3, 10, 10, 2],
		[1, 13, 14, 2],
	],
	rail: [
		[1, 2, 4, 12],
		[6, 2, 9, 12],
	],
	security: [
		[3, 1, 10, 2],
		[2, 3, 12, 6],
		[4, 9, 8, 3],
		[6, 12, 4, 3],
	],
	crypto: [
		[5, 1, 6, 4],
		[3, 5, 10, 9],
		[7, 8, 2, 3],
	],
} satisfies Record<string, [number, number, number, number][]>;

export type GlyphName = keyof typeof GLYPHS;

export function Glyph({ name, size = 16 }: { name: GlyphName; size?: number }) {
	return (
		<svg
			className="glyph"
			width={size}
			height={size}
			viewBox="0 0 16 16"
			fill="currentColor"
			aria-hidden="true"
		>
			{GLYPHS[name].map(([x, y, w, h]) => (
				<rect key={`${x}-${y}`} x={x} y={y} width={w} height={h} />
			))}
		</svg>
	);
}
