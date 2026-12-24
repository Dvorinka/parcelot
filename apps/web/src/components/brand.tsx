export const BRAND = "Underbark";

/** Mandu's head: the logo mark. Geometry is mirrored in docs/brand/mark.svg. */
function Head() {
	return (
		<>
			<circle cx="24" cy="22" r="11" fill="var(--fur-2)" />
			<circle cx="24" cy="22" r="5.5" fill="var(--vest)" />
			<circle cx="62" cy="16" r="11" fill="var(--fur-2)" />
			<circle cx="62" cy="16" r="5.5" fill="var(--vest)" />
			<path
				className="mandu-tongue"
				d="M87 85C86 97 68 99 57 92"
				fill="none"
				stroke="var(--tongue)"
				strokeWidth="4.5"
				strokeLinecap="round"
				pathLength={1}
			/>
			<path
				d="M15 42C15 24 30 14 47 15C65 16 74 28 75 43C76 58 85 67 91 80C94 87 86 92 79 87C67 78 58 73 43 70C26 67 15 58 15 42Z"
				fill="var(--fur)"
			/>
			<path d="M45 41C50 31 63 32 66 44C69 58 78 68 84 78C70 71 40 60 45 41Z" fill="var(--vest)" />
		</>
	);
}

function Eye({ asleep = false }: { asleep?: boolean }) {
	return (
		<>
			{asleep ? (
				<path
					d="M50 44C53 48 59 48 62 44"
					fill="none"
					stroke="#fff"
					strokeWidth="3"
					strokeLinecap="round"
				/>
			) : (
				<g className="mandu-eye">
					<circle cx="56" cy="43" r="5.5" fill="#fff" />
					<circle cx="57.6" cy="44" r="3" fill="#1a1220" />
				</g>
			)}
			<ellipse cx="87" cy="84" rx="5.5" ry="4.6" transform="rotate(40 87 84)" fill="#1a1220" />
		</>
	);
}

export function BrandMark({ size = 24, title }: { size?: number; title?: string }) {
	return (
		<svg
			className="mark"
			width={size}
			height={size}
			viewBox="5 2 98 98"
			role={title ? "img" : "presentation"}
			aria-label={title}
			aria-hidden={title ? undefined : true}
		>
			<Head />
			<Eye />
		</svg>
	);
}

const ARMS = {
	guard: {
		arms: "M82 130C56 128 40 112 26 96M152 130C178 128 196 114 210 98",
		claws: "M22 92l-12-8M27 87l-7-13M33 85l0-14M214 94l12-8M209 89l7-13M203 87l0-14",
	},
	rest: {
		arms: "M82 132C64 146 62 168 78 184M152 132C170 146 172 168 156 184",
		claws: "M80 186l10 8M84 180l13 3M154 186l-10 8M150 180l-13 3",
	},
} as const;

/**
 * Mandu the tamandua. "guard" is the real animal's arms-out defensive stance:
 * use it for blocked or first-run states, "rest" for neutral, "asleep" for idle.
 * Never place Mandu next to a critical finding as a joke.
 */
export function Mandu({
	pose = "rest",
	size = 120,
}: {
	pose?: "rest" | "guard" | "asleep";
	size?: number;
}) {
	const limb = ARMS[pose === "guard" ? "guard" : "rest"];
	return (
		<svg className="mandu" height={size} viewBox="0 0 240 250" aria-hidden="true">
			<path
				className="mandu-tail"
				d="M150 214C206 222 226 184 208 150C200 136 184 142 190 156C200 182 178 192 148 184Z"
				fill="var(--fur-2)"
			/>
			<path
				d="M78 120C60 150 56 196 72 226C92 240 142 240 162 226C178 196 172 150 156 120Z"
				fill="var(--fur)"
			/>
			<path
				d="M80 116C64 144 62 178 70 204C88 194 96 172 98 146C106 154 126 154 134 146C136 172 146 194 164 204C172 178 170 144 154 116C132 106 102 106 80 116Z"
				fill="var(--vest)"
			/>
			<ellipse cx="86" cy="234" rx="22" ry="10" fill="var(--fur-2)" />
			<ellipse cx="148" cy="234" rx="22" ry="10" fill="var(--fur-2)" />
			<path d={limb.arms} stroke="var(--fur)" strokeWidth="22" strokeLinecap="round" fill="none" />
			<path d={limb.claws} stroke="var(--claw)" strokeWidth="5" strokeLinecap="round" />
			<g transform="translate(56 14) scale(1.22)">
				<Head />
				<Eye asleep={pose === "asleep"} />
			</g>
		</svg>
	);
}
