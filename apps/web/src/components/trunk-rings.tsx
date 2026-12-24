import { Link } from "react-router-dom";
import type { ResponseOf } from "../lib/api";

type Project = ResponseOf<"/reports/portfolio", "get">["projects"][number];

const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const;
const TAU = Math.PI * 2;

/** Arc along a slightly irregular circle, so rings read as growth rings. */
function ringPath(radius: number, from: number, to: number) {
	const steps = Math.max(2, Math.ceil((to - from) * 72));
	let d = "";
	for (let i = 0; i <= steps; i++) {
		const a = (from + ((to - from) * i) / steps) * TAU - Math.PI / 2;
		const r = radius * (1 + 0.02 * Math.sin(3 * a + 0.6) + 0.012 * Math.sin(5 * a + 1.9));
		d += `${i ? "L" : "M"}${(160 + r * Math.cos(a)).toFixed(1)} ${(160 + r * Math.sin(a)).toFixed(1)}`;
	}
	return d;
}

/**
 * Trunk section: one ring per repository, riskiest outermost. Ring thickness is
 * package count; the coloured arc is that repository's findings by severity,
 * on one shared scale.
 */
export function TrunkRings({
	projects,
	active,
	onActive,
}: {
	projects: Project[];
	active: string | null;
	onActive: (id: string | null) => void;
}) {
	const rings = projects.slice(0, 8);
	const maxFindings = Math.max(1, ...rings.map((p) => p.finding_count));
	const maxPackages = Math.max(1, ...rings.map((p) => p.package_count));
	const step = Math.min(18, 118 / Math.max(1, rings.length));
	return (
		<div className="trunk">
			<svg viewBox="0 0 320 320" className="trunk-svg" aria-hidden="true">
				<path d={`${ringPath(151, 0, 1)}Z`} className="trunk-bark" />
				{rings.map((p, i) => {
					const radius = 138 - i * step;
					const width = step * (0.3 + 0.5 * Math.sqrt(p.package_count / maxPackages));
					let at = 0;
					return (
						<g
							key={p.project_id}
							className="trunk-ring"
							data-dim={active !== null && active !== p.project_id ? true : undefined}
							onMouseEnter={() => onActive(p.project_id)}
							onMouseLeave={() => onActive(null)}
						>
							<path d={`${ringPath(radius, 0, 1)}Z`} className="trunk-track" strokeWidth={width} />
							{SEVERITIES.map((sev) => {
								if (p[sev] === 0) return null;
								const from = at;
								at += (p[sev] / maxFindings) * 0.92;
								return (
									<path
										key={sev}
										d={ringPath(radius, from, at)}
										fill="none"
										stroke={`var(--sev-${sev})`}
										strokeWidth={width}
									/>
								);
							})}
						</g>
					);
				})}
				<circle cx="160" cy="160" r="7" className="trunk-pith" />
			</svg>
			<ol className="trunk-key">
				{rings.map((p) => (
					<li key={p.project_id}>
						<Link
							to={`/projects/${p.project_id}`}
							data-active={active === p.project_id || undefined}
							onMouseEnter={() => onActive(p.project_id)}
							onMouseLeave={() => onActive(null)}
							onFocus={() => onActive(p.project_id)}
							onBlur={() => onActive(null)}
						>
							<span className="trunk-repo">{p.repo_full_name}</span>
							<span className="trunk-num num">
								{!p.scanned ? "not scanned" : p.finding_count === 0 ? "clean" : p.finding_count}
							</span>
							<span className="trunk-pkgs num">{p.package_count.toLocaleString()} packages</span>
						</Link>
					</li>
				))}
			</ol>
		</div>
	);
}
