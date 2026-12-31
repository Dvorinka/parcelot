import { ShieldCheck } from "lucide-react";
import { Tag, type Tone } from "../ui";
import type { PortfolioFinding } from "./package-drawer";

export type EvidenceQuality = PortfolioFinding["evidence_quality"];

const VERIFICATION_META: Record<string, { label: string; tone: Tone; description: string }> = {
	verified: {
		label: "Verified",
		tone: "ok",
		description: "Independent OSV affected-range evaluation confirmed the installed version.",
	},
	corroborated: {
		label: "Corroborated",
		tone: "live",
		description:
			"An intelligence mirror matched the advisory, but no independent affected-range confirmation is recorded.",
	},
	unverified: {
		label: "Unverified",
		tone: "outline",
		description:
			"Scanner-reported only; no independent range confirmation or mirror corroboration is recorded.",
	},
	contested: {
		label: "Contested",
		tone: "warn",
		description:
			"Independent OSV affected-range evaluation says the installed version is outside the advisory range.",
	},
};

export function EvidenceQualityBadge({
	quality,
	compact = false,
}: {
	quality: EvidenceQuality;
	compact?: boolean;
}) {
	const meta = VERIFICATION_META[quality.verification] ?? {
		label: quality.verification,
		tone: "outline" as Tone,
		description: "Derived from recorded scan evidence.",
	};
	const details = [
		meta.description,
		quality.rationale,
		...(quality.counterevidence.length > 0
			? [`Counterevidence: ${quality.counterevidence.join(" ")}`]
			: []),
		...(quality.gaps.length > 0 ? [`Open gaps: ${quality.gaps.join(" ")}`] : []),
	].join(" ");
	return (
		<span
			className="inline-flex items-center gap-1.5 flex-wrap"
			title={details}
			data-testid={`evidence-quality-${quality.verification}`}
		>
			<Tag tone={meta.tone} dot={meta.tone === "live"}>
				{compact ? meta.label : `${meta.label} · L${quality.grade}`}
			</Tag>
			{compact && <span className="muted mono text-[11px]">L{quality.grade}</span>}
			{quality.counterevidence.length > 0 && (
				<Tag tone="warn" title={`${quality.counterevidence.length} counterevidence point(s)`}>
					{quality.counterevidence.length} counter
				</Tag>
			)}
		</span>
	);
}

/** Detailed, deterministic explanation of why a finding has its evidence grade. */
export function EvidenceQualityPanel({ quality }: { quality: EvidenceQuality }) {
	const meta = VERIFICATION_META[quality.verification] ?? {
		label: quality.verification,
		tone: "outline" as Tone,
		description: "Derived from recorded scan evidence.",
	};
	return (
		<div className="stack-xs" data-testid="evidence-quality-panel">
			<div className="row-actions">
				<EvidenceQualityBadge quality={quality} />
				<span className="muted text-[12px]">{meta.description}</span>
			</div>
			<div className="note text-[12.5px]">{quality.rationale}</div>
			<div className="row-actions text-[11.5px] muted" data-testid="finding-metadata-legend">
				<span>
					Finding kind <code>{quality.finding_kind}</code>
				</span>
				<span>
					Reachability tier <code>{quality.reachability_tier}</code>
				</span>
				<span>
					Finding kind and reachability tier describe evidence; they are not a severity score.
				</span>
			</div>
			{quality.counterevidence.length > 0 && (
				<div className="stack-xs">
					<div className="section-label">Counterevidence</div>
					<ul className="muted text-[12px] list-disc pl-4 space-y-0.5">
						{quality.counterevidence.map((item) => (
							<li key={item}>{item}</li>
						))}
					</ul>
				</div>
			)}
			{quality.gaps.length > 0 && (
				<div className="stack-xs">
					<div className="section-label">Open evidence gaps</div>
					<ul className="muted text-[12px] list-disc pl-4 space-y-0.5">
						{quality.gaps.map((item) => (
							<li key={item}>{item}</li>
						))}
					</ul>
				</div>
			)}
		</div>
	);
}

/** Explains the grade scale once for the findings view. */
export function EvidenceQualityLegend() {
	return (
		<div className="row-actions text-[12px] muted" data-testid="evidence-quality-legend">
			<span className="inline-flex items-center gap-1">
				<ShieldCheck size={13} strokeWidth={1.8} aria-hidden="true" />
				<strong className="font-medium text-[var(--text-2)]">Evidence quality</strong>
			</span>
			<span>
				L1 scanner only · L2 one independent check · L3 range + mirror · L4 range + mirror +
				reachable code
			</span>
			<Tag tone="warn">Contested</Tag>
			<span>means an independent range check disagrees with the advisory ID.</span>
		</div>
	);
}
