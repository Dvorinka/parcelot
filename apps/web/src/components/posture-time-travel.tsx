import { useEffect, useMemo, useState } from "react";
import type { ResponseOf } from "../lib/api";

export type PostureSnapshot = ResponseOf<"/board/bootstrap", "get">["trends"]["snapshots"][number];

type Metric = {
	key: "total_findings" | "critical" | "high" | "kev_count" | "fixable_count";
	label: string;
};

const METRICS: Metric[] = [
	{ key: "total_findings", label: "Findings" },
	{ key: "critical", label: "Critical" },
	{ key: "high", label: "High" },
	{ key: "kev_count", label: "KEV" },
	{ key: "fixable_count", label: "Fixable" },
];

function deltaText(value: number): string {
	if (value === 0) return "0";
	return value > 0 ? `+${value.toLocaleString()}` : value.toLocaleString();
}

/**
 * Compare any recorded posture snapshot with the latest one. Native range
 * input keeps keyboard support (arrows, Home, End) and text/table equivalents.
 */
export function PostureTimeTravel({ snapshots }: { snapshots: PostureSnapshot[] }) {
	const sorted = useMemo(
		() =>
			[...snapshots].sort(
				(a, b) =>
					a.snapshot_date.localeCompare(b.snapshot_date) ||
					a.captured_at.localeCompare(b.captured_at),
			),
		[snapshots],
	);
	const latest = sorted[sorted.length - 1];
	const [selectedDate, setSelectedDate] = useState<string | null>(null);

	useEffect(() => {
		setSelectedDate(null);
	}, [latest?.snapshot_date, sorted.length]);

	const selectedIndex = (() => {
		if (sorted.length === 0) return 0;
		if (selectedDate) {
			const idx = sorted.findIndex((s) => s.snapshot_date === selectedDate);
			if (idx >= 0) return idx;
		}
		return sorted.length - 1;
	})();
	const selected = sorted[selectedIndex];

	if (sorted.length === 0) {
		return (
			<div className="posture-travel" data-testid="posture-time-travel">
				<label className="posture-travel-label" htmlFor="posture-travel-range">
					Compare snapshot date
				</label>
				<input
					id="posture-travel-range"
					type="range"
					className="posture-travel-range"
					min={0}
					max={0}
					step={1}
					value={0}
					disabled
					aria-label="Posture snapshot date"
					aria-valuetext="No snapshots recorded"
				/>
				<p className="note">
					No posture snapshots captured yet. Capture a snapshot to start comparing posture over
					time.
				</p>
			</div>
		);
	}

	if (sorted.length === 1 && selected && latest) {
		return (
			<div className="posture-travel" data-testid="posture-time-travel">
				<label className="posture-travel-label" htmlFor="posture-travel-range">
					Compare snapshot date
				</label>
				<div className="posture-travel-head">
					<strong>{selected.snapshot_date}</strong>
					<span className="muted">latest and only snapshot</span>
				</div>
				<input
					id="posture-travel-range"
					type="range"
					className="posture-travel-range"
					min={0}
					max={0}
					step={1}
					value={0}
					disabled
					aria-label="Posture snapshot date"
					aria-valuetext={`${selected.snapshot_date}: ${selected.total_findings.toLocaleString()} findings`}
					aria-describedby="posture-travel-summary"
				/>
				<p className="note" id="posture-travel-summary">
					One snapshot recorded: {selected.total_findings.toLocaleString()} findings (
					{selected.critical.toLocaleString()} critical, {selected.high.toLocaleString()} high,{" "}
					{selected.kev_count.toLocaleString()} KEV). A comparison needs at least two snapshots.
				</p>
			</div>
		);
	}

	if (!selected || !latest) return null;
	const isLatest =
		selected.snapshot_date === latest.snapshot_date && selectedIndex === sorted.length - 1;
	const summaryText = isLatest
		? `Showing the latest snapshot for ${latest.snapshot_date}: ${latest.total_findings.toLocaleString()} findings, ${latest.critical.toLocaleString()} critical, ${latest.high.toLocaleString()} high, ${latest.kev_count.toLocaleString()} KEV. Move the slider to compare an earlier snapshot.`
		: `Selected ${selected.snapshot_date}: ${selected.total_findings.toLocaleString()} findings. Latest ${latest.snapshot_date}: ${latest.total_findings.toLocaleString()} findings.`;

	return (
		<div className="posture-travel" data-testid="posture-time-travel">
			<label className="posture-travel-label" htmlFor="posture-travel-range">
				Compare snapshot date
			</label>
			<div className="posture-travel-head">
				<strong>{selected.snapshot_date}</strong>
				<span className="muted">
					{isLatest ? "latest snapshot" : `compared with latest ${latest.snapshot_date}`}
				</span>
			</div>
			<input
				id="posture-travel-range"
				type="range"
				className="posture-travel-range"
				min={0}
				max={sorted.length - 1}
				step={1}
				value={selectedIndex}
				aria-label="Posture snapshot date"
				aria-valuetext={`${selected.snapshot_date}: ${selected.total_findings.toLocaleString()} findings, ${selected.critical.toLocaleString()} critical, ${selected.high.toLocaleString()} high, ${selected.kev_count.toLocaleString()} KEV`}
				aria-describedby="posture-travel-summary"
				onChange={(e) => {
					const idx = Number(e.target.value);
					const next = sorted[Math.min(Math.max(idx, 0), sorted.length - 1)];
					setSelectedDate(next?.snapshot_date ?? null);
				}}
			/>
			<p className="posture-travel-summary" id="posture-travel-summary" aria-live="polite">
				{summaryText}
			</p>
			<table className="posture-compare">
				<caption className="sr-only">
					Selected snapshot {selected.snapshot_date} compared with latest snapshot{" "}
					{latest.snapshot_date}
				</caption>
				<thead>
					<tr>
						<th scope="col">Metric</th>
						<th scope="col">Selected</th>
						<th scope="col">Latest</th>
						<th scope="col" title="Latest snapshot minus selected snapshot">
							Latest - selected
						</th>
					</tr>
				</thead>
				<tbody>
					{METRICS.map((metric) => {
						const from = selected[metric.key];
						const to = latest[metric.key];
						return (
							<tr key={metric.key}>
								<th scope="row">{metric.label}</th>
								<td className="num">{from.toLocaleString()}</td>
								<td className="num">{to.toLocaleString()}</td>
								<td className="num">{deltaText(to - from)}</td>
							</tr>
						);
					})}
				</tbody>
			</table>
		</div>
	);
}
