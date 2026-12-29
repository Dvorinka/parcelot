import type { ReactNode } from "react";
import { Eye, ExternalLink, RefreshCw } from "lucide-react";
import { Button, Card, KV, Notice, StatusTag, Tag, Time } from "../ui";
import {
	distributionTone,
	formatOriginLabel,
	safeHttpURL,
	sourceDefaultKind,
	type FeedKind,
	type Source,
} from "./model";

export function SourceCard({
	source,
	canSync,
	onSync,
	onBrowseFeed,
	pending,
}: {
	source: Source;
	canSync: boolean;
	onSync: (key: string) => void;
	onBrowseFeed: (key: string, defaultKind: FeedKind) => void;
	pending: boolean;
}) {
	const active = source.status === "queued" || source.status === "running";
	const originHref = safeHttpURL(source.upstream_url);
	const action = (
		<div className="actions-row">
			<Button
				size="sm"
				variant="ghost"
				disabled={source.item_count === 0}
				onClick={() => onBrowseFeed(source.key, sourceDefaultKind(source.key))}
			>
				<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
				Browse feed
			</Button>
			{canSync && (
				<Button size="sm" disabled={pending || active} onClick={() => onSync(source.key)}>
					<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
					{active ? "Syncing…" : "Sync"}
				</Button>
			)}
		</div>
	);
	const rows: [string, ReactNode][] = [];
	if (originHref) {
		rows.push([
			"Upstream URL",
			<a
				key="url"
				className="link mono text-[12px] inline-flex items-center gap-1 max-w-full min-w-0"
				href={originHref}
				target="_blank"
				rel="noreferrer"
				title={originHref}
			>
				<span className="truncate">{formatOriginLabel(originHref)}</span>
				<ExternalLink size={11} strokeWidth={1.8} className="flex-none" aria-hidden="true" />
			</a>,
		]);
	}
	rows.push(
		["Attribution", source.attribution],
		[
			"Distribution",
			<Tag key="dist" tone={distributionTone(source.redistribution_class)}>
				{source.redistribution_class.replaceAll("_", " ")}
			</Tag>,
		],
	);
	if (source.upstream_revision) {
		rows.push(["Upstream revision", <code key="rev">{source.upstream_revision}</code>]);
	}
	if (source.last_succeeded_at) {
		rows.push([
			"Last successful sync",
			<span key="sync" className="inline-flex items-center gap-2">
				<Time value={source.last_succeeded_at} />
				<Tag tone={source.stale ? "warn" : "ok"}>{source.stale ? "stale" : "fresh"}</Tag>
			</span>,
		]);
	} else {
		rows.push([
			"Last successful sync",
			<span key="sync" className="inline-flex items-center gap-2">
				<span className="muted">Never</span>
				<Tag tone="warn">stale</Tag>
			</span>,
		]);
	}
	if (source.last_finished_at && source.last_finished_at !== source.last_succeeded_at) {
		rows.push(["Last attempt", <Time key="attempt" value={source.last_finished_at} />]);
	}
	return (
		<Card title={source.name} sub={source.license} actions={action}>
			<div className="pad stack-sm">
				<div className="figures">
					<div className="figure">
						<span>Items</span>
						<strong>{source.item_count.toLocaleString()}</strong>
					</div>
					<div className="figure" data-tone={source.matched_findings > 0 ? "warn" : undefined}>
						<span>Matched findings</span>
						<strong>{source.matched_findings.toLocaleString()}</strong>
					</div>
					<div className="figure">
						<span>Matched repos</span>
						<strong>{source.matched_projects.toLocaleString()}</strong>
					</div>
					<div className="figure" data-tone={source.status === "failed" ? "err" : undefined}>
						<span>Status</span>
						<strong className="figure-text">
							<StatusTag status={source.status} />
						</strong>
					</div>
				</div>
				<KV rows={rows} />
				{source.key === "osv" && (
					<div className="note">
						Full multi-GiB upstream OSV bundle — sync manually only when extra container memory is
						allocated.
					</div>
				)}
				{source.key.startsWith("news-") && (
					<div className="note">
						Headlines match packages only through explicit CVE or GHSA IDs in the title, categories
						or summary. Parcelot never fetches the linked article or treats article prose as a
						severity claim.
					</div>
				)}
				{source.last_error && <Notice tone="err">{source.last_error}</Notice>}
			</div>
		</Card>
	);
}
