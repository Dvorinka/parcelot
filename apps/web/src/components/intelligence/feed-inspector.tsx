import type { ReactNode } from "react";
import { ExternalLink } from "lucide-react";
import { shortSHA } from "../../lib/format";
import { Severity } from "../findings";
import { EPSSMeter } from "../telemetry";
import { ButtonLink, CopyButton, KV, Notice, SlideDrawer, Tag, Time } from "../ui";
import { distributionTone, hostLabel, safeHttpURL, type FeedItem } from "./model";
import { CWETag } from "./cwe-tag";

export function feedItemHeadline(item: FeedItem): string {
	if (item.vulnerability_name) return item.vulnerability_name;
	if (item.vendor_project && item.product) return `${item.vendor_project} · ${item.product}`;
	if (item.product) return item.product;
	if (item.vendor_project) return item.vendor_project;
	if (item.notes) {
		const singleLine = item.notes.replace(/\s+/g, " ").trim();
		return singleLine.length > 140 ? `${singleLine.slice(0, 137)}…` : singleLine;
	}
	return "";
}

export function FeedItemInspectorDrawer({
	item,
	onClose,
}: {
	item: FeedItem | null;
	onClose: () => void;
}) {
	const originHref = safeHttpURL(item?.source_upstream_url);
	const evidenceHref = safeHttpURL(item?.evidence_url);
	const refLinks = (item?.reference_urls ?? [])
		.map((u) => safeHttpURL(u))
		.filter((u): u is string => u !== null);
	const provenanceRows: [string, ReactNode][] = item
		? [
				[
					"Mirror",
					<span key="mirror">
						<strong>{item.source_name || item.source_key}</strong>{" "}
						<code className="muted text-[12px]">({item.source_key})</code>
					</span>,
				],
				...(originHref
					? ([
							[
								"Upstream origin",
								<a
									key="origin"
									className="link mono text-[12px] inline-flex items-center gap-1 break-all"
									href={originHref}
									target="_blank"
									rel="noreferrer"
								>
									{originHref}
									<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
								</a>,
							],
						] as [string, ReactNode][])
					: []),
				["License", item.source_license || "unspecified"],
				["Attribution", item.source_attribution || "unspecified"],
				[
					"Distribution",
					<Tag key="dist" tone={distributionTone(item.redistribution_class)}>
						{item.redistribution_class.replaceAll("_", " ")}
					</Tag>,
				],
				...(item.upstream_revision
					? ([["Upstream revision", <code key="rev">{item.upstream_revision}</code>]] as [
							string,
							ReactNode,
						][])
					: []),
				...(item.raw_sha256
					? ([
							[
								"Record SHA-256",
								<span key="sha" className="row-actions">
									<code>{shortSHA(item.raw_sha256, 16)}</code>
									<CopyButton value={item.raw_sha256} label="Copy hash" />
								</span>,
							],
						] as [string, ReactNode][])
					: []),
				...(item.date_added
					? ([["Date added", <Time key="added" value={item.date_added} />]] as [
							string,
							ReactNode,
						][])
					: []),
				...(item.due_date
					? ([["KEV due date", <Time key="due" value={item.due_date} />]] as [string, ReactNode][])
					: []),
				...(item.upstream_modified_at
					? ([["Upstream modified", <Time key="mod" value={item.upstream_modified_at} />]] as [
							string,
							ReactNode,
						][])
					: []),
			]
		: [];

	return (
		<SlideDrawer
			open={item !== null}
			onClose={onClose}
			testId="feed-item-inspector-drawer"
			title={
				item ? (
					<span className="inline-flex items-center gap-2 flex-wrap">
						<span className="mono">{item.external_id}</span>
						{item.severity && <Severity value={item.severity} />}
						{item.kev_exploited && <Tag tone="err">CISA KEV</Tag>}
					</span>
				) : (
					"Advisory item"
				)
			}
			subtitle={
				item && (
					<>
						{item.source_name || item.source_key}
						{item.source_license ? ` · ${item.source_license}` : ""}
					</>
				)
			}
		>
			{item && (
				<>
					<div className="figures">
						<div className="figure">
							<span>Severity</span>
							<strong className="figure-text">
								{item.severity ? (
									<Severity value={item.severity} />
								) : (
									<span className="muted">—</span>
								)}
							</strong>
						</div>
						<div className="figure">
							<span>EPSS</span>
							<strong className="figure-text">
								{item.epss_score !== null && item.epss_score !== undefined ? (
									<EPSSMeter score={item.epss_score} percentile={item.epss_percentile} />
								) : (
									<span className="muted">—</span>
								)}
							</strong>
						</div>
						<div className="figure" data-tone={item.matched_findings > 0 ? "warn" : undefined}>
							<span>Repo findings</span>
							<strong>{item.matched_findings.toLocaleString()}</strong>
						</div>
						<div className="figure">
							<span>Affected repos</span>
							<strong>{item.matched_projects.toLocaleString()}</strong>
						</div>
					</div>

					{(item.vulnerability_name || item.vendor_project || item.product) && (
						<div className="stack-xs">
							{item.vulnerability_name && (
								<div className="text-[14px] font-semibold">{item.vulnerability_name}</div>
							)}
							{(item.vendor_project || item.product) && (
								<div className="muted text-[13px]">
									{[item.vendor_project, item.product].filter(Boolean).join(" · ")}
								</div>
							)}
						</div>
					)}

					{item.aliases.length > 0 && (
						<div className="row-actions">
							{item.aliases.map((al) => (
								<Tag key={al}>{al}</Tag>
							))}
						</div>
					)}

					{(item.cwes ?? []).length > 0 && (
						<div className="stack-xs">
							<div className="section-label">Weakness classification (CWE)</div>
							<div className="row-actions">
								{(item.cwes ?? []).map((cwe) => (
									<CWETag key={cwe} cwe={cwe} />
								))}
							</div>
						</div>
					)}

					{item.required_action && (
						<Notice tone="warn">
							<strong>Required action:</strong> {item.required_action}
						</Notice>
					)}

					{item.notes && <p className="note whitespace-pre-wrap">{item.notes}</p>}

					{item.matched_project_ids.length > 0 && (
						<div className="stack-xs">
							<div className="section-label">
								Matched repositories ({item.matched_project_ids.length})
							</div>
							<div className="row-actions">
								{item.matched_project_ids.map((pid, idx) => (
									<ButtonLink key={pid} size="sm" to={`/projects/${pid}`}>
										{item.matched_project_names[idx] ?? shortSHA(pid, 8)}
									</ButtonLink>
								))}
								<ButtonLink
									size="sm"
									variant="primary"
									to={`/vulnerabilities?q=${encodeURIComponent(
										item.external_id.startsWith("NEWS-") && item.aliases.length > 0
											? (item.aliases[0] ?? item.external_id)
											: item.external_id,
									)}`}
								>
									Triage in Vulnerabilities
								</ButtonLink>
							</div>
						</div>
					)}

					<div className="stack-xs">
						<div className="section-label">Source provenance</div>
						<KV rows={provenanceRows} />
					</div>

					{(evidenceHref || refLinks.length > 0) && (
						<div className="stack-xs">
							<div className="section-label">Upstream evidence &amp; references</div>
							<div className="row-actions">
								{evidenceHref && (
									<a className="btn btn-sm" href={evidenceHref} target="_blank" rel="noreferrer">
										Primary advisory ({item.source_key})
										<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
									</a>
								)}
								{refLinks.slice(0, 12).map((refHref) => (
									<a
										key={refHref}
										className="link text-[12.5px] inline-flex items-center gap-1"
										href={refHref}
										target="_blank"
										rel="noreferrer"
										title={refHref}
									>
										{hostLabel(refHref)}
										<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
									</a>
								))}
							</div>
						</div>
					)}
				</>
			)}
		</SlideDrawer>
	);
}
