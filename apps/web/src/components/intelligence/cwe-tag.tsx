import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { api, type ResponseOf } from "../../lib/api";
import { EmptyState, KV, Notice, PageLoading, SlideDrawer, Tag } from "../ui";

type CWEResponse = ResponseOf<"/taxonomy/cwe", "get">;
type CWEEntry = CWEResponse["entries"][number];

/** Clickable CWE tag that opens the embedded offline reference entry. */
export function CWETag({ cwe }: { cwe: string }) {
	const [open, setOpen] = useState(false);
	return (
		<>
			<button
				type="button"
				className="tag mono text-[11px] cwe-tag"
				data-tone="outline"
				onClick={() => setOpen(true)}
				title={`Look up ${cwe} in the offline CWE reference`}
				aria-label={`Look up ${cwe}`}
			>
				{cwe}
			</button>
			{open && <CWELookupDrawer cwe={cwe} onClose={() => setOpen(false)} />}
		</>
	);
}

function CWELookupDrawer({ cwe, onClose }: { cwe: string; onClose: () => void }) {
	const query = useQuery({
		queryKey: ["taxonomy-cwe", cwe],
		queryFn: () => api.get<CWEResponse>(`/taxonomy/cwe?q=${encodeURIComponent(cwe)}&limit=3`),
		enabled: cwe.trim() !== "",
	});
	const entry = query.data?.entries.find((item) => item.id === cwe) ?? query.data?.entries[0];
	const source = query.data?.sources[0];
	return (
		<SlideDrawer
			open
			onClose={onClose}
			testId="cwe-lookup-drawer"
			title={
				<span className="inline-flex items-center gap-2 flex-wrap">
					<span className="mono">{entry?.id ?? cwe}</span>
					{entry && <Tag tone="outline">{entry.abstraction || "CWE"}</Tag>}
				</span>
			}
			subtitle={entry?.name ?? "Embedded CWE reference"}
		>
			{query.isLoading ? (
				<PageLoading />
			) : query.isError ? (
				<Notice tone="err">Could not read the embedded CWE reference pack.</Notice>
			) : !entry ? (
				<EmptyState title="No CWE entry" hint={`No embedded CWE reference entry matches ${cwe}.`} />
			) : (
				<div className="stack-sm">
					<div className="figures">
						<div className="figure">
							<span>Identifier</span>
							<strong className="mono">{entry.id}</strong>
						</div>
						<div className="figure">
							<span>Abstraction</span>
							<strong className="figure-text">{entry.abstraction || "—"}</strong>
						</div>
						<div className="figure">
							<span>Status</span>
							<strong className="figure-text">{entry.status || "—"}</strong>
						</div>
					</div>
					<CWEExplanation entry={entry} />
					{source && (
						<div className="stack-xs">
							<div className="section-label">Reference provenance</div>
							<KV
								rows={[
									["Source", source.title],
									[
										"Upstream",
										<a
											className="link mono text-[12px] inline-flex items-center gap-1 break-all"
											href={source.source_url}
											target="_blank"
											rel="noreferrer"
										>
											{source.source_url}
											<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
										</a>,
									],
									["License", source.license],
									["Retrieved", source.retrieved_at],
									["Entries", source.entries.toLocaleString()],
									["Pack SHA-256", <code key="sha">{source.sha256}</code>],
									[
										"MITRE definition",
										<a
											className="link text-[12.5px] inline-flex items-center gap-1"
											href={entry.url}
											target="_blank"
											rel="noreferrer"
										>
											{entry.url}
											<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
										</a>,
									],
								]}
							/>
						</div>
					)}
				</div>
			)}
		</SlideDrawer>
	);
}

function CWEExplanation({ entry }: { entry: CWEEntry }) {
	return (
		<div className="stack-xs">
			<div className="section-label">Definition</div>
			<p className="note text-[13px]">
				{entry.description || "No description in the embedded pack."}
			</p>
		</div>
	);
}
