import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, APIError } from "../lib/api";
import { compactVersion } from "../lib/format";
import { Severity } from "./findings";
import { Button, ButtonLink, Card, Notice, Tag } from "./ui";

type FixAction = {
	kind: string;
	label: string;
	method?: string;
	path?: string;
	body?: Record<string, unknown>;
	href?: string;
};

export type FixThisWeekItem = {
	rank: number;
	project_id: string;
	project_name: string;
	ecosystem: string;
	package_name: string;
	package_version: string;
	source_path: string;
	vulnerability_ids: string[];
	suggested_version?: string;
	max_severity: string;
	effective_severity: string;
	kev_exploited: boolean;
	max_epss?: number | null;
	reachability: string;
	finding_count: number;
	critical: number;
	high: number;
	medium: number;
	low: number;
	open_pr_url?: string;
	reason: string;
	rank_reason: string;
	action: FixAction;
};

type FixThisWeekResponse = {
	items: FixThisWeekItem[];
	total: number;
	scope?: string;
};

export function FixThisWeekCard() {
	const qc = useQueryClient();
	const [notice, setNotice] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
	const query = useQuery({
		queryKey: ["fix-this-week"],
		queryFn: () => api.get<FixThisWeekResponse>("/board/fix-this-week?limit=5"),
		refetchInterval: 30000,
	});
	const queueFix = useMutation({
		mutationFn: (item: FixThisWeekItem) => {
			if (!item.action.path) throw new Error("This action has no API path.");
			return api.post<{ update_request?: { id: string } }>(item.action.path, item.action.body);
		},
		onSuccess: (res, item) => {
			const id = res.update_request?.id ? ` (${res.update_request.id.slice(0, 8)})` : "";
			setNotice({
				tone: "ok",
				text: `Queued dry-run fix plan for ${item.package_name} in ${item.project_name}${id}. Review and approve it under Updates.`,
			});
			void qc.invalidateQueries({ queryKey: ["fix-this-week"] });
			void qc.invalidateQueries({ queryKey: ["board-bootstrap"] });
			void qc.invalidateQueries({ queryKey: ["update-requests"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
		onError: (err, item) => {
			setNotice({
				tone: "err",
				text:
					err instanceof APIError
						? err.message
						: `Could not queue a fix plan for ${item.package_name}.`,
			});
		},
	});

	const items = query.data?.items ?? [];
	if (query.isLoading || query.isError || items.length === 0) return null;

	return (
		<section className="fix-week" aria-label="Fix this week" data-testid="fix-this-week">
			<Card
				title="Fix this week"
				sub="Exploited in the wild, reachable from code, and fixable now. Ranked by impact; one safe action each."
			>
				<div className="fix-week-list">
					{items.map((item) => (
						<article
							key={`${item.project_id}-${item.package_name}-${item.source_path}`}
							className="fix-week-row"
						>
							<span className="fix-week-rank pn-num" aria-label={`Rank ${item.rank}`}>
								{item.rank}
							</span>
							<div className="fix-week-main">
								<div className="row-actions">
									<Link className="link mono text-[13px]" to={`/projects/${item.project_id}`}>
										{item.project_name}
									</Link>
									<span className="mono text-[12.5px]">
										{item.package_name}{" "}
										<span className="muted">@{compactVersion(item.package_version)}</span>
									</span>
									<Severity value={item.effective_severity || item.max_severity} />
									<Tag tone="err">KEV</Tag>
									<Tag tone="ok">reachable</Tag>
									<Tag tone="live">fixable</Tag>
								</div>
								<p className="fix-week-reason">{item.reason}</p>
								<p className="cell-sub">{item.rank_reason}</p>
							</div>
							<div className="fix-week-action">
								{item.action.kind === "queue_security_fix" && (
									<Button
										size="sm"
										variant="primary"
										data-testid={`fix-week-action-${item.rank}`}
										disabled={queueFix.isPending}
										onClick={() => queueFix.mutate(item)}
									>
										{queueFix.isPending ? "Queuing..." : item.action.label}
									</Button>
								)}
								{item.action.kind === "review_pr" && item.action.href && (
									<a
										className="btn btn-sm"
										href={item.action.href}
										target="_blank"
										rel="noreferrer"
									>
										{item.action.label}
									</a>
								)}
								{item.action.kind === "review" && item.action.href && (
									<ButtonLink size="sm" to={item.action.href}>
										{item.action.label}
									</ButtonLink>
								)}
							</div>
						</article>
					))}
				</div>
				{notice && (
					<div className="fix-week-notice">
						<Notice tone={notice.tone}>{notice.text}</Notice>
					</div>
				)}
			</Card>
		</section>
	);
}
