import { useEffect, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { useDebouncedValue } from "../lib/hooks";
import {
	Button,
	Card,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	Table,
	Tag,
	Time,
} from "../components/ui";

type ShieldEvents = ResponseOf<"/shield/events", "get">;
type DecisionFilter = "" | "block" | "warn" | "allow";

interface ShieldEventRow {
	id: string;
	created_at: string;
	subject: string;
	actor_email: string;
	decision: string;
	manager: string;
	ecosystem: string;
	package_name: string;
	package_version: string;
	source: string;
	reason: string;
	signals: string[];
	offline: boolean;
	fail_open: boolean;
	override: boolean;
}

function text(value: unknown, fallback = ""): string {
	if (typeof value === "string") return value;
	if (typeof value === "number" || typeof value === "boolean") return String(value);
	return fallback;
}

function bool(value: unknown): boolean {
	return value === true;
}

function list(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value.map((item) => text(item)).filter((item) => item !== "");
}

function normalizeEvent(raw: Record<string, unknown>): ShieldEventRow {
	const metadata =
		raw.metadata && typeof raw.metadata === "object" && !Array.isArray(raw.metadata)
			? (raw.metadata as Record<string, unknown>)
			: {};
	return {
		id: text(raw.id),
		created_at: text(raw.created_at),
		subject: text(raw.subject),
		actor_email: text(raw.actor_email),
		decision: text(metadata.decision).toLowerCase(),
		manager: text(metadata.manager),
		ecosystem: text(metadata.ecosystem),
		package_name: text(metadata.package_name),
		package_version: text(metadata.package_version),
		source: text(metadata.source),
		reason: text(metadata.reason),
		signals: list(metadata.signals),
		offline: bool(metadata.offline),
		fail_open: bool(metadata.fail_open),
		override: bool(metadata.override),
	};
}

function decisionTone(decision: string): "ok" | "warn" | "err" | "outline" {
	if (decision === "block") return "err";
	if (decision === "warn") return "warn";
	if (decision === "allow") return "ok";
	return "outline";
}

function decisionLabel(decision: string): string {
	if (decision === "block") return "Blocked";
	if (decision === "warn") return "Warned";
	if (decision === "allow") return "Allowed";
	return decision || "Unknown";
}

const PAGE_SIZE = 50;

export function ShieldPage() {
	const [params] = useSearchParams();
	const subject = (params.get("subject") ?? "").trim();
	const [search, setSearch] = useState("");
	const debouncedSearch = useDebouncedValue(search.trim(), 220);
	const [decision, setDecision] = useState<DecisionFilter>("");
	const [offset, setOffset] = useState(0);

	useEffect(() => {
		setOffset(0);
	}, [debouncedSearch, decision, subject]);

	const query = useQuery({
		queryKey: ["shield-events", subject, debouncedSearch, decision, offset],
		queryFn: () => {
			const qs = new URLSearchParams({
				limit: String(PAGE_SIZE),
				offset: String(offset),
			});
			if (subject) qs.set("subject", subject);
			if (debouncedSearch) qs.set("q", debouncedSearch);
			if (decision) qs.set("decision", decision);
			return api.get<ShieldEvents>(`/shield/events?${qs.toString()}`);
		},
	});

	const data = query.data;
	const summary = data?.summary;
	const total = data?.page.total ?? 0;
	const rows = (data?.events ?? []).map(normalizeEvent);
	const headerTitle = summary
		? `${summary.total.toLocaleString()} install ${summary.total === 1 ? "decision" : "decisions"} recorded: ${summary.block.toLocaleString()} blocked, ${summary.warn.toLocaleString()} warned, ${summary.allow.toLocaleString()} allowed.`
		: "Install-gate decisions recorded by parcelot shield.";
	const filteredCount = subject
		? `${total.toLocaleString()} ${total === 1 ? "decision" : "decisions"} for ${subject}`
		: decision
			? `${total.toLocaleString()} ${decisionLabel(decision).toLowerCase()} ${total === 1 ? "decision" : "decisions"}`
			: null;

	const submit = (event: FormEvent) => {
		event.preventDefault();
		setOffset(0);
	};

	return (
		<>
			<PageHeader
				title={headerTitle}
				desc="Every parcelot shield install-gate decision posted to the control plane, with package, manager, source, signals and override flags."
				actions={
					<Link className="btn" to="/packages/risk">
						Inspect a package
					</Link>
				}
			/>
			<div className="stack-sm">
				<Card>
					<div className="row-actions">
						<form onSubmit={submit} role="search" className="risk-search">
							<label htmlFor="shield-search" className="sr-only">
								Search shield decisions
							</label>
							<Input
								id="shield-search"
								type="search"
								value={search}
								onChange={(event) => setSearch(event.target.value)}
								placeholder="Search package, PURL or actor"
								spellCheck={false}
							/>
							<Button type="submit">Search</Button>
							{search && (
								<Button variant="ghost" onClick={() => setSearch("")}>
									Clear search
								</Button>
							)}
						</form>
						<Segmented<DecisionFilter>
							label="Filter by decision"
							value={decision}
							onChange={setDecision}
							options={[
								{ id: "", label: "All", count: summary?.total },
								{ id: "block", label: "Blocked", count: summary?.block },
								{ id: "warn", label: "Warned", count: summary?.warn },
								{ id: "allow", label: "Allowed", count: summary?.allow },
							]}
						/>
					</div>
					{(subject || filteredCount) && (
						<div className="row-actions shield-filter-note">
							{subject && (
								<>
									<Tag tone="outline">subject {subject}</Tag>
									<Link className="link" to="/shield">
										Clear subject
									</Link>
								</>
							)}
							{filteredCount && <span className="muted">{filteredCount}</span>}
						</div>
					)}
				</Card>

				{query.isLoading ? (
					<PageLoading />
				) : query.isError ? (
					<Notice tone="err">
						{apiErrorMessage(query.error, "Could not load shield decision events.")}{" "}
						<Button size="sm" onClick={() => void query.refetch()}>
							Retry
						</Button>
					</Notice>
				) : rows.length === 0 ? (
					<EmptyState
						title="No shield decisions yet."
						hint="Run `parcelot shield npm install ...` with a connected profile or token; online decisions post to this page. Local offline decisions stay in the local audit log until forwarded."
						action={
							<Link className="btn" to="/docs">
								Read shield docs
							</Link>
						}
					/>
				) : (
					<Card
						title="Decision events"
						sub="Newest decisions first. Each row links to the package risk page."
					>
						<Table<ShieldEventRow>
							rows={rows}
							rowKey={(row) => row.id}
							testId="shield-events-table"
							minWidth={860}
							columns={[
								{
									key: "decision",
									label: "Decision",
									nowrap: true,
									render: (row) => (
										<Tag tone={decisionTone(row.decision)} dot>
											{decisionLabel(row.decision)}
										</Tag>
									),
								},
								{
									key: "package",
									label: "Package",
									primary: true,
									render: (row) => {
										const name = row.package_name || row.subject;
										const withVersion = row.package_version
											? `${name}@${row.package_version}`
											: name;
										return (
											<>
												<div className="cell-main">
													{row.subject ? (
														<Link
															className="link"
															to={`/packages/risk?subject_key=${encodeURIComponent(row.subject)}`}
														>
															{withVersion}
														</Link>
													) : (
														withVersion
													)}
												</div>
												{row.reason && <div className="cell-sub">{row.reason}</div>}
											</>
										);
									},
								},
								{
									key: "manager",
									label: "Manager",
									render: (row) => (
										<>
											<div className="cell-main">{row.manager || "unknown"}</div>
											<div className="cell-sub">
												{row.ecosystem && <Tag tone="outline">{row.ecosystem}</Tag>}
												{row.source && <Tag tone="outline">{row.source}</Tag>}
											</div>
										</>
									),
								},
								{
									key: "signals",
									label: "Signals and flags",
									render: (row) => (
										<div className="row-actions">
											{row.signals.map((signal) => (
												<code key={signal} className="tag">
													{signal}
												</code>
											))}
											{row.override && <Tag tone="warn">override</Tag>}
											{row.offline && <Tag tone="outline">offline</Tag>}
											{row.fail_open && <Tag tone="warn">fail-open</Tag>}
											{row.signals.length === 0 &&
												!row.override &&
												!row.offline &&
												!row.fail_open && <span className="muted">none</span>}
										</div>
									),
								},
								{
									key: "actor",
									label: "Actor",
									render: (row) => row.actor_email || <span className="muted">system</span>,
								},
								{
									key: "when",
									label: "When",
									nowrap: true,
									render: (row) => <Time value={row.created_at} />,
								},
							]}
						/>
						<Pager offset={offset} total={total} page={PAGE_SIZE} onChange={setOffset} />
					</Card>
				)}
			</div>
		</>
	);
}
