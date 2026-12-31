import { useEffect, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { ExternalLink } from "lucide-react";
import { api, apiErrorMessage, type ResponseOf } from "../lib/api";
import { Severity } from "../components/findings";
import {
	Button,
	Card,
	CopyButton,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Table,
	Tag,
	Time,
} from "../components/ui";

type PackageRisk = ResponseOf<"/packages/risk", "get">;
type Signal = PackageRisk["signals"][number];
type RegistryDefinition = PackageRisk["registry"][number];
type VersionRow = PackageRisk["versions"][number];

function safeDocsURL(value?: string): string | null {
	if (!value) return null;
	return /^https?:\/\//i.test(value) ? value : null;
}

function severityCounts(signals: Signal[]): [string, number][] {
	const counts = new Map<string, number>();
	for (const signal of signals) {
		const key = signal.severity.toLowerCase();
		counts.set(key, (counts.get(key) ?? 0) + 1);
	}
	return ["critical", "high", "medium", "low", "info"]
		.map((name) => [name, counts.get(name) ?? 0] as [string, number])
		.filter(([, count]) => count > 0);
}

function packageLabel(data: PackageRisk | undefined, fallback: string): string {
	if (!data?.package) return fallback;
	const name = data.package.namespace
		? `${data.package.namespace}/${data.package.name}`
		: data.package.name;
	return data.package.version ? `${name}@${data.package.version}` : name;
}

function SignalCard({ signal }: { signal: Signal }) {
	const docs = safeDocsURL(signal.docs_url);
	const detailKeys = signal.detail ? Object.keys(signal.detail) : [];
	return (
		<article className="risk-signal" data-testid={`risk-signal-${signal.signal_id}`}>
			<header className="risk-signal-head">
				<div>
					<h3>{signal.title || signal.signal_id}</h3>
					<div className="mono muted">
						{signal.signal_id} <span>v{signal.signal_version}</span>
					</div>
				</div>
				<div className="row-actions">
					<Severity value={signal.severity} />
					<Tag tone="outline">confidence {signal.confidence}</Tag>
				</div>
			</header>
			{signal.explanation && <p>{signal.explanation}</p>}
			<div className="row-actions">
				<Tag tone="outline">license {signal.license}</Tag>
				<span className="muted">
					Observed <Time value={signal.observed_at} />
				</span>
				{signal.expires_at && (
					<span className="muted">
						expires <Time value={signal.expires_at} />
					</span>
				)}
				{docs && (
					<a className="link" href={docs} target="_blank" rel="noreferrer">
						Signal docs <ExternalLink size={12} aria-hidden="true" />
					</a>
				)}
			</div>
			{signal.evidence.length > 0 && (
				<ul className="risk-evidence">
					{signal.evidence.map((link) => (
						<li key={`${link.evidence_type}:${link.evidence_ref}:${link.id}`}>
							<Tag tone="outline">{link.evidence_type}</Tag> <code>{link.evidence_ref}</code>
							{link.description && <span className="muted"> - {link.description}</span>}
							{link.sha256 && (
								<span className="mono muted"> sha256 {link.sha256.slice(0, 16)}…</span>
							)}
						</li>
					))}
				</ul>
			)}
			{detailKeys.length > 0 && (
				<details className="risk-detail">
					<summary>Recorded detail</summary>
					<pre>{JSON.stringify(signal.detail, null, 2)}</pre>
				</details>
			)}
		</article>
	);
}

export function PackageRiskPage() {
	const [params, setParams] = useSearchParams();
	const subjectKey = (params.get("subject_key") ?? params.get("purl") ?? "").trim();
	const [input, setInput] = useState(subjectKey);

	useEffect(() => {
		setInput(subjectKey);
	}, [subjectKey]);

	const risk = useQuery({
		queryKey: ["package-risk", subjectKey],
		queryFn: () =>
			api.get<PackageRisk>(`/packages/risk?subject_key=${encodeURIComponent(subjectKey)}`),
		enabled: subjectKey !== "",
	});

	const submit = (event: FormEvent) => {
		event.preventDefault();
		const next = input.trim();
		if (!next) return;
		const nextParams = new URLSearchParams(params);
		nextParams.set("subject_key", next);
		setParams(nextParams, { replace: false });
	};

	const data = risk.data;
	const signals = data?.signals ?? [];
	const versions = data?.versions ?? [];
	const repositories = data?.repositories ?? [];
	const registry = data?.registry ?? [];
	const missing = data?.missing ?? [];
	const label = packageLabel(data, subjectKey);
	const counts = severityCounts(signals);
	const countsText = counts.map(([name, count]) => `${count} ${name}`).join(", ");

	const headerTitle = !subjectKey
		? "Look up a package's risk signals."
		: signals.length === 0
			? `No recorded risk signals for ${label}.`
			: `${signals.length} recorded ${signals.length === 1 ? "signal" : "signals"} on ${label}${countsText ? `: ${countsText}` : ""}.`;

	const headerDesc = !subjectKey
		? "Enter a package PURL to read its explainable risk signals, evidence, versions and repositories."
		: data
			? `${versions.length} ${versions.length === 1 ? "version" : "versions"} across ${repositories.length} ${repositories.length === 1 ? "repository" : "repositories"} · ${missing.length} of ${registry.length} registry checks have no recorded evidence.`
			: "Package risk signals from the deterministic registry, with recorded evidence.";

	return (
		<>
			<PageHeader
				title={headerTitle}
				desc={headerDesc}
				actions={
					<Link className="btn" to="/shield">
						Shield decisions
					</Link>
				}
			/>
			<form className="risk-search" onSubmit={submit} role="search">
				<label htmlFor="package-risk-purl" className="sr-only">
					Package URL
				</label>
				<Input
					id="package-risk-purl"
					value={input}
					onChange={(event) => setInput(event.target.value)}
					placeholder="pkg:npm/package@1.0.0"
					spellCheck={false}
					autoComplete="off"
				/>
				<Button type="submit" disabled={!input.trim()}>
					Inspect package
				</Button>
				{subjectKey && (
					<Link className="btn btn-ghost" to="/packages/risk">
						Clear
					</Link>
				)}
			</form>

			{!subjectKey ? (
				<EmptyState
					title="Choose a package to inspect."
					hint="Paste a canonical PURL such as pkg:npm/example@1.2.3, or open a risky package from the Board lens."
				/>
			) : risk.isLoading ? (
				<PageLoading />
			) : risk.isError ? (
				<Notice tone="err">
					{apiErrorMessage(risk.error, "Could not load the package risk page.")}{" "}
					<Button size="sm" onClick={() => void risk.refetch()}>
						Retry
					</Button>
				</Notice>
			) : data ? (
				<div className="stack-sm">
					<Card title="Package" sub="Recorded identity, inventory coverage and links.">
						<KV
							rows={[
								[
									"Package URL",
									<span className="row-actions">
										<code>{data.subject_key}</code>
										<CopyButton value={data.subject_key} label="Copy PURL" />
									</span>,
								],
								data.package
									? ["Ecosystem", <Tag tone="outline">{data.package.ecosystem}</Tag>]
									: ["Ecosystem", "Not parsed from PURL"],
								data.package ? ["Name", data.package.name] : ["Name", "Unknown"],
								data.package ? ["Version", data.package.version || "any"] : ["Version", "Unknown"],
								[
									"Repositories",
									repositories.length > 0 ? (
										<span className="row-actions">
											{repositories.map((repo) => (
												<Link className="link" key={repo.id} to={`/projects/${repo.id}`}>
													{repo.name}
												</Link>
											))}
										</span>
									) : (
										"Not in current inventory"
									),
								],
								[
									"Shield decisions",
									<Link
										className="link"
										to={`/shield?subject=${encodeURIComponent(data.subject_key)}`}
									>
										View decisions for this package
									</Link>,
								],
							]}
						/>
					</Card>

					<Card
						title="Recorded signals"
						sub="Each signal carries its confidence, license, explanation and evidence links."
					>
						{signals.length === 0 ? (
							<EmptyState
								title="No recorded risk signals yet."
								hint={`The registry defines ${registry.length} deterministic checks; none have recorded evidence for this package.`}
							/>
						) : (
							<div className="risk-signals">
								{signals.map((signal) => (
									<SignalCard
										key={`${signal.signal_id}:${signal.signal_version}`}
										signal={signal}
									/>
								))}
							</div>
						)}
					</Card>

					<Card
						title="Versions and repositories"
						sub="Recorded versions from latest inventory snapshots and CI scans. Select a version to inspect it."
					>
						{versions.length === 0 ? (
							<p className="note">
								This package version is not present in the recorded dependency inventory.
							</p>
						) : (
							<Table<VersionRow>
								rows={versions}
								rowKey={(row) => row.purl}
								testId="package-risk-versions"
								minWidth={680}
								columns={[
									{
										key: "version",
										label: "Version",
										primary: true,
										render: (row) => (
											<Link
												className="cell-main link"
												to={`/packages/risk?subject_key=${encodeURIComponent(row.purl)}`}
											>
												{row.version || "any"}
											</Link>
										),
									},
									{
										key: "repos",
										label: "Repositories",
										render: (row) =>
											row.repositories.length > 0 ? (
												<span className="row-actions">
													{row.repositories.map((repo) => (
														<Link className="link" key={repo.id} to={`/projects/${repo.id}`}>
															{repo.name}
														</Link>
													))}
												</span>
											) : (
												<span className="muted">none</span>
											),
									},
									{
										key: "occurrences",
										label: "Occurrences",
										align: "right",
										nowrap: true,
										render: (row) => row.occurrences.toLocaleString(),
									},
									{
										key: "advisories",
										label: "Advisories",
										nowrap: true,
										render: (row) =>
											row.vuln_count > 0 ? (
												<span className="row-actions">
													<Severity value={row.max_severity} />
													<span className="muted">{row.vuln_count}</span>
													{row.kev_exploited && <Tag tone="err">KEV</Tag>}
												</span>
											) : (
												<span className="muted">0</span>
											),
									},
									{
										key: "updated",
										label: "Last seen",
										render: (row) => <Time value={row.last_updated_at} />,
									},
								]}
							/>
						)}
					</Card>

					<Card
						title="Registry coverage"
						sub={`${registry.length - missing.length} of ${registry.length} deterministic registry signals have recorded evidence for this package.`}
					>
						<Table<RegistryDefinition>
							rows={registry}
							rowKey={(row) => row.id}
							testId="package-risk-registry"
							minWidth={640}
							columns={[
								{
									key: "signal",
									label: "Signal",
									primary: true,
									render: (row) => (
										<>
											<div className="cell-main">{row.title}</div>
											<div className="cell-sub mono">{row.id}</div>
										</>
									),
								},
								{
									key: "category",
									label: "Category",
									nowrap: true,
									render: (row) => <Tag tone="outline">{row.category}</Tag>,
								},
								{
									key: "coverage",
									label: "Evidence",
									nowrap: true,
									render: (row) =>
										missing.includes(row.id) ? (
											<Tag tone="outline">missing</Tag>
										) : (
											<Tag tone="ok">recorded</Tag>
										),
								},
								{
									key: "license",
									label: "License",
									nowrap: true,
									render: (row) => row.license,
								},
								{
									key: "docs",
									label: "Docs",
									nowrap: true,
									render: (row) =>
										safeDocsURL(row.docs_url) ? (
											<a className="link" href={row.docs_url} target="_blank" rel="noreferrer">
												Open <ExternalLink size={12} aria-hidden="true" />
											</a>
										) : (
											<span className="muted">none</span>
										),
								},
							]}
						/>
					</Card>
				</div>
			) : null}
		</>
	);
}
