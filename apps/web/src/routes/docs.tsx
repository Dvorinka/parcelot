import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { BookOpen, Moon, Search, Sun, X } from "lucide-react";
import { useTheme } from "../components/ui";
import { BRAND, BrandMark } from "../components/brand";
import {
	DOCS_INDEX,
	loadAllDocs,
	loadDoc,
	searchDocs,
	searchSnippet,
	type DocsArticle,
	type DocsMeta,
} from "../lib/docs";

const CATEGORY_ORDER = ["Start here", "Operations", "Integrations", "Architecture", "Development"];

function groupedDocs(): Array<{ category: string; docs: DocsMeta[] }> {
	return CATEGORY_ORDER.map((category) => ({
		category,
		docs: DOCS_INDEX.filter((doc) => doc.category === category),
	})).filter((group) => group.docs.length > 0);
}

function DocLinks({
	groups,
	activePath,
	onSelect,
	className,
}: {
	groups: Array<{ category: string; docs: DocsMeta[] }>;
	activePath: string;
	onSelect: (path: string) => void;
	className?: string;
}) {
	return (
		<div className={className}>
			{groups.map((group) => (
				<div className="docs-group" key={group.category}>
					<h2>{group.category}</h2>
					<ul>
						{group.docs.map((doc) => {
							const active = doc.path === activePath;
							return (
								<li key={doc.path}>
									<a
										href={`/docs?doc=${encodeURIComponent(doc.path)}`}
										className={active ? "is-active" : undefined}
										aria-current={active ? "page" : undefined}
										onClick={(event) => {
											if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
												return;
											}
											event.preventDefault();
											onSelect(doc.path);
										}}
									>
										{doc.title}
									</a>
								</li>
							);
						})}
					</ul>
				</div>
			))}
		</div>
	);
}

export function DocsPage() {
	const [searchParams, setSearchParams] = useSearchParams();
	const [query, setQuery] = useState("");
	const [allDocs, setAllDocs] = useState<DocsArticle[] | null>(null);
	const [active, setActive] = useState<DocsArticle | null>(null);
	const [loadError, setLoadError] = useState<string | null>(null);
	const [theme, toggleTheme] = useTheme();
	const searchRef = useRef<HTMLInputElement>(null);
	const requested = searchParams.get("doc");
	const activeMeta = DOCS_INDEX.find((doc) => doc.path === requested) ?? DOCS_INDEX[0];
	const trimmedQuery = query.trim();
	const results = useMemo(
		() => (trimmedQuery && allDocs ? searchDocs(trimmedQuery, allDocs) : []),
		[trimmedQuery, allDocs],
	);
	const groups = useMemo(() => groupedDocs(), []);

	useEffect(() => {
		if (!activeMeta) return;
		let cancelled = false;
		setLoadError(null);
		loadDoc(activeMeta.path)
			.then((article) => {
				if (!cancelled) setActive(article);
			})
			.catch(() => {
				if (!cancelled) setLoadError("Could not load this documentation chapter.");
			});
		return () => {
			cancelled = true;
		};
	}, [activeMeta]);

	useEffect(() => {
		if (!trimmedQuery || allDocs) return;
		let cancelled = false;
		loadAllDocs()
			.then((docs) => {
				if (!cancelled) setAllDocs(docs);
			})
			.catch(() => {
				if (!cancelled) setLoadError("Could not load documentation search index.");
			});
		return () => {
			cancelled = true;
		};
	}, [trimmedQuery, allDocs]);

	useEffect(() => {
		const previous = document.title;
		document.title = activeMeta ? `${activeMeta.title} - ${BRAND} docs` : `${BRAND} docs`;
		return () => {
			document.title = previous;
		};
	}, [activeMeta]);

	useEffect(() => {
		const onKeyDown = (event: KeyboardEvent) => {
			const target = event.target as HTMLElement | null;
			const typing =
				target instanceof HTMLInputElement ||
				target instanceof HTMLTextAreaElement ||
				target instanceof HTMLSelectElement ||
				target?.isContentEditable === true;
			if (event.key === "/" && !typing && !event.metaKey && !event.ctrlKey && !event.altKey) {
				event.preventDefault();
				searchRef.current?.focus();
				searchRef.current?.select();
			}
		};
		document.addEventListener("keydown", onKeyDown);
		return () => document.removeEventListener("keydown", onKeyDown);
	}, []);

	if (!activeMeta) return null;

	const selectDoc = (path: string) => {
		setSearchParams({ doc: path });
		setQuery("");
		window.scrollTo(0, 0);
	};

	const scrollToHeading = (id: string) => {
		const target = document.getElementById(id);
		if (!target) return;
		const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
		target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
		target.focus({ preventScroll: true });
	};

	return (
		<div className="docs-pub">
			<a className="skip-link" href="#docs-main">
				Skip to documentation
			</a>
			<header className="docs-top">
				<a className="docs-brand" href="/welcome" aria-label={`${BRAND} landing page`}>
					<BrandMark size={30} />
					<span>{BRAND}</span>
				</a>
				<span className="docs-badge">
					<BookOpen size={13} strokeWidth={1.9} aria-hidden="true" />
					Docs
				</span>
				<div className="docs-search">
					<Search size={16} strokeWidth={1.9} aria-hidden="true" />
					<input
						ref={searchRef}
						id="docs-search"
						type="search"
						value={query}
						onChange={(event) => setQuery(event.target.value)}
						onKeyDown={(event) => {
							if (event.key === "Escape") {
								setQuery("");
								event.currentTarget.blur();
							}
						}}
						placeholder="Search docs, commands, files..."
						aria-label="Search documentation"
						autoComplete="off"
						spellCheck={false}
					/>
					{query ? (
						<button
							type="button"
							className="docs-search-clear"
							aria-label="Clear documentation search"
							onClick={() => {
								setQuery("");
								searchRef.current?.focus();
							}}
						>
							<X size={14} strokeWidth={2} aria-hidden="true" />
						</button>
					) : (
						<kbd aria-hidden="true">/</kbd>
					)}
				</div>
				<nav className="docs-top-links" aria-label="Parcelot">
					<a href="/welcome">Landing</a>
					<a href="/login">Sign in</a>
					<button
						type="button"
						className="docs-theme"
						aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
						title={theme === "paper" ? "Dark theme" : "Light theme"}
						onClick={toggleTheme}
					>
						{theme === "paper" ? (
							<Moon size={16} strokeWidth={1.8} aria-hidden="true" />
						) : (
							<Sun size={16} strokeWidth={1.8} aria-hidden="true" />
						)}
					</button>
				</nav>
			</header>

			<div className="docs-shell">
				<aside className="docs-side" aria-label="Documentation chapters">
					<DocLinks groups={groups} activePath={activeMeta.path} onSelect={selectDoc} />
				</aside>

				<main className="docs-main" id="docs-main">
					<details className="docs-mobile-browse">
						<summary>Browse {DOCS_INDEX.length} chapters</summary>
						<DocLinks groups={groups} activePath={activeMeta.path} onSelect={selectDoc} />
					</details>

					{trimmedQuery ? (
						<section className="docs-results" aria-label="Search results">
							<p className="docs-eyebrow">Search</p>
							<h1>Results for “{trimmedQuery}”</h1>
							{!allDocs ? (
								<p className="docs-result-count" role="status" aria-live="polite">
									{loadError ?? "Loading documentation index..."}
								</p>
							) : (
								<>
									<p className="docs-result-count" role="status" aria-live="polite">
										{results.length} chapter{results.length === 1 ? "" : "s"} match across the
										documentation.
									</p>
									{results.length === 0 ? (
										<div className="docs-empty">
											<h2>No matching chapters.</h2>
											<p>
												Try a package ecosystem, a filename such as <code>Gemfile.lock</code>, or a
												command such as <code>airgap</code>.
											</p>
											<button type="button" className="docs-btn" onClick={() => setQuery("")}>
												Show all chapters
											</button>
										</div>
									) : (
										<ul className="docs-result-list">
											{results.map((doc) => (
												<li key={doc.path}>
													<a
														href={`/docs?doc=${encodeURIComponent(doc.path)}`}
														className="docs-result"
														onClick={(event) => {
															if (
																event.metaKey ||
																event.ctrlKey ||
																event.shiftKey ||
																event.altKey
															) {
																return;
															}
															event.preventDefault();
															selectDoc(doc.path);
														}}
													>
														<span className="docs-result-meta">
															{doc.category} · <code>{doc.path}</code>
														</span>
														<strong>{doc.title}</strong>
														<span className="docs-result-snippet">
															{searchSnippet(doc, trimmedQuery)}
														</span>
													</a>
												</li>
											))}
										</ul>
									)}
								</>
							)}
						</section>
					) : (
						<>
							<div className="docs-crumb">
								<span>{activeMeta.category}</span>
								<code>{activeMeta.path}</code>
							</div>
							{loadError ? (
								<p className="docs-result-count">{loadError}</p>
							) : active && active.path === activeMeta.path ? (
								<article
									className="docs-article"
									key={active.path}
									dangerouslySetInnerHTML={{ __html: active.html }}
								/>
							) : (
								<p className="docs-result-count">Loading chapter...</p>
							)}
							<nav className="docs-pager" aria-label="Chapter navigation">
								{DOCS_INDEX[activeMeta.order - 1] ? (
									<a
										href={`/docs?doc=${encodeURIComponent(DOCS_INDEX[activeMeta.order - 1]!.path)}`}
										className="docs-pager-prev"
										onClick={(event) => {
											if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
												return;
											}
											event.preventDefault();
											selectDoc(DOCS_INDEX[activeMeta.order - 1]!.path);
										}}
									>
										<span>Previous</span>
										<strong>{DOCS_INDEX[activeMeta.order - 1]!.title}</strong>
									</a>
								) : (
									<span />
								)}
								{DOCS_INDEX[activeMeta.order + 1] ? (
									<a
										href={`/docs?doc=${encodeURIComponent(DOCS_INDEX[activeMeta.order + 1]!.path)}`}
										className="docs-pager-next"
										onClick={(event) => {
											if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
												return;
											}
											event.preventDefault();
											selectDoc(DOCS_INDEX[activeMeta.order + 1]!.path);
										}}
									>
										<span>Next</span>
										<strong>{DOCS_INDEX[activeMeta.order + 1]!.title}</strong>
									</a>
								) : (
									<span />
								)}
							</nav>
						</>
					)}
				</main>

				{!trimmedQuery &&
				active &&
				active.path === activeMeta.path &&
				active.headings.filter((heading) => heading.level <= 3).length > 0 ? (
					<aside className="docs-toc" aria-label="On this page">
						<h2>On this page</h2>
						<ul>
							{active.headings
								.filter((heading) => heading.level <= 3)
								.map((heading) => (
									<li key={heading.id} data-level={heading.level}>
										<button type="button" onClick={() => scrollToHeading(heading.id)}>
											{heading.text}
										</button>
									</li>
								))}
						</ul>
					</aside>
				) : null}
			</div>

			<footer className="docs-foot">
				<span>
					{BRAND} docs are built from the repository markdown for offline, self-hosted use.
				</span>
				<a href="/welcome">Landing</a>
				<a href="/login">Open the console</a>
			</footer>
		</div>
	);
}
