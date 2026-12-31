const rawDocLoaders = import.meta.glob(
	[
		"../../../../docs/operations/**/*.md",
		"../../../../docs/integrations/**/*.md",
		"../../../../docs/architecture/**/*.md",
		"../../../../docs/development/security.md",
		"../../../../docs/development/scan-isolation-design.md",
	],
	{
		query: "?raw",
		import: "default",
	},
) as Record<string, () => Promise<string>>;

const loadReadme = () => import("../../../../README.md?raw").then((m) => m.default);

export type DocsHeading = { id: string; text: string; level: number };

export type DocsMeta = {
	path: string;
	title: string;
	category: string;
	order: number;
};

export type DocsArticle = DocsMeta & {
	description: string;
	markdown: string;
	html: string;
	headings: DocsHeading[];
	plainText: string;
};

const CATEGORY_ORDER = ["Start here", "Operations", "Integrations", "Architecture", "Development"];

const DOC_TITLES: Record<string, string> = {
	"README.md": "Parcelot",
	"docs/development/security.md": "Parcelot Security Architecture and Hardening Invariants",
	"docs/development/scan-isolation-design.md": "Scan execution isolation design",
	"docs/architecture/agent-worker.md":
		"Isolated remediation agent worker (parcelot-agent-worker, parcelot.agent.v1)",
	"docs/architecture/compliance-reports.md": "Compliance, OpenVEX 0.2.0, and Portfolio Reports",
	"docs/architecture/decisions/0001-initial-stack.md": "ADR 0001: initial Parcelot stack",
	"docs/architecture/decisions/0002-renovate-isolated-worker-boundary.md":
		"ADR 0002: Renovate isolated-worker and AGPL-3.0-only boundary",
	"docs/architecture/decisions/0003-openssf-scorecard-adapter-deferral.md":
		"ADR 0003: OpenSSF Scorecard adapter deferral",
	"docs/architecture/decisions/0004-optional-ai-provider-boundary.md":
		"ADR 0004: Optional AI provider boundary",
	"docs/architecture/external-dependencies.md": "External Dependencies and Platform Sovereignty",
	"docs/architecture/overview.md": "Parcelot architecture overview",
	"docs/architecture/modules.md": "Signed modules (parcelot.module.v1)",
	"docs/architecture/ingestion.md": "Generic security document ingestion",
	"docs/architecture/package-risk-signals.md": "Package risk signal registry",
	"docs/architecture/static-archive-analysis.md": "Static package archive analysis",
	"docs/architecture/renovate-boundary.md":
		"Renovate isolated-worker boundary design (parcelot.update.v1)",
	"docs/architecture/risk-signals.md": "Risk signals and finding metadata",
	"docs/architecture/sbom-export.md": "CycloneDX & SPDX SBOM export, catalog, and package diff",
	"docs/architecture/scan-findings.md": "Scan findings persistence",
	"docs/architecture/scanner-adapters.md": "Scanner adapter boundary",
	"docs/architecture/scan-runtime.md": "Scan runtime foundation",
	"docs/architecture/scan-worker-contract.md": "Scan worker contract v1",
	"docs/architecture/scan-worker.md": "Scan worker executable",
	"docs/architecture/update-worker.md": "Isolated update worker runtime (parcelot-update-worker)",
	"docs/architecture/vulnerability-intelligence.md":
		"Vulnerability intelligence mirrors and deterministic matching",
	"docs/integrations/adoption-kit.md": "Adoption kit",
	"docs/integrations/ci-cd.md": "CI/CD & Dual-Mode parcelot CLI Integration",
	"docs/integrations/github-automation.md": "GitHub security automation",
	"docs/integrations/mcp.md": "Parcelot MCP server (parcelot-mcp)",
	"docs/integrations/notifications.md": "Notifications",
	"docs/integrations/providers.md": "Provider connections: setup & webhooks",
	"docs/integrations/upgrade-confidence.md": "Upgrade confidence facts",
	"docs/operations/enterprise.md": "Enterprise: SSO, RBAC, policy, audit & compliance",
	"docs/operations/performance.md": "Performance tuning",
	"docs/operations/public-views.md": "Public policy gate views and specific gate links",
	"docs/operations/production-runbook.md": "Parcelot Production Operations Runbook",
	"docs/operations/ai-providers.md": "Optional AI drafts and spending limits",
	"docs/operations/trust-center.md": "Trust center and security overview",
	"docs/operations/workers.md": "Workers: deploying & scaling the isolated executors",
};

function categoryFor(path: string): string {
	if (path === "README.md") return "Start here";
	if (path.startsWith("docs/operations/")) return "Operations";
	if (path.startsWith("docs/integrations/")) return "Integrations";
	if (path.startsWith("docs/architecture/")) return "Architecture";
	return "Development";
}

function isIncluded(path: string): boolean {
	if (path === "README.md") return true;
	if (/^docs\/(operations|integrations|architecture)\//.test(path)) return true;
	return (
		path === "docs/development/security.md" || path === "docs/development/scan-isolation-design.md"
	);
}

function escapeHtml(value: string): string {
	return value
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#39;");
}

function slugify(value: string): string {
	return value
		.toLowerCase()
		.replace(/[`*_~[\]()]/g, "")
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "");
}

function stripInline(value: string): string {
	return value
		.replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
		.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
		.replace(/[`*_~]/g, "")
		.replace(/\s+/g, " ")
		.trim();
}

function titleFromMarkdown(markdown: string, path: string): string {
	const match = markdown.match(/^#\s+(.+)$/m);
	if (match?.[1]) return stripInline(match[1]);
	const file = path.split("/").at(-1) ?? path;
	return file.replace(/\.md$/i, "").replace(/[-_]/g, " ");
}

function descriptionFromMarkdown(markdown: string): string {
	const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
	let inFence = false;
	for (const raw of lines) {
		const line = raw.trim();
		if (line.startsWith("```")) {
			inFence = !inFence;
			continue;
		}
		if (inFence || !line) continue;
		if (/^(#{1,6}\s|[-*+]\s|\d+[.)]\s|>|\||<|!\[|---+$)/.test(line)) continue;
		const text = stripInline(line);
		if (text.length < 24) continue;
		return text.length > 190 ? `${text.slice(0, 187)}...` : text;
	}
	return "";
}

function normalizeRelativePath(sourcePath: string, target: string): string {
	const clean = target.split("#")[0] ?? "";
	const baseParts = sourcePath.split("/").slice(0, -1);
	const parts = [...baseParts];
	for (const part of clean.split("/")) {
		if (!part || part === ".") continue;
		if (part === "..") parts.pop();
		else parts.push(part);
	}
	return parts.join("/");
}

function safeHref(raw: string, sourcePath = ""): string | null {
	const href = raw.trim();
	if (!href) return null;
	if (/^(https?:|mailto:)/i.test(href)) return href;
	if (href.startsWith("#") || href.startsWith("/")) return href;
	if (/^javascript:/i.test(href)) return null;
	const [pathPart, hashPart] = href.split("#");
	if (!pathPart) return null;
	if (/\.md$/i.test(pathPart)) {
		const resolved = normalizeRelativePath(sourcePath, pathPart);
		const included = isIncluded(resolved);
		const suffix = hashPart ? `#${hashPart}` : "";
		if (included) return `/docs?doc=${encodeURIComponent(resolved)}${suffix}`;
		return `https://github.com/Dvorinka/parcelot/blob/main/${resolved}${suffix}`;
	}
	return href;
}

function renderInline(raw: string, sourcePath: string): string {
	const tokens: string[] = [];
	const stash = (html: string) => {
		const key = `\uE000${tokens.length}\uE001`;
		tokens.push(html);
		return key;
	};
	let text = raw;
	text = text.replace(/`([^`\n]+)`/g, (_, code: string) =>
		stash(`<code>${escapeHtml(code)}</code>`),
	);
	text = text.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt: string) =>
		escapeHtml(alt),
	);
	text = text.replace(
		/\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g,
		(_, label: string, url: string) => {
			const href = safeHref(url, sourcePath);
			if (!href) return escapeHtml(label);
			const external = /^https?:\/\//i.test(href);
			return stash(
				`<a href="${escapeHtml(href)}"${external ? ' target="_blank" rel="noreferrer"' : ""}>${escapeHtml(label)}</a>`,
			);
		},
	);
	text = text.replace(/<(https?:\/\/[^>\s]+)>/g, (_, url: string) =>
		stash(`<a href="${escapeHtml(url)}" target="_blank" rel="noreferrer">${escapeHtml(url)}</a>`),
	);
	text = escapeHtml(text);
	text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
	text = text.replace(/__([^_\n]+)__/g, "<strong>$1</strong>");
	text = text.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>");
	text = text.replace(/\uE000(\d+)\uE001/g, (_, index: string) => tokens[Number(index)] ?? "");
	return text;
}

function splitTableRow(line: string): string[] {
	const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
	const cells: string[] = [];
	let current = "";
	for (let i = 0; i < trimmed.length; i++) {
		const ch = trimmed[i];
		if (ch === "\\" && trimmed[i + 1] === "|") {
			current += "|";
			i++;
		} else if (ch === "|") {
			cells.push(current.trim());
			current = "";
		} else {
			current += ch ?? "";
		}
	}
	cells.push(current.trim());
	return cells;
}

function isTableSeparator(line: string): boolean {
	const trimmed = line.trim();
	if (!trimmed.includes("|") || !trimmed.includes("-")) return false;
	return splitTableRow(trimmed).every((cell) => /^:?-{2,}:?$/.test(cell));
}

function startsBlock(line: string): boolean {
	return (
		/^\s*$/.test(line) ||
		/^\s*```/.test(line) ||
		/^#{1,6}\s/.test(line) ||
		/^\s*>/.test(line) ||
		/^\s*(?:[-*+]|\d+[.)])\s+/.test(line) ||
		/^\s*(?:[-*_]\s*){3,}$/.test(line) ||
		line.includes("|")
	);
}

function resolveDocImageSrc(rawUrl: string, sourcePath: string): string | null {
	const clean = rawUrl.trim().split("#")[0]?.split("?")[0] ?? "";
	if (!clean || /^https?:/i.test(clean) || /^data:/i.test(clean)) return null;
	if (clean.startsWith("/showcase/") || clean.startsWith("/screens/")) return clean;
	const resolved = normalizeRelativePath(sourcePath, clean);
	if (resolved.startsWith("apps/web/public/showcase/")) {
		return `/showcase/${resolved.slice("apps/web/public/showcase/".length)}`;
	}
	if (resolved.startsWith("apps/web/public/screens/")) {
		return `/screens/${resolved.slice("apps/web/public/screens/".length)}`;
	}
	return null;
}

function parseStandaloneImage(line: string): { alt: string; url: string } | null {
	const trimmed = line.trim();
	const linked = trimmed.match(/^\[!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)\]\([^)]+\)$/);
	if (linked) return { alt: linked[1] ?? "", url: linked[2] ?? "" };
	const plain = trimmed.match(/^!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)$/);
	if (plain) return { alt: plain[1] ?? "", url: plain[2] ?? "" };
	return null;
}

export function renderMarkdown(
	markdown: string,
	sourcePath = "",
): { html: string; headings: DocsHeading[] } {
	let source = markdown.replace(/\r\n?/g, "\n");
	if (sourcePath === "README.md") {
		source = source.replace(/^(?:<p[\s\S]*?<\/p>\s*)+/i, "");
	}
	const lines = source.split("\n");
	const html: string[] = [];
	const headings: DocsHeading[] = [];
	const usedIds = new Map<string, number>();
	let index = 0;

	const nextHeadingId = (text: string) => {
		const base = slugify(text) || "section";
		const count = usedIds.get(base) ?? 0;
		usedIds.set(base, count + 1);
		return count === 0 ? base : `${base}-${count + 1}`;
	};

	while (index < lines.length) {
		const line = lines[index] ?? "";
		if (/^\s*$/.test(line)) {
			index++;
			continue;
		}
		const fence = line.match(/^\s*```\s*([\w+-]*)\s*$/);
		if (fence) {
			const language = fence[1] ?? "";
			const code: string[] = [];
			index++;
			while (index < lines.length && !/^\s*```\s*$/.test(lines[index] ?? "")) {
				code.push(lines[index] ?? "");
				index++;
			}
			if (index < lines.length) index++;
			const cls = language ? ` class="language-${escapeHtml(language)}"` : "";
			html.push(`<pre tabindex="0"><code${cls}>${escapeHtml(code.join("\n"))}</code></pre>`);
			continue;
		}
		const heading = line.match(/^(#{1,6})\s+(.+)$/);
		if (heading) {
			const level = heading[1]?.length ?? 1;
			const rawText = heading[2] ?? "";
			const text = stripInline(rawText);
			const id = nextHeadingId(text);
			html.push(`<h${level} id="${id}">${renderInline(rawText, sourcePath)}</h${level}>`);
			if (level >= 2 && level <= 4) headings.push({ id, text, level });
			index++;
			continue;
		}
		if (/^\s*(?:[-*_]\s*){3,}$/.test(line)) {
			html.push("<hr />");
			index++;
			continue;
		}
		const standaloneImage = parseStandaloneImage(line);
		if (standaloneImage) {
			const src = resolveDocImageSrc(standaloneImage.url, sourcePath);
			if (src) {
				const alt = escapeHtml(standaloneImage.alt);
				html.push(
					`<figure class="docs-figure"><img src="${escapeHtml(src)}" alt="${alt}" loading="lazy" decoding="async" />${alt ? `<figcaption>${alt}</figcaption>` : ""}</figure>`,
				);
				index++;
				continue;
			}
		}
		if (sourcePath === "README.md" && /^\s*\[!\[[^\]]*\]\(https?:\/\//.test(line)) {
			index++;
			continue;
		}
		if (/^\s*>/.test(line)) {
			const quote: string[] = [];
			while (index < lines.length && /^\s*>/.test(lines[index] ?? "")) {
				quote.push((lines[index] ?? "").replace(/^\s*>\s?/, ""));
				index++;
			}
			html.push(`<blockquote><p>${renderInline(quote.join(" "), sourcePath)}</p></blockquote>`);
			continue;
		}
		if (line.includes("|") && isTableSeparator(lines[index + 1] ?? "")) {
			const headers = splitTableRow(line);
			index += 2;
			const rows: string[][] = [];
			while (index < lines.length && (lines[index] ?? "").trim().includes("|")) {
				rows.push(splitTableRow(lines[index] ?? ""));
				index++;
			}
			const headHtml = headers.map((cell) => `<th>${renderInline(cell, sourcePath)}</th>`).join("");
			const bodyHtml = rows
				.map(
					(row) =>
						`<tr>${headers
							.map((_, col) => `<td>${renderInline(row[col] ?? "", sourcePath)}</td>`)
							.join("")}</tr>`,
				)
				.join("");
			html.push(
				`<div class="docs-table-wrap" tabindex="0"><table><thead><tr>${headHtml}</tr></thead><tbody>${bodyHtml}</tbody></table></div>`,
			);
			continue;
		}
		const unordered = line.match(/^\s*[-*+]\s+(.*)$/);
		const ordered = line.match(/^\s*\d+[.)]\s+(.*)$/);
		if (unordered || ordered) {
			const orderedList = Boolean(ordered);
			const items: string[] = [];
			while (index < lines.length) {
				const current = lines[index] ?? "";
				const match = orderedList
					? current.match(/^\s*\d+[.)]\s+(.*)$/)
					: current.match(/^\s*[-*+]\s+(.*)$/);
				if (match) {
					items.push(match[1] ?? "");
					index++;
				} else if (
					items.length > 0 &&
					/^\s{2,}\S/.test(current) &&
					!/^\s*(?:[-*+]|\d+[.)])\s+/.test(current)
				) {
					items[items.length - 1] = `${items[items.length - 1]} ${current.trim()}`;
					index++;
				} else {
					break;
				}
			}
			const tag = orderedList ? "ol" : "ul";
			html.push(
				`<${tag}>${items.map((item) => `<li>${renderInline(item, sourcePath)}</li>`).join("")}</${tag}>`,
			);
			continue;
		}
		const paragraph: string[] = [line.trim()];
		index++;
		while (
			index < lines.length &&
			!startsBlock(lines[index] ?? "") &&
			!/^#{1,6}\s/.test(lines[index] ?? "")
		) {
			paragraph.push((lines[index] ?? "").trim());
			index++;
		}
		html.push(`<p>${renderInline(paragraph.join(" "), sourcePath)}</p>`);
	}
	return { html: html.join("\n"), headings };
}

function stripForPlainText(markdown: string): string {
	return markdown
		.replace(/```[\s\S]*?```/g, " ")
		.replace(/`[^`]*`/g, " ")
		.replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
		.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
		.replace(/<[^>]+>/g, " ")
		.replace(/[#>*_|~-]+/g, " ")
		.replace(/\s+/g, " ")
		.trim();
}

const LOADER_BY_PATH = new Map<string, () => Promise<string>>();
LOADER_BY_PATH.set("README.md", loadReadme);
for (const [rawPath, loader] of Object.entries(rawDocLoaders)) {
	const path = rawPath.replace(/^.*?\/docs\//, "docs/");
	if (!isIncluded(path)) continue;
	LOADER_BY_PATH.set(path, loader);
}

function buildIndex(): DocsMeta[] {
	const paths = [...LOADER_BY_PATH.keys()];
	paths.sort((a, b) => {
		if (a === "README.md") return -1;
		if (b === "README.md") return 1;
		const catA = CATEGORY_ORDER.indexOf(categoryFor(a));
		const catB = CATEGORY_ORDER.indexOf(categoryFor(b));
		if (catA !== catB) return catA - catB;
		const titleA = DOC_TITLES[a] ?? titleFromMarkdown("", a);
		const titleB = DOC_TITLES[b] ?? titleFromMarkdown("", b);
		return titleA.localeCompare(titleB);
	});
	return paths.map((path, order) => ({
		path,
		title: DOC_TITLES[path] ?? titleFromMarkdown("", path),
		category: categoryFor(path),
		order,
	}));
}

export const DOCS_INDEX: DocsMeta[] = buildIndex();
const META_BY_PATH = new Map(DOCS_INDEX.map((meta) => [meta.path, meta]));
const articleCache = new Map<string, DocsArticle>();
const inflightCache = new Map<string, Promise<DocsArticle>>();
let allDocsPromise: Promise<DocsArticle[]> | null = null;

export async function loadDoc(path: string): Promise<DocsArticle> {
	const cached = articleCache.get(path);
	if (cached) return cached;
	const existing = inflightCache.get(path);
	if (existing) return existing;
	const loader = LOADER_BY_PATH.get(path);
	const meta = META_BY_PATH.get(path);
	if (!loader || !meta) {
		throw new Error(`Unknown documentation chapter: ${path}`);
	}
	const promise = loader()
		.then((markdown) => {
			const rendered = renderMarkdown(markdown, path);
			const article: DocsArticle = {
				...meta,
				title: titleFromMarkdown(markdown, path),
				description: descriptionFromMarkdown(markdown),
				markdown,
				html: rendered.html,
				headings: rendered.headings,
				plainText: stripForPlainText(markdown),
			};
			articleCache.set(path, article);
			inflightCache.delete(path);
			return article;
		})
		.catch((err) => {
			inflightCache.delete(path);
			throw err;
		});
	inflightCache.set(path, promise);
	return promise;
}

export function loadAllDocs(): Promise<DocsArticle[]> {
	if (!allDocsPromise) {
		allDocsPromise = Promise.all(DOCS_INDEX.map((meta) => loadDoc(meta.path))).catch((err) => {
			allDocsPromise = null;
			throw err;
		});
	}
	return allDocsPromise;
}

export function searchDocs(query: string, articles: DocsArticle[]): DocsArticle[] {
	const tokens = query
		.toLowerCase()
		.split(/\s+/)
		.map((token) => token.trim())
		.filter(Boolean)
		.slice(0, 6);
	if (tokens.length === 0) return [];
	const scored: Array<{ article: DocsArticle; score: number }> = [];
	for (const article of articles) {
		const title = article.title.toLowerCase();
		const headings = article.headings.map((heading) => heading.text.toLowerCase()).join(" ");
		const path = article.path.toLowerCase();
		const body = article.plainText.toLowerCase();
		let score = 0;
		let matchedAll = true;
		for (const token of tokens) {
			const inTitle = title.includes(token);
			const inHeadings = headings.includes(token);
			const inPath = path.includes(token);
			const bodyIndex = body.indexOf(token);
			if (!inTitle && !inHeadings && !inPath && bodyIndex < 0) {
				matchedAll = false;
				break;
			}
			if (inTitle) score += 24;
			if (inHeadings) score += 10;
			if (inPath) score += 6;
			if (bodyIndex >= 0) score += Math.min(8, body.split(token).length - 1);
		}
		if (matchedAll) scored.push({ article, score });
	}
	scored.sort((a, b) => b.score - a.score || a.article.order - b.article.order);
	return scored.map((entry) => entry.article);
}

export function searchSnippet(article: DocsArticle, query: string): string {
	const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
	const lower = article.plainText.toLowerCase();
	let index = -1;
	for (const token of tokens) {
		const found = lower.indexOf(token);
		if (found >= 0 && (index < 0 || found < index)) index = found;
	}
	if (index < 0) return article.description;
	const start = Math.max(0, index - 64);
	const end = Math.min(article.plainText.length, start + 210);
	return `${start > 0 ? "..." : ""}${article.plainText.slice(start, end)}${end < article.plainText.length ? "..." : ""}`;
}
