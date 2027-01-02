import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, FolderGit2, Palette, Search, Terminal } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";

type Projects = ResponseOf<"/projects", "get">;
type PackageGroupsResponse = ResponseOf<"/findings/packages", "get">;
type PostureSnapshot = ResponseOf<"/reports/trends/snapshot", "post">;

interface CommandItem {
	id: string;
	group: string;
	label: string;
	detail: string;
	keywords: string;
	to?: string;
	run: () => void;
}

interface RecentJump {
	label: string;
	detail: string;
	to: string;
}

const RECENT_KEY = "parcelot-cmdk-recent";
const MAX_RECENT = 5;

function readRecent(): RecentJump[] {
	try {
		const raw = localStorage.getItem(RECENT_KEY);
		if (!raw) return [];
		const parsed = JSON.parse(raw);
		if (!Array.isArray(parsed)) return [];
		return parsed
			.filter(
				(x): x is RecentJump =>
					typeof x === "object" &&
					x !== null &&
					typeof x.label === "string" &&
					typeof x.detail === "string" &&
					typeof x.to === "string",
			)
			.slice(0, MAX_RECENT);
	} catch {
		return [];
	}
}

function saveRecent(entry: RecentJump) {
	try {
		const existing = readRecent().filter((item) => item.to !== entry.to);
		localStorage.setItem(RECENT_KEY, JSON.stringify([entry, ...existing].slice(0, MAX_RECENT)));
	} catch {
		// storage unavailable
	}
}

const NAV_ROUTES: { to: string; label: string; group: string; detail: string }[] = [
	{ to: "/", label: "Overview", group: "Navigate", detail: "Portfolio posture, cadence & fleet" },
	{
		to: "/projects",
		label: "Projects",
		group: "Navigate",
		detail: "Repositories & security posture",
	},
	{ to: "/scans", label: "Scans", group: "Navigate", detail: "Scan queue, pools & artifacts" },
	{
		to: "/vulnerabilities",
		label: "Vulnerabilities",
		group: "Navigate",
		detail: "Findings, OpenVEX assessments & remediation plans",
	},
	{
		to: "/intelligence",
		label: "Intelligence",
		group: "Navigate",
		detail: "KEV, EPSS, OSV, GHSA, NVD & severity scoring policy",
	},
	{
		to: "/watchtower",
		label: "Watchtower",
		group: "Navigate",
		detail: "Relevant advisory deltas, KEV/EPSS moves, matched news & digests",
	},
	{
		to: "/security",
		label: "Security",
		group: "Navigate",
		detail: "Attack paths, malware quarantine, threat feeds, attack surface & provenance",
	},
	{
		to: "/crypto",
		label: "Crypto readiness",
		group: "Navigate",
		detail: "Post-quantum TLS policy, CycloneDX 1.6 CBOM, Mosca HNDL & migration plan",
	},
	{
		to: "/sbom",
		label: "SBOM",
		group: "Navigate",
		detail: "CycloneDX / SPDX catalog, import & diff",
	},
	{
		to: "/dependencies",
		label: "Dependencies",
		group: "Navigate",
		detail: "Cross-repository package URL index",
	},
	{
		to: "/packages/risk",
		label: "Package risk",
		group: "Navigate",
		detail: "Package risk signals, versions, repositories and evidence",
	},
	{
		to: "/shield",
		label: "Shield decisions",
		group: "Navigate",
		detail: "Install-gate decisions, overrides and blocked packages",
	},
	{
		to: "/updates",
		label: "Updates",
		group: "Navigate",
		detail: "Renovate update orchestration & credential grants",
	},
	{
		to: "/agents",
		label: "Agents",
		group: "Navigate",
		detail: "Isolated remediation proposals & PR apply runs",
	},
	{
		to: "/jobs",
		label: "Jobs & Fleet",
		group: "Navigate",
		detail: "HA scheduler leader, worker drain/enable & OTel status",
	},
	{
		to: "/integrations",
		label: "Integrations",
		group: "Navigate",
		detail: "GitHub Apps, webhooks & CI/CD CLI Quick-Connect",
	},
	{
		to: "/connect",
		label: "Connect agents & CLI",
		group: "Navigate",
		detail: "Create scoped tokens, copy MCP client configs, and view last agent connection",
	},
	{
		to: "/cli-auth",
		label: "Authorize CLI Device",
		group: "Navigate",
		detail: "Approve browser device code for `parcelot connect`",
	},
	{
		to: "/notifications",
		label: "Notifications",
		group: "Navigate",
		detail: "Signed webhooks & Slack alert delivery rules",
	},
	{
		to: "/docs",
		label: "Documentation",
		group: "Navigate",
		detail: "Offline architecture, operations, and integration docs",
	},
	{
		to: "/settings",
		label: "Settings",
		group: "Navigate",
		detail: "Organization members, team ACLs & scoped API tokens",
	},
	{
		to: "/settings?tab=autonomy",
		label: "Autonomy & boundaries",
		group: "Control plane",
		detail: "Self-hosted vs external service map and offline readiness",
	},
	{
		to: "/settings?tab=audit",
		label: "Audit Log",
		group: "Control plane",
		detail: "Organization audit trail & compliance activity",
	},
	{
		to: "/settings?tab=sso",
		label: "OIDC SSO",
		group: "Control plane",
		detail: "Single sign-on providers & identity federation",
	},
	{
		to: "/settings?tab=policy",
		label: "Organization Policy",
		group: "Control plane",
		detail: "Severity scoring & organization security policy",
	},
	{
		to: "/settings?tab=sessions",
		label: "Active Sessions",
		group: "Control plane",
		detail: "Signed-in sessions & device revocation",
	},
	{
		to: "/integrations",
		label: "OCI Registries & Webhooks",
		group: "Control plane",
		detail: "Container registries, webhook delivery & automation hooks",
	},
	{
		to: "/sbom",
		label: "Compliance Profiles",
		group: "Control plane",
		detail: "SBOM compliance profiles, exports & attestations",
	},
];

export function CommandPalette({
	open,
	onClose,
	onToggleTheme,
	onToggleRail,
}: {
	open: boolean;
	onClose: () => void;
	onToggleTheme: () => void;
	onToggleRail?: () => void;
}) {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const nav = useNavigate();
	const qc = useQueryClient();
	const [query, setQuery] = useState("");
	const [cursor, setCursor] = useState(0);
	const [status, setStatus] = useState("");
	const [recent, setRecent] = useState<RecentJump[]>([]);
	const inputRef = useRef<HTMLInputElement>(null);
	const dialogRef = useRef<HTMLDivElement>(null);
	const restoreFocusRef = useRef<HTMLElement | null>(null);

	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		enabled: open && !!user,
	});
	const packages = useQuery({
		queryKey: ["portfolio-packages", "board"],
		queryFn: () => api.get<PackageGroupsResponse>("/findings/packages?sort=impact&limit=200"),
		enabled: open && !!user,
	});

	useEffect(() => {
		if (!open) return;
		setQuery("");
		setCursor(0);
		setStatus("");
		setRecent(readRecent());
		restoreFocusRef.current = document.activeElement as HTMLElement | null;
		const timer = window.setTimeout(() => {
			inputRef.current?.focus();
		}, 10);

		const dialog = dialogRef.current;
		const onKey = (e: globalThis.KeyboardEvent) => {
			if (e.key !== "Tab" || !dialog) return;
			const focusableEls = Array.from(
				dialog.querySelectorAll<HTMLElement>(
					'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
				),
			).filter((el) => el.offsetParent !== null || el === document.activeElement);
			if (focusableEls.length === 0) return;
			const first = focusableEls[0]!;
			const last = focusableEls[focusableEls.length - 1]!;
			const active = document.activeElement as HTMLElement | null;
			if (e.shiftKey) {
				if (active === first || !dialog.contains(active)) {
					e.preventDefault();
					last.focus();
				}
			} else {
				if (active === last || !dialog.contains(active)) {
					e.preventDefault();
					first.focus();
				}
			}
		};
		window.addEventListener("keydown", onKey, true);

		return () => {
			window.clearTimeout(timer);
			window.removeEventListener("keydown", onKey, true);
			const restore = restoreFocusRef.current;
			if (restore && typeof restore.focus === "function") {
				restore.focus();
			}
			restoreFocusRef.current = null;
		};
	}, [open]);

	const allItems = useMemo<CommandItem[]>(() => {
		const jump = (label: string, detail: string, to: string) => {
			saveRecent({ label, detail, to });
			nav(to);
			onClose();
		};
		const recentItems: CommandItem[] = recent.map((r) => ({
			id: `recent:${r.to}`,
			group: "Recent",
			label: r.label,
			detail: r.detail,
			keywords: `${r.label} ${r.detail} ${r.to}`.toLowerCase(),
			to: r.to,
			run: () => jump(r.label, r.detail, r.to),
		}));
		const routeItems: CommandItem[] = NAV_ROUTES.map((r) => ({
			id: `route:${r.to}:${r.label}`,
			group: r.group,
			label: r.label,
			detail: r.detail,
			keywords: `${r.label} ${r.to} ${r.detail}`.toLowerCase(),
			to: r.to,
			run: () => jump(r.label, r.detail, r.to),
		}));
		const repoItems: CommandItem[] = (projects.data?.projects ?? []).map((p) => {
			const to = `/projects/${p.id}`;
			const detail = `${p.provider} · ${p.default_branch}`;
			return {
				id: `proj:${p.id}`,
				group: "Repositories",
				label: p.repo_full_name,
				detail,
				keywords: `${p.repo_full_name} ${p.provider} ${p.default_branch}`.toLowerCase(),
				to,
				run: () => jump(p.repo_full_name, detail, to),
			};
		});
		const pkgItems: CommandItem[] = (packages.data?.packages ?? []).map((g) => {
			const to = `/vulnerabilities?project=${encodeURIComponent(g.project_id)}&q=${encodeURIComponent(g.package_name)}`;
			const advPreview = g.vulnerability_ids.slice(0, 3).join(", ");
			const detail = `${g.project_name} · ${g.finding_count} ${g.finding_count === 1 ? "advisory" : "advisories"}${advPreview ? ` · ${advPreview}` : ""}`;
			return {
				id: `pkg:${g.key}`,
				group: "Vulnerable packages",
				label: `${g.package_name}@${g.package_version}`,
				detail,
				keywords:
					`${g.package_name} ${g.project_name} ${g.ecosystem} ${g.vulnerability_ids.join(" ")}`.toLowerCase(),
				to,
				run: () => jump(`${g.package_name}`, detail, to),
			};
		});
		const actions: CommandItem[] = [
			{
				id: "action:triage",
				group: "Actions",
				label: "One-at-a-time triage",
				detail: "Open the keyboard-first vulnerability triage deck",
				keywords: "triage deck keyboard review one at a time",
				to: "/vulnerabilities?triage=1",
				run: () =>
					jump("One-at-a-time triage", "Vulnerability triage deck", "/vulnerabilities?triage=1"),
			},
			{
				id: "action:copy-cli",
				group: "Actions",
				label: "Copy local CI scan command",
				detail: "parcelot ci scan .",
				keywords: "copy cli scan command local terminal",
				run: () => {
					const cmd = "parcelot ci scan .";
					if (navigator.clipboard?.writeText) {
						void navigator.clipboard
							.writeText(cmd)
							.then(() => setStatus(`Copied: ${cmd}`))
							.catch(() => setStatus(`Command: ${cmd}`));
					} else {
						setStatus(`Command: ${cmd}`);
					}
				},
			},
			...(canAdmin
				? [
						{
							id: "action:snapshot",
							group: "Actions",
							label: "Capture posture snapshot",
							detail: "Record today's findings count from latest repository scans",
							keywords: "capture posture snapshot trend history",
							run: () => {
								setStatus("Capturing posture snapshot...");
								void api
									.post<PostureSnapshot>("/reports/trends/snapshot")
									.then((res) => {
										setStatus(
											`Snapshot captured: ${res.snapshot.total_findings.toLocaleString()} findings.`,
										);
										void qc.invalidateQueries({ queryKey: ["posture-trends"] });
										void qc.invalidateQueries({ queryKey: ["board-bootstrap"] });
									})
									.catch((err) => {
										setStatus(
											err instanceof APIError ? err.message : "Could not capture posture snapshot.",
										);
									});
							},
						},
					]
				: []),
			...(onToggleRail
				? [
						{
							id: "action:rail",
							group: "Actions",
							label: "Toggle sidebar rail",
							detail: "Expand or collapse primary navigation (Ctrl+B / Cmd+B)",
							keywords: "toggle sidebar rail collapse expand nav",
							run: () => {
								onToggleRail();
								onClose();
							},
						},
					]
				: []),
			{
				id: "action:theme",
				group: "Actions",
				label: "Toggle color theme (paper / ink)",
				detail: "Switch between light paper and dark ink mode",
				keywords: "theme dark light paper ink mode",
				run: () => {
					onToggleTheme();
					onClose();
				},
			},
		];
		return [...recentItems, ...routeItems, ...repoItems, ...pkgItems, ...actions];
	}, [
		projects.data?.projects,
		packages.data?.packages,
		recent,
		canAdmin,
		nav,
		qc,
		onClose,
		onToggleTheme,
		onToggleRail,
	]);

	const filtered = useMemo(() => {
		const q = query.trim().toLowerCase();
		if (!q) return allItems.filter((i) => i.group !== "Vulnerable packages").slice(0, 14);
		return allItems
			.filter((item) => item.group !== "Recent" && item.keywords.includes(q))
			.slice(0, 16);
	}, [allItems, query]);

	useEffect(() => {
		if (cursor >= filtered.length) {
			setCursor(0);
		}
	}, [cursor, filtered.length]);

	if (!open) return null;

	function onKeyDown(e: KeyboardEvent<HTMLDivElement>) {
		if (e.key === "Escape") {
			e.preventDefault();
			onClose();
			return;
		}
		if (e.key === "ArrowDown") {
			e.preventDefault();
			setCursor((c) => (filtered.length > 0 ? (c + 1) % filtered.length : 0));
			return;
		}
		if (e.key === "ArrowUp") {
			e.preventDefault();
			setCursor((c) => (filtered.length > 0 ? (c - 1 + filtered.length) % filtered.length : 0));
			return;
		}
		if (e.key === "Enter" && filtered[cursor]) {
			e.preventDefault();
			filtered[cursor].run();
		}
	}

	return (
		<div className="cmdk-backdrop" onMouseDown={onClose}>
			<div
				className="cmdk-dialog"
				role="dialog"
				aria-modal="true"
				aria-label="Command palette"
				ref={dialogRef}
				onMouseDown={(e) => e.stopPropagation()}
				onKeyDown={onKeyDown}
			>
				<div className="cmdk-input-wrap">
					<Search size={16} strokeWidth={1.8} className="cmdk-icon" aria-hidden="true" />
					<input
						ref={inputRef}
						type="search"
						className="cmdk-input"
						value={query}
						onChange={(e) => {
							setQuery(e.target.value);
							setCursor(0);
							setStatus("");
						}}
						placeholder="Jump to route, repository, or action…"
						aria-label="Search routes, repositories, and actions"
						spellCheck={false}
					/>
					<kbd className="cmdk-kbd">Esc</kbd>
				</div>
				{status && (
					<div className="cmdk-status" role="status" aria-live="polite">
						{status}
					</div>
				)}
				<div className="cmdk-list" role="listbox" aria-label="Matching commands">
					{filtered.length === 0 ? (
						<div className="cmdk-empty">No matching routes, packages, or repositories.</div>
					) : (
						filtered.map((item, idx) => (
							<button
								key={item.id}
								type="button"
								role="option"
								aria-selected={idx === cursor}
								className={`cmdk-item ${idx === cursor ? "is-selected" : ""}`}
								onMouseEnter={() => setCursor(idx)}
								onClick={item.run}
							>
								<span className="cmdk-item-icon" aria-hidden="true">
									{item.group === "Repositories" ? (
										<FolderGit2 size={14} strokeWidth={1.8} />
									) : item.group === "Actions" ? (
										<Palette size={14} strokeWidth={1.8} />
									) : (
										<Terminal size={14} strokeWidth={1.8} />
									)}
								</span>
								<span className="cmdk-item-main">
									<span className="cmdk-item-label">{item.label}</span>
									<span className="cmdk-item-detail">{item.detail}</span>
								</span>
								<span className="cmdk-item-group">{item.group}</span>
								<ArrowRight size={13} strokeWidth={1.8} className="cmdk-go" aria-hidden="true" />
							</button>
						))
					)}
				</div>
			</div>
		</div>
	);
}
