import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { LogOut, Menu, Moon, Search, Sun, X } from "lucide-react";
import { Suspense, lazy, useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { BRAND, BrandMark } from "./brand";
import { Glyph, type GlyphName } from "./glyph";
import { loadCommandPalette, preloadCommandPalette, preloadRoute } from "../lib/routes-loader";
const CommandPalette = lazy(loadCommandPalette);
import { useTheme } from "./ui";
import { ShortcutSheet } from "./shortcut-sheet";

type NavItem = {
	to: string;
	label: string;
	icon: GlyphName;
	end?: boolean;
};

const PRIMARY_NAV: NavItem[] = [
	{ to: "/", label: "Board", icon: "board", end: true },
	{ to: "/projects", label: "Projects", icon: "projects" },
	{ to: "/vulnerabilities", label: "Vulnerabilities", icon: "vulnerabilities" },
	{ to: "/intelligence", label: "Intelligence", icon: "intelligence" },
	{ to: "/dependencies", label: "Dependencies", icon: "dependencies" },
];

const OPS_NAV: NavItem[] = [
	{ to: "/watchtower", label: "Watchtower", icon: "watchtower" },
	{ to: "/shield", label: "Shield", icon: "shield" },
	{ to: "/security", label: "Security", icon: "security" },
	{ to: "/crypto", label: "Crypto", icon: "crypto" },
	{ to: "/scans", label: "Scans", icon: "scans" },
	{ to: "/sbom", label: "SBOM", icon: "sbom" },
	{ to: "/updates", label: "Updates", icon: "updates" },
	{ to: "/agents", label: "Agents", icon: "agents" },
	{ to: "/jobs", label: "Jobs", icon: "jobs" },
];

const WORKSPACE_NAV: NavItem[] = [
	{ to: "/integrations", label: "Integrations", icon: "integrations" },
	{ to: "/notifications", label: "Notifications", icon: "notifications" },
	{ to: "/connect", label: "Connect", icon: "connect" },
	{ to: "/settings", label: "Settings", icon: "settings" },
];

type Overview = ResponseOf<"/overview", "get">;
type Meta = ResponseOf<"/meta", "get">;

const RAIL_KEY = "parcelot-rail";

function readCollapsed(): boolean {
	try {
		return localStorage.getItem(RAIL_KEY) === "closed";
	} catch {
		return false;
	}
}

export function Layout() {
	const { user, loading, logout } = useAuth();
	const nav = useNavigate();
	const { pathname } = useLocation();
	const [theme, toggleTheme] = useTheme();
	const [menuOpen, setMenuOpen] = useState(false);
	const [paletteOpen, setPaletteOpen] = useState(false);
	const [shortcutsOpen, setShortcutsOpen] = useState(false);
	const [collapsed, setCollapsed] = useState(readCollapsed);

	useEffect(() => {
		try {
			localStorage.setItem(RAIL_KEY, collapsed ? "closed" : "open");
		} catch {
			// Storage unavailable: the choice still holds for this visit.
		}
	}, [collapsed]);

	const { data: meta } = useQuery({
		queryKey: ["meta"],
		queryFn: () => api.get<Meta>("/meta"),
		staleTime: Infinity,
	});

	const { data: overview } = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: (q) => {
			const o = q.state.data?.overview;
			return (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0 ? 15000 : 60000;
		},
		// OverviewPage fetches /board/bootstrap and seeds ["overview"] directly on "/".
		enabled: !!user && pathname !== "/",
	});

	useEffect(() => {
		if (!loading && !user) nav("/login", { replace: true });
	}, [loading, user, nav]);

	useEffect(() => {
		setMenuOpen(false);
	}, [pathname]);

	useEffect(() => {
		if (!menuOpen) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setMenuOpen(false);
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [menuOpen]);

	useEffect(() => {
		const onGlobalKey = (e: KeyboardEvent) => {
			if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
				if (document.querySelector('[data-testid="shortcut-sheet"]')) return;
				e.preventDefault();
				setPaletteOpen((open) => !open);
			}
			if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
				e.preventDefault();
				setCollapsed((c) => !c);
			}
			if (e.key === "?" && !e.metaKey && !e.ctrlKey && !e.altKey) {
				if (e.defaultPrevented) return;
				const inField = (node: EventTarget | null) => {
					if (!(node instanceof HTMLElement)) return false;
					if (node.isContentEditable) return true;
					return Boolean(
						node.closest('input, textarea, select, [contenteditable="true"], [contenteditable=""]'),
					);
				};
				if (inField(e.target) || inField(document.activeElement)) return;
				if (document.querySelector('[role="dialog"], .drawer-layer, .cmdk-backdrop')) return;
				e.preventDefault();
				setShortcutsOpen(true);
			}
		};
		window.addEventListener("keydown", onGlobalKey);
		return () => window.removeEventListener("keydown", onGlobalKey);
	}, []);

	if (loading || !user) {
		return (
			<div className="boot">
				<BrandMark size={64} title={`Loading ${BRAND}`} />
			</div>
		);
	}

	const o = overview?.overview;
	const running = o?.jobs_running ?? 0;
	const attention =
		(o?.connections_error ?? 0) + (o?.jobs_failed ?? 0) + (o?.webhook_failed_24h ?? 0);
	const versionLabel = meta?.version ? `v${meta.version}` : "";
	const shortCommit = meta?.commit ? meta.commit.slice(0, 7) : "";
	const versionText = versionLabel
		? shortCommit
			? `${versionLabel} · ${shortCommit}`
			: versionLabel
		: "";
	const versionTitle = meta
		? [
				`${BRAND} ${versionLabel}`,
				meta.commit ? `commit ${meta.commit}` : "",
				meta.built_at ? `built ${meta.built_at}` : "",
			]
				.filter(Boolean)
				.join(" · ")
		: undefined;
	const userInitial = (user.name || user.email || "P").trim().slice(0, 1).toUpperCase();

	const renderNavItem = (item: NavItem) => {
		return (
			<NavLink
				key={item.to}
				to={item.to}
				end={item.end}
				className="rail-link"
				title={collapsed ? item.label : undefined}
				onMouseEnter={() => preloadRoute(item.to)}
				onFocus={() => preloadRoute(item.to)}
			>
				<Glyph name={item.icon} />
				<span>{item.label}</span>
				{item.to === "/jobs" && running > 0 && (
					<span className="rail-count" aria-label={`${running} running`}>
						{running}
					</span>
				)}
			</NavLink>
		);
	};

	return (
		<div className="shell" data-rail={collapsed ? "closed" : "open"}>
			<a className="skip-link" href="#main-content">
				Skip to content
			</a>
			{menuOpen && (
				<button
					type="button"
					className="rail-backdrop"
					aria-label="Close navigation"
					onClick={() => setMenuOpen(false)}
				/>
			)}
			<aside id="primary-nav" className={menuOpen ? "rail open" : "rail"} aria-label="Primary">
				<div className="rail-head" data-knight-field>
					<div className="rail-brand-wrap">
						<Link to="/" className="brand" aria-label={`${BRAND} board`}>
							<BrandMark size={34} />
							<span>{BRAND}</span>
						</Link>
						{versionText && (
							<span className="nav-version" data-testid="app-version" title={versionTitle}>
								{versionText}
							</span>
						)}
					</div>
					<div className="rail-head-actions">
						<button
							type="button"
							className="iconbtn rail-collapse"
							aria-label={collapsed ? "Open sidebar" : "Close sidebar"}
							title={`${collapsed ? "Open" : "Close"} sidebar (Ctrl+B / Cmd+B)`}
							aria-expanded={!collapsed}
							aria-controls="primary-nav"
							onClick={() => setCollapsed((c) => !c)}
						>
							<Glyph name="rail" />
						</button>
						<button
							type="button"
							className="iconbtn rail-theme-btn"
							aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
							title={theme === "paper" ? "Dark theme" : "Light theme"}
							onClick={toggleTheme}
						>
							{theme === "paper" ? (
								<Moon size={15} strokeWidth={1.8} aria-hidden="true" />
							) : (
								<Sun size={15} strokeWidth={1.8} aria-hidden="true" />
							)}
						</button>
						<button
							type="button"
							className="iconbtn rail-close"
							aria-label="Close navigation"
							onClick={() => setMenuOpen(false)}
						>
							<X size={16} strokeWidth={1.8} aria-hidden="true" />
						</button>
					</div>
				</div>

				<button
					type="button"
					className="rail-search"
					title="Search routes and repositories"
					onMouseEnter={preloadCommandPalette}
					onFocus={preloadCommandPalette}
					onClick={() => setPaletteOpen(true)}
				>
					<Search size={13.5} strokeWidth={1.8} aria-hidden="true" />
					<span>Search…</span>
					<kbd className="cmdk-kbd">⌘K</kbd>
				</button>

				<nav className="rail-nav" aria-label="Control plane sections">
					<div className="rail-group">{PRIMARY_NAV.map(renderNavItem)}</div>
					<div className="rail-group">
						<div className="rail-label">Operations</div>
						{OPS_NAV.map(renderNavItem)}
					</div>
				</nav>

				<div className="rail-foot">
					{WORKSPACE_NAV.map(renderNavItem)}
					<div className="rail-user">
						<span className="rail-user-avatar" aria-hidden="true">
							{userInitial}
						</span>
						<div className="rail-user-meta">
							<div className="rail-user-email" title={user.email}>
								{user.email}
							</div>
							<div className="rail-user-role">{user.role}</div>
						</div>
						<button
							type="button"
							className="iconbtn"
							aria-label={`Sign out ${user.email}`}
							title="Sign out"
							onClick={async () => {
								await logout();
								nav("/login");
							}}
						>
							<LogOut size={14} strokeWidth={1.8} aria-hidden="true" />
						</button>
					</div>
				</div>
			</aside>
			<div className="shell-main">
				<header className={attention > 0 ? "topbar has-attention" : "topbar"}>
					<div className="topbar-left" data-knight-field>
						<button
							type="button"
							className="iconbtn rail-toggle"
							aria-label="Open navigation"
							aria-expanded={menuOpen}
							aria-controls="primary-nav"
							onClick={() => setMenuOpen(true)}
						>
							<Menu size={17} strokeWidth={1.8} aria-hidden="true" />
						</button>
						<Link to="/" className="brand topbar-brand" aria-label={`${BRAND} board`}>
							<BrandMark size={26} />
							<span>{BRAND}</span>
						</Link>
						{versionText && (
							<span className="nav-version topbar-version" title={versionTitle}>
								{versionLabel}
							</span>
						)}
					</div>
					<div className="topbar-actions">
						{attention > 0 && (
							<Link
								className="attention"
								to="/jobs"
								title="Failed jobs, connection errors and webhook faults in the last 24 hours"
							>
								<i aria-hidden="true" />
								{attention} need attention
							</Link>
						)}
						<button
							type="button"
							className="cmdk-trigger topbar-cmdk"
							title="Command palette (Ctrl+K / Cmd+K)"
							onMouseEnter={preloadCommandPalette}
							onFocus={preloadCommandPalette}
							onClick={() => setPaletteOpen(true)}
						>
							<Search size={13.5} strokeWidth={1.8} aria-hidden="true" />
							<span>Jump</span>
							<kbd className="cmdk-kbd">⌘K</kbd>
						</button>
						<button
							type="button"
							className="iconbtn"
							aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
							title={theme === "paper" ? "Dark theme" : "Light theme"}
							onClick={toggleTheme}
						>
							{theme === "paper" ? (
								<Moon size={15} strokeWidth={1.8} aria-hidden="true" />
							) : (
								<Sun size={15} strokeWidth={1.8} aria-hidden="true" />
							)}
						</button>
					</div>
				</header>
				<main id="main-content" className="page">
					<Outlet />
				</main>
			</div>
			{paletteOpen && (
				<Suspense fallback={null}>
					<CommandPalette
						open={paletteOpen}
						onClose={() => setPaletteOpen(false)}
						onToggleTheme={toggleTheme}
						onToggleRail={() => setCollapsed((c) => !c)}
					/>
				</Suspense>
			)}
			<ShortcutSheet open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
		</div>
	);
}
