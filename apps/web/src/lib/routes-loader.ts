export const loadLoginPage = () =>
	import("../routes/login").then((m) => ({ default: m.LoginPage }));
export const loadCLIAuthPage = () =>
	import("../routes/cli-auth").then((m) => ({ default: m.CLIAuthPage }));
export const loadDocsPage = () => import("../routes/docs").then((m) => ({ default: m.DocsPage }));
export const loadConnectPage = () =>
	import("../routes/connect").then((m) => ({ default: m.ConnectPage }));
export const loadOverviewPage = () =>
	import("../routes/overview").then((m) => ({ default: m.OverviewPage }));
export const loadProjectsPage = () =>
	import("../routes/projects").then((m) => ({ default: m.ProjectsPage }));
export const loadProjectDetailPage = () =>
	import("../routes/project-detail").then((m) => ({ default: m.ProjectDetailPage }));
export const loadScansPage = () =>
	import("../routes/scans").then((m) => ({ default: m.ScansPage }));
export const loadScanDetailPage = () =>
	import("../routes/scans").then((m) => ({ default: m.ScanDetailPage }));
export const loadVulnerabilitiesPage = () =>
	import("../routes/vulnerabilities").then((m) => ({ default: m.VulnerabilitiesPage }));
export const loadJobsPage = () => import("../routes/jobs").then((m) => ({ default: m.JobsPage }));
export const loadIntelligencePage = () =>
	import("../routes/intelligence").then((m) => ({ default: m.IntelligencePage }));
export const loadNotificationsPage = () =>
	import("../routes/notifications").then((m) => ({ default: m.NotificationsPage }));
export const loadIntegrationsPage = () =>
	import("../routes/integrations").then((m) => ({ default: m.IntegrationsPage }));
export const loadDependenciesPage = () =>
	import("../routes/dependencies").then((m) => ({ default: m.DependenciesPage }));
export const loadSBOMPage = () => import("../routes/sbom").then((m) => ({ default: m.SBOMPage }));
export const loadSettingsPage = () =>
	import("../routes/settings").then((m) => ({ default: m.SettingsPage }));
export const loadUpdatesPage = () =>
	import("../routes/updates").then((m) => ({ default: m.UpdatesPage }));
export const loadAgentsPage = () =>
	import("../routes/agents").then((m) => ({ default: m.AgentsPage }));
export const loadPackageRiskPage = () =>
	import("../routes/package-risk").then((m) => ({ default: m.PackageRiskPage }));
export const loadShieldPage = () =>
	import("../routes/shield").then((m) => ({ default: m.ShieldPage }));
export const loadSecurityPage = () =>
	import("../routes/security").then((m) => ({ default: m.SecurityPage }));
export const loadCryptoPage = () =>
	import("../routes/crypto").then((m) => ({ default: m.CryptoPage }));
export const loadWatchtowerPage = () =>
	import("../routes/watchtower").then((m) => ({ default: m.WatchtowerPage }));
export const loadPublicGatePage = () =>
	import("../routes/public-gate").then((m) => ({ default: m.PublicGatePage }));
export const loadPublicViewPage = () =>
	import("../routes/public-view").then((m) => ({ default: m.PublicViewPage }));
export const loadCommandPalette = () =>
	import("../components/command-palette").then((m) => ({ default: m.CommandPalette }));

const ROUTE_LOADERS: Record<string, () => Promise<unknown>> = {
	"/": loadOverviewPage,
	"/login": loadLoginPage,
	"/cli-auth": loadCLIAuthPage,
	"/docs": loadDocsPage,
	"/connect": loadConnectPage,
	"/projects": loadProjectsPage,
	"/scans": loadScansPage,
	"/vulnerabilities": loadVulnerabilitiesPage,
	"/jobs": loadJobsPage,
	"/intelligence": loadIntelligencePage,
	"/notifications": loadNotificationsPage,
	"/integrations": loadIntegrationsPage,
	"/dependencies": loadDependenciesPage,
	"/sbom": loadSBOMPage,
	"/settings": loadSettingsPage,
	"/updates": loadUpdatesPage,
	"/agents": loadAgentsPage,
	"/packages/risk": loadPackageRiskPage,
	"/shield": loadShieldPage,
	"/security": loadSecurityPage,
	"/crypto": loadCryptoPage,
	"/watchtower": loadWatchtowerPage,
	"/gates": loadPublicGatePage,
	"/public": loadPublicViewPage,
};

const preloaded = new Set<string>();

export function preloadRoute(rawPath: string): void {
	const path = rawPath.split("?")[0]?.split("#")[0] || "/";
	if (preloaded.has(path)) return;
	const loader =
		ROUTE_LOADERS[path] ??
		(path.startsWith("/projects/")
			? loadProjectDetailPage
			: path.startsWith("/scans/")
				? loadScanDetailPage
				: path.startsWith("/gates/")
					? loadPublicGatePage
					: path.startsWith("/public/")
						? loadPublicViewPage
						: undefined);
	if (!loader) return;
	preloaded.add(path);
	void loader().catch(() => {
		preloaded.delete(path);
	});
}

let palettePreloaded = false;
export function preloadCommandPalette(): void {
	if (palettePreloaded) return;
	palettePreloaded = true;
	void loadCommandPalette().catch(() => {
		palettePreloaded = false;
	});
}
