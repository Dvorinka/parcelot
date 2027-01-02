import "@fontsource-variable/instrument-sans/wght.css";
import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import { AuthProvider } from "./lib/auth";
import { initSentry } from "./lib/sentry";
import {
	loadAgentsPage,
	loadCLIAuthPage,
	loadConnectPage,
	loadCryptoPage,
	loadDependenciesPage,
	loadDocsPage,
	loadIntegrationsPage,
	loadIntelligencePage,
	loadJobsPage,
	loadLoginPage,
	loadNotificationsPage,
	loadOverviewPage,
	loadPackageRiskPage,
	loadProjectDetailPage,
	loadProjectsPage,
	loadPublicGatePage,
	loadPublicViewPage,
	loadSBOMPage,
	loadScanDetailPage,
	loadScansPage,
	loadSecurityPage,
	loadSettingsPage,
	loadShieldPage,
	loadUpdatesPage,
	loadVulnerabilitiesPage,
	loadWatchtowerPage,
} from "./lib/routes-loader";
import { Layout } from "./components/layout";
import { RouteErrorBoundary } from "./components/route-error";
import { ConfirmHost } from "./components/controls";
import { Loading } from "./components/ui";

const LoginPage = lazy(loadLoginPage);
const CLIAuthPage = lazy(loadCLIAuthPage);
const DocsPage = lazy(loadDocsPage);
const ConnectPage = lazy(loadConnectPage);
const OverviewPage = lazy(loadOverviewPage);
const ProjectsPage = lazy(loadProjectsPage);
const ProjectDetailPage = lazy(loadProjectDetailPage);
const ScansPage = lazy(loadScansPage);
const ScanDetailPage = lazy(loadScanDetailPage);
const VulnerabilitiesPage = lazy(loadVulnerabilitiesPage);
const JobsPage = lazy(loadJobsPage);
const IntelligencePage = lazy(loadIntelligencePage);
const NotificationsPage = lazy(loadNotificationsPage);
const IntegrationsPage = lazy(loadIntegrationsPage);
const DependenciesPage = lazy(loadDependenciesPage);
const SBOMPage = lazy(loadSBOMPage);
const SettingsPage = lazy(loadSettingsPage);
const UpdatesPage = lazy(loadUpdatesPage);
const AgentsPage = lazy(loadAgentsPage);
const PackageRiskPage = lazy(loadPackageRiskPage);
const ShieldPage = lazy(loadShieldPage);
const SecurityPage = lazy(loadSecurityPage);
const CryptoPage = lazy(loadCryptoPage);
const WatchtowerPage = lazy(loadWatchtowerPage);
const PublicGatePage = lazy(loadPublicGatePage);
const PublicViewPage = lazy(loadPublicViewPage);
const load = (el: React.ReactNode) => (
	<Suspense
		fallback={
			<Loading>
				<div className="h-64" />
			</Loading>
		}
	>
		{el}
	</Suspense>
);

const router = createBrowserRouter([
	{ path: "/login", element: load(<LoginPage />), errorElement: <RouteErrorBoundary /> },
	{ path: "/cli-auth", element: load(<CLIAuthPage />), errorElement: <RouteErrorBoundary /> },
	{ path: "/docs", element: load(<DocsPage />), errorElement: <RouteErrorBoundary /> },
	{ path: "/gates/:id", element: load(<PublicGatePage />), errorElement: <RouteErrorBoundary /> },
	{
		path: "/public/:publicId",
		element: load(<PublicViewPage />),
		errorElement: <RouteErrorBoundary />,
	},
	{
		path: "/",
		element: <Layout />,
		errorElement: <RouteErrorBoundary />,
		children: [
			{
				errorElement: <RouteErrorBoundary embedded />,
				children: [
					{ index: true, element: load(<OverviewPage />) },
					{ path: "projects", element: load(<ProjectsPage />) },
					{ path: "projects/:id", element: load(<ProjectDetailPage />) },
					{ path: "jobs", element: load(<JobsPage />) },
					{ path: "scans", element: load(<ScansPage />) },
					{ path: "scans/:id", element: load(<ScanDetailPage />) },
					{ path: "integrations", element: load(<IntegrationsPage />) },
					{ path: "notifications", element: load(<NotificationsPage />) },
					{ path: "settings", element: load(<SettingsPage />) },
					{ path: "dependencies", element: load(<DependenciesPage />) },
					{ path: "vulnerabilities", element: load(<VulnerabilitiesPage />) },
					{ path: "intelligence", element: load(<IntelligencePage />) },
					{ path: "updates", element: load(<UpdatesPage />) },
					{ path: "sbom", element: load(<SBOMPage />) },
					{ path: "agents", element: load(<AgentsPage />) },
					{ path: "packages/risk", element: load(<PackageRiskPage />) },
					{ path: "shield", element: load(<ShieldPage />) },
					{ path: "security", element: load(<SecurityPage />) },
					{ path: "crypto", element: load(<CryptoPage />) },
					{ path: "watchtower", element: load(<WatchtowerPage />) },
					{ path: "connect", element: load(<ConnectPage />) },
				],
			},
		],
	},
]);

initSentry();

const qc = new QueryClient({
	defaultOptions: {
		queries: { staleTime: 15000, gcTime: 5 * 60_000, retry: 1, refetchOnWindowFocus: false },
	},
});
createRoot(document.getElementById("root")!).render(
	<StrictMode>
		<QueryClientProvider client={qc}>
			<AuthProvider>
				<RouterProvider router={router} />
				<ConfirmHost />
			</AuthProvider>
		</QueryClientProvider>
	</StrictMode>,
);
