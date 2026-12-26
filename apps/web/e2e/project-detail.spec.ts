import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080" },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

async function attachErrorWatch(page: Page): Promise<string[]> {
	const errors: string[] = [];
	page.on("pageerror", (err) => errors.push(err.message));
	return errors;
}

async function assertHealthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

async function firstProjectId(page: Page): Promise<string> {
	const res = await page.request.get("/api/v1/projects");
	if (!res.ok()) throw new Error(`projects request failed: ${res.status()}`);
	const data = await res.json();
	const id = data.projects?.[0]?.id as string | undefined;
	if (!id) throw new Error("no projects in the seeded database");
	return id;
}

test.describe("project detail page", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px: board, latest scan, and all tabs stay healthy`, async ({
				page,
			}) => {
				await login(page);
				const projectId = await firstProjectId(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);

				await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });
				await expect(page.locator("main, .page").first()).toBeVisible();
				await assertHealthy(page, `project detail ${width} ${theme}`, errors);

				// The board (or calm knight when clean) and latest scan sit above the tabs.
				await expect(page.locator(".pn-split")).toBeVisible();
				await expect(page.getByText("Latest scan")).toBeVisible();

				// Every tab is reachable and healthy.
				for (const tab of ["Fixes", "Packages", "Scans", "Automation", "Settings"]) {
					await page.getByRole("button", { name: new RegExp(`^${tab}`) }).click();
					await page.waitForLoadState("networkidle");
					await assertHealthy(page, `project detail tab=${tab} ${width} ${theme}`, errors);
				}
			});
		}
	}

	test("header pluralizes advisory, package and fixed-version grammar", async ({ page }) => {
		await login(page);
		const projectId = await firstProjectId(page);
		const basePackage = {
			key: "pkg:npm/lodash@4.17.20",
			project_id: projectId,
			project_name: "acme/demo",
			ecosystem: "npm",
			package_name: "lodash",
			package_version: "4.17.20",
			package_purl: "pkg:npm/lodash@4.17.20",
			source_path: "package-lock.json",
			exposure: "runtime",
			environments: ["production"],
			production: true,
			reachability: "reachable",
			reachability_source: "imported",
			finding_count: 1,
			critical: 0,
			high: 1,
			medium: 0,
			low: 0,
			unknown: 0,
			fixable_count: 1,
			unassessed_count: 0,
			max_severity: "HIGH",
			effective_severity: "HIGH",
			kev_exploited: false,
			max_epss: null,
			vulnerability_ids: ["GHSA-test"],
			source_keys: ["osv"],
			suggested_version: "4.17.21",
			can_try_pr: true,
			pr_blocker: "",
			can_track_issue: true,
			can_plan_update: false,
			open_pr_url: "",
			open_pr_number: 0,
			open_issue_url: "",
			open_issue_number: 0,
			finished_at: "2026-12-25T00:00:00Z",
		};
		const baseSummary = {
			total: 1,
			critical: 0,
			high: 1,
			medium: 0,
			low: 0,
			unknown: 0,
			fixable: 1,
			kev: 0,
			unassessed: 0,
			total_packages: 1,
			fixable_packages: 1,
			ecosystems: [],
			exposure_runtime: 1,
			exposure_development: 0,
			exposure_unknown: 0,
			reachability_reachable: 1,
			reachability_imported: 0,
			reachability_unreachable: 0,
			reachability_unknown: 0,
			environment_production: 1,
			environment_staging: 0,
			environment_development: 0,
			environment_unknown: 0,
		};
		let packages: Record<string, unknown>[] = [basePackage];
		let summary = baseSummary;
		await page.route(/\/api\/v1\/findings\/packages\?/, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: "application/json",
				body: JSON.stringify({
					packages,
					summary,
					page: { limit: 200, offset: 0, total: packages.length },
				}),
			});
		});
		await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });
		const heading = page.getByRole("heading", { level: 1 });
		await expect(heading).toHaveText("1 advisory across 1 package. 1 has a fixed version.");
		await expect(page.getByText("clears 1 of 1 advisory")).toBeVisible();
		await expect(page.getByText("1 advisory · open in Vulnerabilities")).toBeVisible();
		await expect(page.locator(".pn-map-label")).toContainText("lodash");
		await expect(page.locator(".pn-map-label")).toContainText("1 advisory");
		await expect(page.locator(".pn-map-label em")).toHaveCSS("opacity", "1");
		await expect(page.getByText(/1 advisories/)).toHaveCount(0);
		packages = [
			{ ...basePackage, finding_count: 2, fixable_count: 2 },
			{
				...basePackage,
				key: "pkg:npm/minimist@1.2.5",
				package_name: "minimist",
				finding_count: 2,
				fixable_count: 2,
			},
		];
		summary = { ...baseSummary, total: 2, fixable: 2, total_packages: 2, fixable_packages: 2 };
		await page.reload({ waitUntil: "networkidle" });
		await expect(heading).toHaveText("2 advisories across 2 packages. 2 have a fixed version.");
		await expect(page.getByText("clears 2 of 2 advisories")).toBeVisible();
		await expect(page.getByText("2 advisories · open in Vulnerabilities")).toBeVisible();
	});

	test("fixes tab lists packages with advisories or shows the calm empty state", async ({
		page,
	}) => {
		await login(page);
		const projectId = await firstProjectId(page);
		const errors = await attachErrorWatch(page);
		await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });

		// Default tab is Fixes.
		const fixesTable = page.getByTestId("project-fixes");
		const emptyState = page.getByText("Nothing to fix");
		const hasFixes = (await fixesTable.count()) > 0;
		const hasEmpty = (await emptyState.count()) > 0;
		expect(hasFixes || hasEmpty, "either fixes table or empty state is shown").toBeTruthy();
		await assertHealthy(page, "fixes tab", errors);
	});

	test("packages tab shows normalized dependencies", async ({ page }) => {
		await login(page);
		const projectId = await firstProjectId(page);
		const errors = await attachErrorWatch(page);
		await page.goto(`/projects/${projectId}?tab=packages`, { waitUntil: "networkidle" });
		await assertHealthy(page, "packages tab", errors);
		// Either the dependencies table, the graph toggle, or an honest empty state.
		const table = page.getByTestId("normalized-dependencies");
		const graphToggle = page.getByRole("button", { name: "Graph" });
		const empty = page.getByText(/No normalized dependencies|Dependency parsing pending/);
		const anyVisible =
			(await table.count()) > 0 || (await graphToggle.count()) > 0 || (await empty.count()) > 0;
		expect(anyVisible, "packages tab shows data or an honest empty state").toBeTruthy();
	});

	test("scans tab shows scan history or the scan panel", async ({ page }) => {
		await login(page);
		const projectId = await firstProjectId(page);
		const errors = await attachErrorWatch(page);
		await page.goto(`/projects/${projectId}?tab=scans`, { waitUntil: "networkidle" });
		await assertHealthy(page, "scans tab", errors);
		await expect(page.getByText("Repository scans")).toBeVisible();
	});

	test("settings tab shows inventory and synchronization", async ({ page }) => {
		await login(page);
		const projectId = await firstProjectId(page);
		const errors = await attachErrorWatch(page);
		await page.goto(`/projects/${projectId}?tab=settings`, { waitUntil: "networkidle" });
		await assertHealthy(page, "settings tab", errors);
		await expect(page.getByRole("heading", { name: "Synchronization" })).toBeVisible();
	});

	test("unknown project id shows an honest not-found state", async ({ page }) => {
		await login(page);
		const errors = await attachErrorWatch(page);
		await page.goto("/projects/00000000-0000-0000-0000-000000000000", {
			waitUntil: "networkidle",
		});
		await expect(page.getByRole("heading", { name: "Project not found" })).toBeVisible();
		await assertHealthy(page, "project not found", errors);
	});
});
