import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "refresh@local.test";
const PASSWORD = process.env.E2E_PASSWORD ?? "refresh-local-password";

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

async function firstProjectId(page: Page): Promise<string | undefined> {
	const res = await page.request.get("/api/v1/projects");
	if (!res.ok()) return undefined;
	const data = await res.json();
	return data.projects?.[0]?.id as string | undefined;
}

test.describe("project detail page", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px: board, latest scan, and all tabs stay healthy`, async ({
				page,
			}) => {
				await login(page);
				const projectId = await firstProjectId(page);
				test.skip(!projectId, "no projects in the seeded database");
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

	test("fixes tab lists packages with advisories or shows the calm empty state", async ({
		page,
	}) => {
		await login(page);
		const projectId = await firstProjectId(page);
		test.skip(!projectId, "no projects in the seeded database");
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
		test.skip(!projectId, "no projects in the seeded database");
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
		test.skip(!projectId, "no projects in the seeded database");
		const errors = await attachErrorWatch(page);
		await page.goto(`/projects/${projectId}?tab=scans`, { waitUntil: "networkidle" });
		await assertHealthy(page, "scans tab", errors);
		await expect(page.getByText("Repository scans")).toBeVisible();
	});

	test("settings tab shows inventory and synchronization", async ({ page }) => {
		await login(page);
		const projectId = await firstProjectId(page);
		test.skip(!projectId, "no projects in the seeded database");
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
