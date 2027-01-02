import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";
const ORIGIN = process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080";

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: ORIGIN },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

async function prepare(page: Page, theme: "ink" | "paper") {
	await login(page);
	await page.addInitScript((t) => {
		localStorage.setItem("parcelot-theme", t);
		localStorage.setItem("parcelot-rail", "closed");
		localStorage.setItem("parcelot-onboarding-dismissed", "1");
	}, theme);
}

const FIXTURES: Record<string, string> = {
	"/api/v1/board/bootstrap": readFileSync(
		join(process.cwd(), "e2e/fixtures/board-bootstrap.json"),
		"utf8",
	),
	"/api/v1/board/fix-this-week": readFileSync(
		join(process.cwd(), "e2e/fixtures/board-fix-this-week.json"),
		"utf8",
	),
	"/api/v1/board/plan": readFileSync(join(process.cwd(), "e2e/fixtures/board-plan.json"), "utf8"),
	"/api/v1/projects": readFileSync(
		join(process.cwd(), "e2e/fixtures/visual-projects.json"),
		"utf8",
	),
	"/api/v1/intelligence/sources": readFileSync(
		join(process.cwd(), "e2e/fixtures/visual-intelligence-sources.json"),
		"utf8",
	),
	"/api/v1/findings/packages": readFileSync(
		join(process.cwd(), "e2e/fixtures/visual-vulnerabilities.json"),
		"utf8",
	),
	"/api/v1/dependency-packages": readFileSync(
		join(process.cwd(), "e2e/fixtures/visual-dependencies.json"),
		"utf8",
	),
	"/api/v1/system/autonomy": readFileSync(
		join(process.cwd(), "e2e/fixtures/visual-autonomy.json"),
		"utf8",
	),
	"/api/v1/intelligence/osv-mirror": readFileSync(
		join(process.cwd(), "e2e/fixtures/visual-osv-mirror.json"),
		"utf8",
	),
};

/**
 * Visual baselines are layout regression checks, not live-data snapshots.
 * Serve deterministic fixtures so new upstream advisories, local mirror URLs,
 * or earlier tests' database mutations do not change unrelated screenshots.
 */
async function stabilizeFixtures(page: Page) {
	await page.route("**/api/v1/**", async (route) => {
		const pathname = new URL(route.request().url()).pathname;
		const body = FIXTURES[pathname];
		if (body === undefined) {
			await route.continue();
			return;
		}
		await route.fulfill({ status: 200, contentType: "application/json", body });
	});
}

async function capture(page: Page, path: string, name: string) {
	await page.goto(path, { waitUntil: "networkidle" });
	await page.evaluate(() => document.fonts?.ready);
	await page.waitForTimeout(250);
	await expect(page).toHaveScreenshot(`${name}.png`, {
		animations: "disabled",
		maxDiffPixelRatio: 0.01,
		mask: [page.locator("time")],
	});
}

test.describe("visual regression baselines", () => {
	test("board ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await stabilizeFixtures(page);
		await capture(page, "/", "board-ink-1440");
	});

	test("board paper 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "paper");
		await stabilizeFixtures(page);
		await capture(page, "/", "board-paper-1440");
	});

	test("board ink 390", async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		await prepare(page, "ink");
		await stabilizeFixtures(page);
		await capture(page, "/", "board-ink-390");
	});

	test("vulnerabilities ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await stabilizeFixtures(page);
		await capture(page, "/vulnerabilities", "vulnerabilities-ink-1440");
	});

	test("dependencies ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await stabilizeFixtures(page);
		await capture(page, "/dependencies", "dependencies-ink-1440");
	});

	test("autonomy ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await stabilizeFixtures(page);
		await capture(page, "/settings?tab=autonomy", "autonomy-ink-1440");
	});

	test("autonomy paper 390", async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		await prepare(page, "paper");
		await stabilizeFixtures(page);
		await capture(page, "/settings?tab=autonomy", "autonomy-paper-390");
	});
});
