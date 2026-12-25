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
		await capture(page, "/", "board-ink-1440");
	});

	test("board paper 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "paper");
		await capture(page, "/", "board-paper-1440");
	});

	test("board ink 390", async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		await prepare(page, "ink");
		await capture(page, "/", "board-ink-390");
	});

	test("vulnerabilities ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await capture(page, "/vulnerabilities", "vulnerabilities-ink-1440");
	});

	test("dependencies ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await capture(page, "/dependencies", "dependencies-ink-1440");
	});

	test("autonomy ink 1440", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await prepare(page, "ink");
		await capture(page, "/settings?tab=autonomy", "autonomy-ink-1440");
	});

	test("autonomy paper 390", async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		await prepare(page, "paper");
		await capture(page, "/settings?tab=autonomy", "autonomy-paper-390");
	});
});
