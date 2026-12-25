import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "e2e@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "e2e-password-123";
const ORIGIN = process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080";

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: ORIGIN },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

test.describe("Fix this week", () => {
	test("renders ranked reachable KEV items from seeded scans", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });
		const card = page.getByTestId("fix-this-week");
		await expect(card).toBeVisible();
		await expect(card.getByRole("heading", { name: "Fix this week" })).toBeVisible();
		await expect(card).toContainText("example.com/pkg");
		await expect(card).toContainText("Exploited in the wild");
		await expect(card).toContainText("reachable");
		await expect(card.locator(".fix-week-row").first()).toContainText(
			"Ranked by fixable KEV findings",
		);
		const action = card.locator('[data-testid^="fix-week-action-"]');
		if (await action.count()) {
			await expect(action.first()).toBeEnabled();
		} else {
			await expect(card.getByRole("link", { name: "Review findings" }).first()).toBeVisible();
		}
	});

	test("mobile 390px keeps the ranked list inside the viewport", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 390, height: 844 });
		await page.goto("/", { waitUntil: "networkidle" });
		const card = page.getByTestId("fix-this-week");
		await expect(card).toBeVisible();
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth - window.innerWidth,
		);
		expect(overflow).toBeLessThanOrEqual(1);
	});
});
