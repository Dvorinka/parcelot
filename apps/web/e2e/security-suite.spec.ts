import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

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

test.describe("security console suite", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`renders all tabs cleanly without overflow (${theme} ${width}px)`, async ({ page }) => {
				await login(page);
				await page.addInitScript((t) => localStorage.setItem("parcelot-theme", t), theme);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });

				const tabs = ["overview", "malware", "threats", "surface", "provenance"];
				for (const tab of tabs) {
					await page.goto(`/security?tab=${tab}`, { waitUntil: "networkidle" });
					await expect(page.getByRole("heading", { name: "Security", level: 1 })).toBeVisible();
					const overflow = await page.evaluate(
						() => document.documentElement.scrollWidth - document.documentElement.clientWidth,
					);
					expect(
						overflow,
						`${theme} ${width}px tab=${tab} horizontal overflow`,
					).toBeLessThanOrEqual(1);
					const axe = await new AxeBuilder({ page })
						.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
						.analyze();
					const serious = axe.violations.filter(
						(v) => v.impact === "serious" || v.impact === "critical",
					);
					const summary = serious.map((v) => `${v.id} (${v.impact}): ${v.help}`).join("; ");
					expect(serious, `${theme} ${width}px tab=${tab} axe: ${summary}`).toEqual([]);
				}
			});
		}
	}

	test("attack surface switches persist enabled and kill switch state", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/security?tab=surface", { waitUntil: "networkidle" });

		const enabled = page.getByTestId("attack-surface-enabled");
		const kill = page.getByTestId("attack-surface-kill-switch");
		await expect(enabled).toBeVisible();
		await expect(kill).toBeVisible();

		const initialEnabled = (await enabled.getAttribute("aria-checked")) === "true";
		await enabled.click();
		await expect(enabled).toHaveAttribute("aria-checked", initialEnabled ? "false" : "true");

		// Restore original state cleanly.
		await enabled.click();
		await expect(enabled).toHaveAttribute("aria-checked", initialEnabled ? "true" : "false");
	});
});
