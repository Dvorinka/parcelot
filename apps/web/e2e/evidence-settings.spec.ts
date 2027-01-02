import { expect, test } from "@playwright/test";

for (const theme of ["ink", "paper"]) {
	for (const width of [1440, 390]) {
		test(`connector catalog and runtime settings at ${width}px in ${theme}`, async ({
			page,
			baseURL,
		}) => {
			const login = await page.request.post("/api/v1/auth/login", {
				headers: { Origin: baseURL ?? "http://127.0.0.1:18080" },
				data: {
					email: process.env.E2E_EMAIL ?? "admin@parcelot.local",
					password: process.env.E2E_PASSWORD ?? "parcelot-admin-password",
				},
			});
			expect(login.ok()).toBeTruthy();
			await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
			await page.addInitScript((value) => localStorage.setItem("parcelot-theme", value), theme);
			await page.goto("/integrations?tab=connectors");
			const panel = page.getByTestId("connectors-panel");
			const selector = panel.getByRole("combobox", { name: "Connector provider" });
			await expect(selector).toContainText("Patchstack");
			await selector.click();
			await expect(page.getByRole("option")).toHaveCount(4);
			await page.getByRole("option", { name: /Snyk/ }).click();
			await expect(panel.getByPlaceholder("https://api.snyk.io")).toBeVisible();
			await expect(panel.getByRole("button", { name: "Add connector" })).toBeDisabled();
			expect(
				await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
			).toBe(0);
			await page.goto("/settings?tab=runtime");
			const settings = page.getByTestId("runtime-settings-panel");
			await expect(settings.locator('input[type="password"]').first()).toHaveValue("");
			await expect(settings.getByText("Managed API ENV", { exact: true })).toBeVisible();
			expect(
				await settings
					.locator("code")
					.evaluateAll(
						(nodes) => nodes.filter((el) => el.getBoundingClientRect().right > innerWidth).length,
					),
			).toBe(0);
			expect(
				await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
			).toBe(0);
		});
	}
}
