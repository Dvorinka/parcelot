import { expect, test, type Page } from "@playwright/test";

async function healthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

test.describe("public site and docs", () => {
	for (const width of [1440, 390] as const) {
		test(`landing screenshots and searchable docs work at ${width}px`, async ({ page }) => {
			const errors: string[] = [];
			page.on("pageerror", (err) => errors.push(err.message));
			await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
			await page.addInitScript(() => localStorage.setItem("parcelot-theme", "ink"));

			await page.goto("/welcome", { waitUntil: "networkidle" });
			await expect(
				page.getByRole("heading", { level: 1, name: "Find the one bad package." }),
			).toBeVisible();
			await healthy(page, `welcome ${width}`, errors);

			const shots = page.locator("#shots");
			await shots.scrollIntoViewIfNeeded();
			await expect(page.getByRole("tablist", { name: "Seeded product screenshots" })).toBeVisible();
			await page.getByRole("tab", { name: "Project" }).click();
			await expect(page.locator("#shot-img")).toHaveAttribute("src", "/screens/project.jpg");
			await expect(page.locator("#shot-title")).toHaveText(
				"One repository, its own map and history.",
			);
			await expect
				.poll(() =>
					page
						.locator("#shot-img")
						.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0),
				)
				.toBe(true);
			await page.locator("#shot-open").click();
			await expect(page.getByRole("dialog", { name: "Screenshot preview" })).toBeVisible();
			await page.keyboard.press("Escape");
			await expect(page.getByRole("dialog", { name: "Screenshot preview" })).toHaveCount(0);

			for (const [name, src, title] of [
				[
					"Vulnerabilities",
					"/screens/vulnerabilities.jpg",
					"One filter bar. Production and owner context.",
				],
				[
					"Dependencies",
					"/screens/dependencies.jpg",
					"Every package across your fleet, grouped by sprawl.",
				],
			] as const) {
				await page.getByRole("tab", { name }).click();
				await expect(page.locator("#shot-img")).toHaveAttribute("src", src);
				await expect(page.locator("#shot-title")).toHaveText(title);
				await expect
					.poll(() =>
						page
							.locator("#shot-img")
							.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0),
					)
					.toBe(true);
			}
			await expect(page.locator('a[href="/docs"]:visible').first()).toBeVisible();

			await page.getByRole("link", { name: "Search the docs" }).click();
			await expect(page).toHaveURL(/\/docs$/);
			await expect(page.locator(".docs-article h1").first()).toBeVisible();
			const docsImg = page.locator(".docs-figure img").first();
			await expect(docsImg).toBeVisible();
			await expect
				.poll(() =>
					docsImg.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0),
				)
				.toBe(true);
			await expect(page.getByLabel("Search documentation")).toBeVisible();
			await healthy(page, `docs ${width}`, errors);

			const search = page.getByLabel("Search documentation");
			await search.fill("SAML");
			await expect(page.locator(".docs-result").first()).toBeVisible();
			await expect(page.locator(".docs-result-count")).toContainText(/chapters? match/);
			await page.locator(".docs-result").first().click();
			await expect(page.locator(".docs-article h1").first()).toContainText("Enterprise");
			await expect(search).toHaveValue("");
			await expect(page.locator(".docs-article h2").first()).toBeVisible();
			await expect(page.locator(".docs-crumb code")).toContainText("enterprise.md");
			await healthy(page, `docs article ${width}`, errors);
		});
	}

	test("docs theme toggle switches and persists", async ({ page }) => {
		await page.addInitScript(() => localStorage.setItem("parcelot-theme", "paper"));
		await page.goto("/docs", { waitUntil: "networkidle" });
		await expect(page.locator("html")).toHaveAttribute("data-theme", "paper");
		await page.getByRole("button", { name: "Use dark theme" }).click();
		await expect(page.locator("html")).toHaveAttribute("data-theme", "ink");
		await page.getByRole("button", { name: "Use light theme" }).click();
		await expect(page.locator("html")).toHaveAttribute("data-theme", "paper");
	});

	test("landing keeps the original knight interaction working", async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/welcome", { waitUntil: "networkidle" });
		await page.getByRole("button", { name: "Open the knight", exact: true }).click();
		await expect(page.locator(".mc h2")).toBeVisible();
		await expect(page.locator("#cells .cell").first()).toBeVisible();
		await expect(page.locator("#cells .cell").first()).toContainText("advisories");
	});
});
