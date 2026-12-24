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

test.describe("projects page: tiles with mini-maps", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px: tiles render with thumb maps, no overflow`, async ({
				page,
			}) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				await page.goto("/projects", { waitUntil: "networkidle" });

				// Header sentence with live numbers.
				const heading = page.getByRole("heading", { level: 1 });
				await expect(heading).toBeVisible();
				await expect(heading).toContainText(/repositor/);

				// Filter bar: search + posture tabs.
				await expect(page.getByLabel("Find a repository")).toBeVisible();
				await expect(
					page.getByRole("group", { name: "Filter repositories by posture" }),
				).toBeVisible();

				// Tiles render in a grid.
				const tiles = page.locator(".pn-tile");
				const tileCount = await tiles.count();
				if (tileCount > 0) {
					await expect(tiles.first()).toBeVisible();

					// Each tile with findings holds a mini-map (thumb) of its own packages.
					const firstMap = tiles.first().locator(".pn-tile-map");
					await expect(firstMap).toBeVisible();

					// Tiles with findings have severity-colored cells; the coral block
					// (pn-go) marks the best next upgrade when a fixable package exists.
					const cells = firstMap.locator("u");
					const cellCount = await cells.count();
					if (cellCount > 0) {
						await expect(cells.first()).toBeVisible();
					}

					// Tile footer shows the repository name.
					await expect(tiles.first().locator(".pn-tile-foot b")).toBeVisible();
				}

				await assertHealthy(page, `projects ${width} ${theme}`, errors);
			});
		}
	}

	test("coral block marks the best next upgrade on a tile", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/projects", { waitUntil: "networkidle" });

		// Find a tile that has a mini-map with cells (a repo with findings).
		const tiles = page.locator(".pn-tile");
		const count = await tiles.count();
		test.skip(count === 0, "no projects in the seeded database");

		let foundCoral = false;
		for (let i = 0; i < count; i++) {
			const go = tiles.nth(i).locator(".pn-tile-map u.pn-go");
			if ((await go.count()) > 0) {
				foundCoral = true;
				await expect(go.first()).toBeVisible();
				// The coral cell uses the coral token.
				const bg = await go.first().evaluate((el) => getComputedStyle(el).backgroundColor);
				expect(bg).toBe("rgb(255, 90, 80)");
				break;
			}
		}
		// At least one tile should have a coral "best next upgrade" block when
		// any repository has a fixable finding. If no repo has fixable findings,
		// the absence of coral is correct behaviour, not a failure.
		const packages = await (await page.request.get("/api/v1/findings/packages?limit=200")).json();
		const hasFixable = (packages.packages ?? []).some(
			(p: { suggested_version?: string; fixable_count?: number }) =>
				p.suggested_version && (p.fixable_count ?? 0) > 0,
		);
		if (hasFixable) {
			expect(foundCoral, "expected at least one coral pn-go block").toBe(true);
		}
	});

	test("filter tabs narrow the tile grid", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/projects", { waitUntil: "networkidle" });

		const tabs = page.getByRole("group", { name: "Filter repositories by posture" });
		await expect(tabs).toBeVisible();

		const allTiles = await page.locator(".pn-tile").count();
		test.skip(allTiles === 0, "no projects in the seeded database");

		// "Clean" tab shows only clean repositories (or empty state).
		const cleanTab = tabs.getByRole("button", { name: /^Clean/ });
		if ((await cleanTab.count()) > 0) {
			await cleanTab.click();
			await page.waitForLoadState("networkidle");
			// Either clean tiles appear or the empty state shows.
			const cleanTiles = await page.locator(".pn-tile").count();
			const emptyState = await page.getByText("No repository with that name").count();
			expect(cleanTiles > 0 || emptyState > 0).toBe(true);
			// Go back to All.
			await tabs.getByRole("button", { name: /^All/ }).click();
			await page.waitForLoadState("networkidle");
			await expect(page.locator(".pn-tile").first()).toBeVisible();
		}
	});

	test("search filters tiles by repository name", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/projects", { waitUntil: "networkidle" });

		const search = page.getByLabel("Find a repository");
		await expect(search).toBeVisible();

		const before = await page.locator(".pn-tile").count();
		test.skip(before === 0, "no projects in the seeded database");

		// Search for something that cannot match.
		await search.fill("zzz-no-such-repo-zzz");
		await expect(page.getByText("No repository with that name")).toBeVisible();
		await expect(page.locator(".pn-tile")).toHaveCount(0);

		// Clear filters restores the grid.
		await page.getByRole("button", { name: "Clear filters" }).click();
		await expect(page.locator(".pn-tile").first()).toBeVisible();
	});

	test("clicking a tile navigates to project detail", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/projects", { waitUntil: "networkidle" });

		const tile = page.locator(".pn-tile a").first();
		if ((await tile.count()) === 0) {
			test.skip(true, "no projects in the seeded database");
		}
		await tile.click();
		await expect(page).toHaveURL(/\/projects\/[a-f0-9-]+/);
		// Project detail page loads without errors.
		const errors = await attachErrorWatch(page);
		await assertHealthy(page, "project detail from tile", errors);
	});

	test("empty state shows knight when no repositories exist", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/projects", { waitUntil: "networkidle" });

		const search = page.getByLabel("Find a repository");
		await search.fill("zzz-no-such-repo-zzz");

		// Empty state uses the calm knight.
		const empty = page.locator(".pn-empty");
		await expect(empty).toBeVisible();
		await expect(empty.locator("svg")).toBeVisible();
		await expect(empty.getByRole("heading")).toContainText("No repository");
	});

	test("keyboard focus reaches tiles and filter controls", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/projects", { waitUntil: "networkidle" });

		// Tab from the top: search field, then filter tabs, then tile links.
		await page.keyboard.press("Tab");
		const focused = page.evaluate(() => document.activeElement?.tagName);
		expect(["INPUT", "BUTTON", "A"]).toContain(await focused);

		// The search input is reachable and labeled.
		await expect(page.getByLabel("Find a repository")).toBeVisible();

		// Tile links are focusable.
		const tileLink = page.locator(".pn-tile a").first();
		if ((await tileLink.count()) > 0) {
			await tileLink.focus();
			await expect(tileLink).toBeFocused();
		}
	});
});
