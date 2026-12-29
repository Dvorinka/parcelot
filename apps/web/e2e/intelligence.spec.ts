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

test.describe("intelligence page health", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				await page.goto("/intelligence", { waitUntil: "networkidle" });
				await expect(page.locator("main").first()).toBeVisible();
				await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
				await assertHealthy(page, `/intelligence ${width} ${theme}`, errors);
			});
		}
	}
});

test.describe("intelligence getting-started state", () => {
	test("shows feed cards as the page when no feed is synced", async ({ page }) => {
		await login(page);
		await page.goto("/intelligence", { waitUntil: "networkidle" });

		const sourcesRes = await page.request.get("/api/v1/intelligence/sources");
		const sourcesData = await sourcesRes.json();
		const synced = (sourcesData.sources ?? []).filter(
			(s: { status: string }) => s.status === "succeeded",
		);

		if (synced.length === 0) {
			// Getting-started state: header + feed cards, no tabs, no empty tables.
			await expect(
				page.getByRole("heading", {
					level: 1,
					name: "Nobody knows yet which findings are being exploited.",
				}),
			).toBeVisible();
			const grid = page.getByTestId("intelligence-getting-started");
			await expect(grid).toBeVisible();
			// At least the four core feeds are listed.
			await expect(grid.getByText("CISA Known Exploited Vulnerabilities")).toBeVisible();
			// No tab bar in the getting-started state.
			await expect(page.getByRole("group", { name: "Intelligence workspace tabs" })).toHaveCount(0);
			// The first idle feed is the coral next-action card.
			const coral = grid.locator(".pn-coral");
			await expect(coral.first()).toBeVisible();
		} else {
			// Feeds are synced: the page leads with exploited/matched content and tabs.
			await expect(page.getByRole("group", { name: "Intelligence workspace tabs" })).toBeVisible();
			await expect(page.getByTestId("intelligence-getting-started")).toHaveCount(0);
		}
	});

	test("sync button queues a feed sync", async ({ page }) => {
		await login(page);
		await page.goto("/intelligence", { waitUntil: "networkidle" });

		const sourcesRes = await page.request.get("/api/v1/intelligence/sources");
		const sourcesData = await sourcesRes.json();
		// community-research is opt-in behind PARCELOT_INTEL_RESEARCH_URL, so a
		// seeded row can exist on a server whose sync endpoint has no definition
		// for it; pick a built-in idle feed instead.
		const idleSource = (sourcesData.sources ?? []).find(
			(s: { status: string; key: string }) =>
				s.status === "idle" && s.key !== "osv" && s.key !== "community-research",
		) as { key: string; name: string } | undefined;

		if (!idleSource) throw new Error("no idle lightweight feed to sync");

		// Find the sync button on the getting-started grid or in the mirrors tab.
		const grid = page.getByTestId("intelligence-getting-started");
		if (await grid.isVisible().catch(() => false)) {
			const card = grid.locator("section", { hasText: idleSource.name });
			await card.getByRole("button", { name: /Sync feed|Retry sync/ }).click();
		} else {
			await page.getByRole("button", { name: /Sources & mirrors/ }).click();
			const card = page.locator("section", { hasText: idleSource.name }).first();
			await card.getByRole("button", { name: /Sync|Retry sync/ }).click();
		}

		// The source status should transition away from idle.
		await expect
			.poll(
				async () => {
					const res = await page.request.get("/api/v1/intelligence/sources");
					const data = await res.json();
					const src = (data.sources ?? []).find(
						(s: { key: string }) => s.key === idleSource.key,
					) as { status: string } | undefined;
					return src?.status ?? "";
				},
				{ timeout: 10_000 },
			)
			.not.toBe("idle");
	});
});

test.describe("intelligence news feeds tab", () => {
	for (const width of [1440, 390] as const) {
		test(`news feed setup renders at ${width}px`, async ({ page }) => {
			await login(page);
			await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
			const errors = await attachErrorWatch(page);
			await page.goto("/intelligence?tab=news", { waitUntil: "networkidle" });
			await expect(page.getByTestId("news-feeds-tab")).toBeVisible();
			await expect(page.getByTestId("news-feed-discover-card")).toBeVisible();
			await expect(page.getByTestId("news-feed-presets-card")).toBeVisible();
			await expect(page.getByTestId("news-feeds-table-card")).toBeVisible();
			await expect(page.getByRole("button", { name: /Find feeds/ })).toBeVisible();
			await assertHealthy(page, `/intelligence?tab=news ${width}`, errors);
		});
	}
});

test.describe("intelligence tabs and inspection", () => {
	test("tab navigation switches between views", async ({ page }) => {
		await login(page);
		await page.goto("/intelligence", { waitUntil: "networkidle" });

		const sourcesRes = await page.request.get("/api/v1/intelligence/sources");
		const sourcesData = await sourcesRes.json();
		const synced = (sourcesData.sources ?? []).filter(
			(s: { status: string }) => s.status === "succeeded",
		);
		if (synced.length === 0) throw new Error("feeds not synced; getting-started state has no tabs");

		const tabs = page.getByRole("group", { name: "Intelligence workspace tabs" });
		await expect(tabs).toBeVisible();

		// Exploited & matched is the default tab.
		await expect(tabs.getByRole("button", { name: /Exploited & matched/ })).toHaveAttribute(
			"aria-pressed",
			"true",
		);

		// Switch to Advisory feed.
		await tabs.getByRole("button", { name: /Advisory feed/ }).click();
		await expect(page).toHaveURL(/tab=feed/);
		await expect(tabs.getByRole("button", { name: /Advisory feed/ })).toHaveAttribute(
			"aria-pressed",
			"true",
		);

		// Switch to Sources & mirrors.
		await tabs.getByRole("button", { name: /Sources & mirrors/ }).click();
		await expect(page).toHaveURL(/tab=mirrors/);
		await expect(page.getByTestId("intelligence-sources-grid")).toBeVisible();

		// Switch to Scoring policy.
		await tabs.getByRole("button", { name: /Scoring policy/ }).click();
		await expect(page).toHaveURL(/tab=policy/);
		await expect(page.getByTestId("severity-policy-card")).toBeVisible();

		// Back to Exploited & matched.
		await tabs.getByRole("button", { name: /Exploited & matched/ }).click();
		await expect(page).not.toHaveURL(/tab=/);
	});

	test("match inspector drawer opens and closes", async ({ page }) => {
		await login(page);
		await page.goto("/intelligence", { waitUntil: "networkidle" });

		const matchesRes = await page.request.get("/api/v1/intelligence/matches?limit=1");
		const matchesData = await matchesRes.json();
		if ((matchesData.matches ?? []).length === 0) {
			throw new Error("no intelligence matches in the seeded database");
		}

		const inspectButton = page.locator("[data-testid^='inspect-match-']").first();
		await inspectButton.click();
		await expect(page.getByTestId("match-inspector-drawer")).toBeVisible();
		await page.keyboard.press("Escape");
		await expect(page.getByTestId("match-inspector-drawer")).toHaveCount(0);
	});

	test("feed item inspector drawer opens and closes", async ({ page }) => {
		await login(page);
		await page.goto("/intelligence?tab=feed", { waitUntil: "networkidle" });

		const itemsRes = await page.request.get("/api/v1/intelligence/items?limit=1");
		const itemsData = await itemsRes.json();
		if ((itemsData.items ?? []).length === 0) {
			throw new Error("no feed items in the seeded database");
		}

		const inspectButton = page.locator("[data-testid^='inspect-feed-']").first();
		await inspectButton.click();
		await expect(page.getByTestId("feed-item-inspector-drawer")).toBeVisible();
		await page.keyboard.press("Escape");
		await expect(page.getByTestId("feed-item-inspector-drawer")).toHaveCount(0);
	});

	test("KEV filter leads the matches view when exploited findings exist", async ({ page }) => {
		await login(page);
		await page.goto("/intelligence", { waitUntil: "networkidle" });

		const matchesRes = await page.request.get("/api/v1/intelligence/matches?limit=1");
		const matchesData = await matchesRes.json();
		const kevCount = matchesData.summary?.kev ?? 0;
		if (kevCount === 0) throw new Error("no KEV matches in the seeded database");

		// The KEV signal filter should be the active one by default.
		const kevFilter = page.getByRole("group", { name: "Filter matches by risk signal" });
		await expect(kevFilter.getByRole("button", { name: /^KEV/ })).toHaveAttribute(
			"aria-pressed",
			"true",
		);
	});
});
