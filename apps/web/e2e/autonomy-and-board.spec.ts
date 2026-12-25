import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";
const BASE = process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080";

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: BASE },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

async function assertNoOverflow(page: Page, label: string) {
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
}

async function assertAxeClean(page: Page, label: string) {
	const results = await new AxeBuilder({ page })
		.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
		.analyze();
	const serious = results.violations.filter(
		(v) => v.impact === "serious" || v.impact === "critical",
	);
	expect(
		serious,
		`${label}: ${serious.map((v) => `${v.id} (${v.impact}): ${v.help}`).join("; ")}`,
	).toEqual([]);
}

test.describe("autonomy, board, palette, dependencies, and triage", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`autonomy map healthy and axe-clean (${theme} ${width}px)`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);

				await page.goto("/settings?tab=autonomy", { waitUntil: "networkidle" });
				const panel = page.getByTestId("autonomy-panel");
				await expect(panel).toBeVisible();
				await expect(page.getByRole("region", { name: "Inside Parcelot" })).toBeVisible();
				await expect(page.getByRole("region", { name: "External boundary" })).toBeVisible();
				const freshness = page.getByTestId("autonomy-freshness");
				await expect(freshness).toBeVisible();
				await expect(freshness.getByTestId("freshness-osv-mirror")).toContainText(
					/fresh|stale|never/,
				);
				await expect(freshness.getByTestId("freshness-feed-cisa-kev")).toContainText(
					/fresh|stale|never/,
				);
				await expect(freshness.getByTestId("freshness-notifications")).toContainText(
					/fresh|stale|never/,
				);

				const text = await panel.innerText();
				expect(text).not.toContain("postgres://parcelot:parcelot");
				expect(text).not.toContain(PASSWORD);
				expect(text).not.toContain("01234567890123456789012345678901");

				await assertNoOverflow(page, `autonomy ${theme} ${width}`);
				await assertAxeClean(page, `autonomy ${theme} ${width}`);

				if (width === 1440 && theme === "ink") {
					const filterGroup = page.getByRole("group", { name: "Boundary filter" });
					await filterGroup.getByRole("button", { name: "Inside Parcelot" }).click();
					await expect(page.getByRole("region", { name: "External boundary" })).toContainText(
						"No external dependencies in this filter.",
					);
					await filterGroup.getByRole("button", { name: "External boundary" }).click();
					await expect(page.getByRole("region", { name: "Inside Parcelot" })).toContainText(
						"No self-hosted components in this filter.",
					);
					await filterGroup.getByRole("button", { name: /^All/ }).click();

					const layerGroup = page.getByRole("group", { name: "Layer filter" });
					await layerGroup.getByRole("button", { name: "Database" }).click();
					await expect(page.getByTestId("autonomy-item-postgres")).toBeVisible();
					await layerGroup.getByRole("button", { name: "All layers" }).click();
				}
			});
		}
	}

	test("board shared risk lens, spotlight filter, and after-plan preview", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		await page
			.getByRole("group", { name: "Shade the board by" })
			.getByRole("button", { name: "Shared risk" })
			.click();
		await expect(page.getByText("3+ repos")).toBeVisible();

		await page.keyboard.press("/");
		const spotlight = page.getByLabel("Spotlight packages on board");
		await expect(spotlight).toBeFocused();
		await spotlight.fill("nonexistent-pkg-xyz");
		await expect(page.getByText(/^0 of \d+ matching$/)).toBeVisible();
		await spotlight.press("Escape");
		await expect(spotlight).toHaveValue("");

		const addBtn = page.getByRole("button", { name: "Add to plan" });
		if (await addBtn.isVisible().catch(() => false)) {
			await addBtn.click();
			await page.getByRole("button", { name: "Preview after plan" }).click();
			await expect(page.getByRole("heading", { level: 1 })).toContainText("After plan:");
			await expect(page.locator('.bd-cell[data-planned-preview="true"]').first()).toBeVisible();
			await page.getByRole("button", { name: "Exit preview" }).click();
			await page.getByRole("button", { name: "Clear" }).click();
		}
	});

	test("command palette searches live packages and jumps to autonomy", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		const pkgRes = await page.request.get("/api/v1/findings/packages?sort=impact&limit=1");
		const pkgBody = pkgRes.ok() ? await pkgRes.json() : { packages: [] };
		const firstPkg = pkgBody.packages?.[0]?.package_name as string | undefined;

		await page.keyboard.press("Control+k");
		const dialog = page.getByRole("dialog", { name: "Command palette" });
		await expect(dialog).toBeVisible();
		const input = dialog.getByRole("searchbox");
		if (firstPkg) {
			await input.fill(firstPkg);
			await expect(dialog.locator(".cmdk-list")).toContainText(firstPkg);
		}
		await input.fill("Autonomy");
		await dialog
			.getByRole("option", { name: /Autonomy & boundaries/ })
			.first()
			.click();
		await page.waitForURL(/\/settings\?tab=autonomy/);
		await expect(page.getByTestId("autonomy-panel")).toBeVisible();
	});

	test("dependencies drawer shows consolidation parcel for sprawled packages", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/dependencies", { waitUntil: "networkidle" });
		const res = await page.request.get("/api/v1/dependency-packages?sprawl_only=true&limit=1");
		const body = await res.json();
		const hasSprawled = (body.packages?.length ?? 0) > 0;
		if (!hasSprawled) throw new Error("no sprawled packages in seeded database");
		await page.getByRole("button", { name: /Filters/ }).click();
		await page.getByTestId("deps-sprawl-toggle").click();
		await page.keyboard.press("Escape");
		await page.locator('[data-testid="dependency-package-row"] .pn-pkg-link').first().click();
		await expect(page.getByTestId("dependency-consolidation")).toBeVisible();
	});

	test("triage deck opens via ?triage=1, tracks progress, and undoes skip with Z", async ({
		page,
	}) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/vulnerabilities?triage=1", { waitUntil: "networkidle" });

		const progress = page.getByTestId("triage-progress");
		await expect(progress).toBeVisible();
		const card = page.getByRole("group", { name: "Package to decide" });
		if (!(await card.isVisible().catch(() => false))) {
			throw new Error("no fixable packages in triage deck");
		}

		const firstTitle = await card.locator("h2").innerText();
		await page.keyboard.press("s");
		await expect(progress).toContainText("1 skipped");
		await page.keyboard.press("z");
		await expect(progress).toContainText("0 skipped");
		await expect(card.locator("h2")).toHaveText(firstTitle);
	});
});
