import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import fs from "node:fs";
import path from "node:path";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";
const ORIGIN = process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080";
const SHOT_DIR = path.resolve(process.cwd(), "../../.cache/project-mgmt-shots");

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: ORIGIN },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

async function firstProjectId(page: Page): Promise<{ id: string; name: string }> {
	const res = await page.request.get("/api/v1/projects");
	expect(res.ok()).toBeTruthy();
	const data = (await res.json()) as { projects: Array<{ id: string; repo_full_name: string }> };
	const first = data.projects[0];
	expect(first, "seeded project required").toBeTruthy();
	return { id: first!.id, name: first!.repo_full_name };
}

async function checkLayoutAndAxe(page: Page, label: string) {
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - document.documentElement.clientWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	const axe = await new AxeBuilder({ page })
		.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
		.analyze();
	const serious = axe.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
	const summary = serious.map((v) => `${v.id} (${v.impact}): ${v.help}`).join("; ");
	expect(serious, `${label} axe: ${summary}`).toEqual([]);
}

test.describe("project management lifecycle and empty-state knight polish", () => {
	test.beforeAll(() => {
		fs.mkdirSync(SHOT_DIR, { recursive: true });
	});

	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`Nothing to fix knight has zero overlap and clean layout (${theme} ${width}px)`, async ({
				page,
			}) => {
				await login(page);
				const project = await firstProjectId(page);
				await page.addInitScript((t) => localStorage.setItem("parcelot-theme", t), theme);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });

				// Mock empty packages response to reliably exercise the "Nothing to fix" state.
				await page.route(/\/api\/v1\/findings\/packages\?/, async (route) => {
					await route.fulfill({
						status: 200,
						contentType: "application/json",
						body: JSON.stringify({
							packages: [],
							summary: {
								total: 0,
								critical: 0,
								high: 0,
								medium: 0,
								low: 0,
								unknown: 0,
								fixable: 0,
								kev: 0,
								unassessed: 0,
								total_packages: 0,
								fixable_packages: 0,
								ecosystems: [],
								exposure_runtime: 0,
								exposure_development: 0,
								exposure_unknown: 0,
								reachability_reachable: 0,
								reachability_imported: 0,
								reachability_unreachable: 0,
								reachability_unknown: 0,
								environment_production: 0,
								environment_staging: 0,
								environment_development: 0,
								environment_unknown: 0,
							},
							page: { limit: 200, offset: 0, total: 0 },
						}),
					});
				});

				await page.goto(`/projects/${project.id}`, { waitUntil: "networkidle" });
				const empty = page.locator(".empty").filter({ hasText: "Nothing to fix" });
				await expect(empty).toBeVisible();
				// Knight must NOT sit inside the 38px .empty-icon square wrapper.
				await expect(empty.locator(".empty-icon svg.knight")).toHaveCount(0);
				const svg = empty.locator("svg.knight");
				await expect(svg).toBeVisible();
				const title = empty.locator("b", { hasText: "Nothing to fix" });
				await expect(title).toBeVisible();

				const svgBox = await svg.boundingBox();
				const titleBox = await title.boundingBox();
				expect(svgBox, "knight bounding box").toBeTruthy();
				expect(titleBox, "title bounding box").toBeTruthy();
				expect(
					svgBox!.y + svgBox!.height,
					`knight bottom (${svgBox!.y + svgBox!.height}) must sit above title top (${titleBox!.y})`,
				).toBeLessThanOrEqual(titleBox!.y + 1);

				await empty.scrollIntoViewIfNeeded();
				await page.screenshot({
					path: path.join(SHOT_DIR, `nothing-to-fix-${theme}-${width}.png`),
					fullPage: false,
				});
				await checkLayoutAndAxe(page, `nothing-to-fix ${theme} ${width}`);
			});
		}
	}

	test("hide/unhide, disable/enable, bulk manage, and delete with sync exclusion", async ({
		page,
	}) => {
		test.setTimeout(180_000);
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.addInitScript(() => localStorage.setItem("parcelot-theme", "ink"));
		const project = await firstProjectId(page);
		const headers = { Origin: ORIGIN };

		try {
			// 1. Hide & unhide from /projects tile menu.
			await page.goto("/projects", { waitUntil: "networkidle" });
			await page.screenshot({ path: path.join(SHOT_DIR, "projects-ink-1440.png") });
			await checkLayoutAndAxe(page, "projects ink 1440");

			const menuBtn = page.getByRole("button", { name: `Manage ${project.name}` });
			await menuBtn.click();
			await page.getByRole("menuitem", { name: "Hide from portfolio" }).click();
			await expect(page.getByText(`Hid ${project.name} from portfolio views.`)).toBeVisible({
				timeout: 30_000,
			});

			// Switch to Hidden tab and unhide back.
			await page
				.getByRole("group", { name: "Filter repositories by posture" })
				.getByRole("button", { name: /^Hidden/ })
				.click();
			await expect(page.locator(`.pn-tile[data-project-id="${project.id}"]`)).toBeVisible();

			await page.goto(`/projects/${project.id}?tab=settings`, { waitUntil: "networkidle" });
			await expect(page.getByText("This project is hidden from portfolio views.")).toBeVisible();
			await page.screenshot({ path: path.join(SHOT_DIR, "project-settings-hidden-ink-1440.png") });
			await checkLayoutAndAxe(page, "project settings hidden ink 1440");

			await Promise.all([
				page.waitForResponse(
					(r) =>
						r.request().method() === "PATCH" && r.url().includes(`/api/v1/projects/${project.id}`),
					{ timeout: 60_000 },
				),
				page.getByTestId("toggle-hide-project").click(),
			]);
			await expect(page.getByText("This project is hidden from portfolio views.")).toHaveCount(0, {
				timeout: 30_000,
			});

			// 2. Disable & re-enable from Settings tab.
			await Promise.all([
				page.waitForResponse(
					(r) =>
						r.request().method() === "PATCH" && r.url().includes(`/api/v1/projects/${project.id}`),
					{ timeout: 60_000 },
				),
				page.getByTestId("toggle-disable-project").click(),
			]);
			await expect(page.getByText("Scanning is disabled for this project.")).toBeVisible({
				timeout: 30_000,
			});
			await Promise.all([
				page.waitForResponse(
					(r) =>
						r.request().method() === "PATCH" && r.url().includes(`/api/v1/projects/${project.id}`),
					{ timeout: 60_000 },
				),
				page.getByTestId("toggle-disable-project").click(),
			]);
			await expect(page.getByText("Scanning is disabled for this project.")).toHaveCount(0, {
				timeout: 30_000,
			});

			// 3. Bulk manage toggle & hide/unhide via toolbar.
			await page.goto("/projects", { waitUntil: "networkidle" });
			await page.getByTestId("toggle-manage-projects").click();
			const bulkBar = page.getByTestId("project-bulk-bar");
			await expect(bulkBar).toBeVisible();
			await page.getByLabel(`Select ${project.name}`).check();
			await expect(bulkBar).toContainText("1 selected");
			await bulkBar.getByRole("button", { name: "Hide", exact: true }).click();
			await expect(page.getByText("Updated 1 project (hide).")).toBeVisible({ timeout: 30_000 });

			await page
				.getByRole("group", { name: "Filter repositories by posture" })
				.getByRole("button", { name: /^Hidden/ })
				.click();
			await page.getByLabel(`Select ${project.name}`).check();
			await bulkBar.getByRole("button", { name: "Unhide", exact: true }).click();
			await expect(page.getByText("Updated 1 project (unhide).")).toBeVisible({ timeout: 30_000 });

			// 4. Proactive exclude (without deleting seeded repos) -> verify Excluded tab -> Allow re-import.
			await page
				.getByRole("group", { name: "Filter repositories by posture" })
				.getByRole("button", { name: /^Excluded/ })
				.click();
			const exclForm = page.getByTestId("exclude-repo-form");
			await exclForm.getByLabel("Repository to exclude").fill("acme/e2e-excluded-fork");
			await exclForm.getByLabel("Exclusion reason").fill("Fork");
			await exclForm.getByRole("button", { name: "Exclude repository" }).click();
			const exclTable = page.getByTestId("project-exclusions-table");
			await expect(exclTable).toContainText("acme/e2e-excluded-fork", { timeout: 30_000 });
			await expect(exclTable).toContainText("Fork");
			await exclTable.getByRole("button", { name: "Allow re-import" }).click();
			await expect(
				page.getByText("Removed sync exclusion for acme/e2e-excluded-fork."),
			).toBeVisible({ timeout: 30_000 });

			// 5. Open DeleteProjectDialog and assert default "Block provider sync" is checked, then cancel.
			await page.goto(`/projects/${project.id}?tab=settings`, { waitUntil: "networkidle" });
			await page.getByTestId("open-delete-project").click();
			const dialog = page.getByTestId("delete-project-dialog");
			await expect(dialog).toBeVisible();
			await expect(dialog.getByRole("checkbox")).toBeChecked();
			await page.screenshot({ path: path.join(SHOT_DIR, "delete-dialog-ink-1440.png") });
			await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
			await expect(dialog).toHaveCount(0);

			// Also verify paper theme at 390px on /projects.
			await page.addInitScript(() => localStorage.setItem("parcelot-theme", "paper"));
			await page.setViewportSize({ width: 390, height: 844 });
			await page.goto("/projects", { waitUntil: "networkidle" });
			await page.screenshot({ path: path.join(SHOT_DIR, "projects-paper-390.png") });
			await checkLayoutAndAxe(page, "projects paper 390");
		} finally {
			// Ensure seeded project is left visible and active even on partial failure.
			await page.request.patch(`/api/v1/projects/${project.id}`, {
				headers,
				data: { hidden: false, status: "active" },
			});
		}
	});
});
