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

test.describe("Phase 17 craft surfaces", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`autonomy diagram, sovereignty controls, runtime KEV and time travel (${theme} ${width}px)`, async ({
				page,
			}) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);

				await page.goto("/settings?tab=autonomy", { waitUntil: "networkidle" });
				await expect(page.getByTestId("autonomy-panel")).toBeVisible();
				const diagram = page.getByTestId("autonomy-diagram");
				await expect(diagram).toBeVisible();
				const diagramNodes = diagram.locator('[data-testid^="autonomy-diagram-node-"]');
				expect(await diagramNodes.count()).toBeGreaterThan(0);
				const firstNode = diagramNodes.first();
				await firstNode.focus();
				await page.keyboard.press("Enter");
				await expect(page.getByTestId("autonomy-selected-node")).toBeVisible();
				await expect(page.getByRole("group", { name: "Boundary filter" })).toBeVisible();
				await expect(page.getByRole("group", { name: "Layer filter" })).toBeVisible();
				await expect(page.getByTestId("autonomy-offline-state")).toContainText(
					/Sovereign offline mode active|Offline mode off/,
				);
				await expect(page.getByTestId("osv-mirror-bootstrap-card")).toBeVisible();
				await expect(page.getByTestId("osv-mirror-bootstrap-button")).toBeVisible();
				await expect(page.getByTestId("airgap-card")).toBeVisible();
				await expect(page.getByTestId("airgap-export-button")).toBeVisible();
				await expect(page.getByTestId("airgap-import-button")).toBeVisible();
				await assertHealthy(page, `autonomy ${theme} ${width}`, errors);

				await page.goto("/", { waitUntil: "networkidle" });
				await expect(page.getByTestId("runtime-kev-card")).toBeVisible();
				await expect(page.getByTestId("runtime-kev-card")).toContainText(
					/workloads|No live workloads synced|Runtime-live KEV data could not be loaded/,
				);
				await expect(page.getByTestId("posture-time-travel")).toBeVisible();
				const slider = page.getByRole("slider", { name: "Posture snapshot date" });
				await expect(slider).toBeVisible();
				if (await slider.isEnabled()) {
					await slider.focus();
					await page.keyboard.press("ArrowLeft");
					await expect(page.getByTestId("posture-time-travel")).toContainText(/Latest - selected/);
				} else {
					await expect(page.getByTestId("posture-time-travel")).toContainText(
						/No posture snapshots|One snapshot recorded/,
					);
				}
				await assertHealthy(page, `overview ${theme} ${width}`, errors);
			});
		}
	}

	test("board plan persists across reload with real PUT/GET/DELETE and cleans up", async ({
		page,
	}) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.addInitScript(() => localStorage.setItem("parcelot-theme", "ink"));
		const errors = await attachErrorWatch(page);
		const cleanup = await page.request.delete("/api/v1/board/plan");
		expect(cleanup.ok()).toBeTruthy();

		await page.goto("/", { waitUntil: "networkidle" });
		let storedPlan = false;
		const addButton = page.getByRole("button", { name: "Add to plan" });
		if (await addButton.isVisible().catch(() => false)) {
			const putResponse = page.waitForResponse(
				(res) => res.url().includes("/api/v1/board/plan") && res.request().method() === "PUT",
			);
			await addButton.click();
			const put = await putResponse;
			expect(put.ok()).toBeTruthy();
			storedPlan = true;
		} else {
			const packagesRes = await page.request.get("/api/v1/findings/packages?sort=impact&limit=1");
			if (packagesRes.ok()) {
				const data = (await packagesRes.json()) as {
					packages?: {
						key: string;
						project_id: string;
						package_name: string;
						package_version: string;
						ecosystem: string;
						source_path: string;
						suggested_version: string;
						vulnerability_ids: string[];
					}[];
				};
				const group = data.packages?.[0];
				if (group?.suggested_version && (group.vulnerability_ids?.length ?? 0) > 0) {
					const putRes = await page.request.put("/api/v1/board/plan", {
						data: {
							items: [
								{
									key: group.key,
									project_id: group.project_id,
									package_name: group.package_name,
									package_version: group.package_version,
									ecosystem: group.ecosystem,
									source_path: group.source_path,
									suggested_version: group.suggested_version,
									vulnerability_ids: group.vulnerability_ids,
								},
							],
						},
					});
					expect(putRes.ok()).toBeTruthy();
					storedPlan = true;
					await page.reload({ waitUntil: "networkidle" });
				}
			}
		}

		const savedRes = await page.request.get("/api/v1/board/plan");
		expect(savedRes.ok()).toBeTruthy();
		const saved = (await savedRes.json()) as { items?: unknown[] };
		if (storedPlan) {
			expect(saved.items?.length ?? 0).toBeGreaterThan(0);
			await page.reload({ waitUntil: "networkidle" });
			await expect(page.locator(".bd-cell[data-planned='true']").first()).toBeVisible();
			const clearButton = page.getByRole("button", { name: "Clear" });
			if (await clearButton.isVisible().catch(() => false)) {
				const deleteResponse = page.waitForResponse(
					(res) => res.url().includes("/api/v1/board/plan") && res.request().method() === "DELETE",
				);
				await clearButton.click();
				const deleted = await deleteResponse;
				expect(deleted.ok()).toBeTruthy();
			}
		} else {
			expect(saved.items?.length ?? 0).toBe(0);
		}

		const finalDelete = await page.request.delete("/api/v1/board/plan");
		expect(finalDelete.ok()).toBeTruthy();
		const after = (await (await page.request.get("/api/v1/board/plan")).json()) as {
			items?: unknown[];
		};
		expect(after.items?.length ?? 0).toBe(0);
		await assertHealthy(page, "board plan", errors);
	});

	test("dependencies consolidation parcel exposes the consolidation sweep action", async ({
		page,
	}) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.addInitScript(() => localStorage.setItem("parcelot-theme", "ink"));
		const errors = await attachErrorWatch(page);
		await page.goto("/dependencies", { waitUntil: "networkidle" });
		await expect(page.locator("main").first()).toBeVisible();
		const res = await page.request.get("/api/v1/dependency-packages?sprawl_only=true&limit=1");
		expect(res.ok()).toBeTruthy();
		const body = (await res.json()) as { packages?: unknown[] };
		if ((body.packages?.length ?? 0) > 0) {
			await page.getByRole("button", { name: /Filters/ }).click();
			await page.getByTestId("deps-sprawl-toggle").click();
			await page.keyboard.press("Escape");
			await page.locator('[data-testid="dependency-package-row"] .pn-pkg-link').first().click();
			await expect(page.getByTestId("dependency-consolidation")).toBeVisible();
			await expect(page.getByTestId("queue-consolidation-sweep")).toBeVisible();
			await expect(page.locator(".dep-consolidate-cmd")).toBeVisible();
		} else {
			await expect(
				page.getByTestId("dependency-package-list").or(page.locator(".empty")).first(),
			).toBeVisible();
		}
		await assertHealthy(page, "dependencies sweep", errors);
	});

	test("keyboard ? opens the shortcut sheet, traps focus, closes with Escape and restores focus", async ({
		page,
	}) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });
		const trigger = page.locator(".rail-search").first();
		await expect(trigger).toBeVisible();
		await trigger.focus();
		await page.keyboard.press("Shift+Slash");
		const dialog = page.getByRole("dialog", { name: "Keyboard shortcuts" });
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText("Open the command palette");
		await expect(dialog).toContainText("Skip the current package");
		expect(
			await page.evaluate(
				() =>
					document
						.querySelector('[data-testid="shortcut-sheet"]')
						?.contains(document.activeElement) ?? false,
			),
		).toBe(true);
		for (let i = 0; i < 12; i++) {
			await page.keyboard.press("Tab");
			expect(
				await page.evaluate(
					() =>
						document
							.querySelector('[data-testid="shortcut-sheet"]')
							?.contains(document.activeElement) ?? false,
				),
			).toBe(true);
		}
		for (let i = 0; i < 4; i++) {
			await page.keyboard.press("Shift+Tab");
			expect(
				await page.evaluate(
					() =>
						document
							.querySelector('[data-testid="shortcut-sheet"]')
							?.contains(document.activeElement) ?? false,
				),
			).toBe(true);
		}
		await page.keyboard.press("Escape");
		await expect(dialog).toHaveCount(0);
		await expect(trigger).toBeFocused();
	});

	test("triage deck persists progress across reload and renders inline VEX and risk controls", async ({
		page,
	}) => {
		await login(page);
		await page.setViewportSize({ width: 390, height: 844 });
		await page.addInitScript(() => localStorage.setItem("parcelot-theme", "paper"));
		const errors = await attachErrorWatch(page);
		await page.goto("/vulnerabilities?triage=1", { waitUntil: "networkidle" });
		const progress = page.getByTestId("triage-progress");
		await expect(progress).toBeVisible();
		const card = page.getByRole("group", { name: "Package to decide" });
		if (await card.isVisible().catch(() => false)) {
			await expect(page.getByTestId("inline-vex-toggle")).toBeVisible();
			await expect(page.getByTestId("inline-risk-toggle")).toBeVisible();
			await page.getByTestId("inline-vex-toggle").click();
			await expect(page.getByLabel(/OpenVEX state/)).toBeVisible();
			await page.getByTestId("inline-vex-toggle").click();
			await page.getByTestId("inline-risk-toggle").click();
			await expect(page.getByRole("button", { name: "Request risk acceptance" })).toBeVisible();
			await page.getByTestId("inline-risk-toggle").click();
			await page.keyboard.press("s");
			await expect(progress).toContainText("1 skipped");
			expect(
				await page.evaluate(() => localStorage.getItem("parcelot-triage-deck-v1")),
			).toBeTruthy();
			await page.reload({ waitUntil: "networkidle" });
			await expect(page.getByTestId("triage-progress")).toContainText("1 skipped");
			await page.getByRole("button", { name: "Start the deck over" }).click();
			await expect(page.getByTestId("triage-progress")).toContainText("0 skipped");
			expect(await page.evaluate(() => localStorage.getItem("parcelot-triage-deck-v1"))).toBeNull();
		} else {
			await expect(page.getByRole("heading", { name: "Nothing left in the deck" })).toBeVisible();
		}
		await assertHealthy(page, "triage deck craft", errors);
	});
});
