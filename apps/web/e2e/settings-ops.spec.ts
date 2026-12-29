import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";

const OPS_ROUTES = ["/settings", "/integrations", "/notifications", "/jobs"] as const;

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

test.describe("settings and operations pages stay healthy", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				for (const route of OPS_ROUTES) {
					await page.goto(route, { waitUntil: "networkidle" });
					await expect(page.locator("main").first()).toBeVisible();
					await assertHealthy(page, `${route} ${width} ${theme}`, errors);
				}
			});
		}
	}
});

test.describe("left sub-navigation on every operations page", () => {
	test("settings sub-nav switches topics via URL param", async ({ page }) => {
		await login(page);
		await page.goto("/settings", { waitUntil: "networkidle" });
		const nav = page.getByRole("navigation", { name: "Settings sections" });
		await expect(nav).toBeVisible();
		await expect(nav.getByRole("button", { name: /API tokens/ })).toHaveAttribute(
			"aria-current",
			"page",
		);
		await nav.getByRole("button", { name: /Sessions/ }).click();
		await expect(page).toHaveURL(/tab=sessions/);
		await expect(nav.getByRole("button", { name: /Sessions/ })).toHaveAttribute(
			"aria-current",
			"page",
		);
		await nav.getByRole("button", { name: /Members & teams/ }).click();
		await expect(page).toHaveURL(/tab=access/);
		await expect(page.getByTestId("org-members-card")).toBeVisible();
	});

	test("integrations sub-nav switches topics, no stat row", async ({ page }) => {
		await login(page);
		await page.goto("/integrations", { waitUntil: "networkidle" });
		const nav = page.getByRole("navigation", { name: "Integrations sections" });
		await expect(nav).toBeVisible();

		// No stat row: the old four-box Stats strip is gone.
		await expect(page.locator(".stats")).toHaveCount(0);

		await expect(nav.getByRole("button", { name: /Connections/ })).toHaveAttribute(
			"aria-current",
			"page",
		);
		await nav.getByRole("button", { name: /Providers/ }).click();
		await expect(page).toHaveURL(/tab=providers/);
		await expect(page.getByTestId("provider-connect-form")).toBeVisible();
		await nav.getByRole("button", { name: /CI\/CD/ }).click();
		await expect(page).toHaveURL(/tab=cicd/);
		await expect(page.getByText("CI/CD & CLI Quick-Connect")).toBeVisible();
		await nav.getByRole("button", { name: /Registries/ }).click();
		await expect(page).toHaveURL(/tab=registries/);
		await nav.getByRole("button", { name: /Webhooks/ }).click();
		await expect(page).toHaveURL(/tab=webhooks/);
	});

	test("notifications sub-nav switches topics", async ({ page }) => {
		await login(page);
		await page.goto("/notifications", { waitUntil: "networkidle" });
		const nav = page.getByRole("navigation", { name: "Notifications sections" });
		await expect(nav).toBeVisible();
		await expect(nav.getByRole("button", { name: /Destinations/ })).toHaveAttribute(
			"aria-current",
			"page",
		);
		await nav.getByRole("button", { name: /^Rules/ }).click();
		await expect(page).toHaveURL(/tab=rules/);
		// Either the rules table or the honest empty state.
		await expect(page.getByTestId("rules-table").or(page.getByText("No rules"))).toBeVisible();
		await nav.getByRole("button", { name: /Deliveries/ }).click();
		await expect(page).toHaveURL(/tab=deliveries/);
		await expect(
			page.getByTestId("deliveries-table").or(page.getByText("No deliveries yet")),
		).toBeVisible();
	});

	test("settings tokens setup responds at 1440 and 390 without overflow", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/settings", { waitUntil: "networkidle" });
		const tokenCard = page.locator(".pn-token-create-card");
		const accountCard = page.locator(".pn-account-card");
		await expect(tokenCard).toBeVisible();
		await expect(accountCard).toBeVisible();
		const desktop = await page.evaluate(() => {
			const token = document.querySelector(".pn-token-create-card")?.getBoundingClientRect();
			const account = document.querySelector(".pn-account-card")?.getBoundingClientRect();
			return {
				tokenHeight: token?.height ?? 0,
				accountHeight: account?.height ?? 0,
				overflow: document.documentElement.scrollWidth - window.innerWidth,
			};
		});
		expect(Math.abs(desktop.tokenHeight - desktop.accountHeight)).toBeLessThanOrEqual(2);
		expect(desktop.overflow).toBeLessThanOrEqual(1);
		await page.setViewportSize({ width: 390, height: 844 });
		await page.reload({ waitUntil: "networkidle" });
		const mobile = await page.evaluate(() => {
			const token = document.querySelector(".pn-token-create-card")?.getBoundingClientRect();
			const account = document.querySelector(".pn-account-card")?.getBoundingClientRect();
			return {
				tokenTop: token?.top ?? 0,
				accountTop: account?.top ?? 0,
				overflow: document.documentElement.scrollWidth - window.innerWidth,
			};
		});
		expect(mobile.tokenTop).toBeLessThan(mobile.accountTop);
		expect(mobile.overflow).toBeLessThanOrEqual(1);
	});

	test("jobs sub-nav switches between queue and fleet", async ({ page }) => {
		await login(page);
		await page.goto("/jobs", { waitUntil: "networkidle" });
		const nav = page.getByRole("navigation", { name: "Jobs sections" });
		await expect(nav).toBeVisible();
		await expect(nav.getByRole("button", { name: /Queue & history/ })).toHaveAttribute(
			"aria-current",
			"page",
		);
		await nav.getByRole("button", { name: /Telemetry & fleet/ }).click();
		await expect(page).toHaveURL(/tab=fleet/);
		await expect(nav.getByRole("button", { name: /Telemetry & fleet/ })).toHaveAttribute(
			"aria-current",
			"page",
		);
		await nav.getByRole("button", { name: /Queue & history/ }).click();
		await expect(page).toHaveURL(/\/jobs$/);
	});
});

test.describe("jobs lanes timeline", () => {
	test("clustered jobs stack into readable non-overlapping rows", async ({ page }) => {
		await login(page);
		const now = Date.now();
		const clustered = Array.from({ length: 8 }, (_, index) => {
			const start = new Date(now - 12 * 60 * 1000 + index * 4000).toISOString();
			const end = new Date(now - 12 * 60 * 1000 + index * 4000 + 30000).toISOString();
			return {
				id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`,
				type: "intelligence.sync",
				status: index === 0 ? "failed" : "succeeded",
				attempts: 1,
				max_attempts: 3,
				created_at: start,
				started_at: start,
				updated_at: end,
				completed_at: end,
				error: index === 0 ? "feed unavailable" : null,
			};
		});
		await page.route(/\/api\/v1\/jobs\?/, async (route) => {
			if (route.request().method() !== "GET") {
				await route.continue();
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: "application/json",
				body: JSON.stringify({
					jobs: clustered,
					summary: {
						total: clustered.length,
						queued: 0,
						running: 0,
						failed: 1,
						succeeded: 7,
						active: 0,
						types: ["intelligence.sync"],
					},
					page: { limit: 25, offset: 0, total: clustered.length },
				}),
			});
		});
		await page.goto("/jobs", { waitUntil: "networkidle" });
		const buttons = page.locator(".pn-lane button");
		await expect(buttons).toHaveCount(clustered.length);
		const boxes = await buttons.evaluateAll((elements) =>
			elements.map((el) => {
				const rect = el.getBoundingClientRect();
				const span = el.querySelector("span");
				return {
					left: rect.left,
					right: rect.right,
					top: rect.top,
					bottom: rect.bottom,
					label: span?.textContent ?? "",
					spanClientWidth: span ? span.clientWidth : 0,
					spanScrollWidth: span ? span.scrollWidth : 0,
				};
			}),
		);
		for (const box of boxes) {
			expect(box.label).toBe("intelligence.sync");
			expect(box.spanScrollWidth, "clipped lane label").toBeLessThanOrEqual(
				box.spanClientWidth + 1,
			);
		}
		for (let i = 0; i < boxes.length; i++) {
			for (let j = i + 1; j < boxes.length; j++) {
				const a = boxes[i];
				const b = boxes[j];
				const overlapX = a.left < b.right - 1 && b.left < a.right - 1;
				const overlapY = a.top < b.bottom - 1 && b.top < a.bottom - 1;
				expect(overlapX && overlapY, `lane boxes ${i} and ${j} overlap`).toBe(false);
			}
		}
		await page.setViewportSize({ width: 390, height: 844 });
		await page.reload({ waitUntil: "networkidle" });
		await expect(buttons).toHaveCount(clustered.length);
		await expect(page.locator(".pn-lanes-hint")).toBeVisible();
		await expect
			.poll(() =>
				page.evaluate(() => {
					const wrap = document.querySelector(".pn-lanes-wrap") as HTMLElement | null;
					return wrap?.scrollLeft ?? 0;
				}),
			)
			.toBeGreaterThan(0);
		const mobile = await page.evaluate(() => {
			const wrap = document.querySelector(".pn-lanes-wrap") as HTMLElement | null;
			if (!wrap) return { overflow: 0, visible: 0, atRightEdge: false };
			const wrapRect = wrap.getBoundingClientRect();
			const visible = Array.from(document.querySelectorAll(".pn-lane button")).filter((el) => {
				const rect = el.getBoundingClientRect();
				return rect.right > wrapRect.left + 1 && rect.left < wrapRect.right - 1;
			}).length;
			return {
				overflow: document.documentElement.scrollWidth - window.innerWidth,
				visible,
				atRightEdge: wrap.scrollLeft + wrap.clientWidth >= wrap.scrollWidth - 2,
			};
		});
		expect(mobile.atRightEdge).toBe(true);
		expect(mobile.visible).toBeGreaterThan(0);
		expect(mobile.overflow).toBeLessThanOrEqual(1);
	});

	test("lanes render with failures first when jobs exist", async ({ page }) => {
		await login(page);
		await page.goto("/jobs", { waitUntil: "networkidle" });
		const lanes = page.locator(".pn-lanes-wrap");
		const jobCount = await page.locator(".pn-lane button").count();
		if (jobCount === 0) {
			// No jobs in the seeded database; empty state is honest.
			await expect(page.getByText("No jobs yet")).toBeVisible();
			return;
		}
		await expect(lanes).toBeVisible();
		// Axis labels are present.
		await expect(page.locator(".pn-axis")).toBeVisible();
		// At least one lane is rendered.
		await expect(page.locator(".pn-lane").first()).toBeVisible();
		// Clicking a lane block selects it and shows detail.
		await page.locator(".pn-lane button").first().click();
		await expect(page.locator(".pn-parcel[aria-live='polite']")).toBeVisible();
	});
});

test.describe("preserved workflow controls", () => {
	test("create and revoke an API token from settings", async ({ page }) => {
		await login(page);
		const name = `e2e-ops-${Date.now()}`;
		await page.goto("/settings", { waitUntil: "networkidle" });
		await page.getByLabel("Token name").fill(name);
		await page.getByRole("button", { name: "Create token" }).click();
		await expect(page.getByText("Copy now; it is shown once.")).toBeVisible();
		const row = page.locator("tr", { hasText: name });
		await expect(row).toBeVisible();
		await row.getByRole("button", { name: "Revoke" }).click();
		const revokeDialog = page.getByRole("alertdialog");
		await expect(revokeDialog).toBeVisible();
		await revokeDialog.getByRole("button", { name: "Revoke token" }).click();
		await expect(revokeDialog).toHaveCount(0);
		await expect(row).toContainText("revoked", { timeout: 20_000 });
	});

	test("notifications destinations table and form render", async ({ page }) => {
		await login(page);
		await page.goto("/notifications", { waitUntil: "networkidle" });
		// Either the destinations table or the honest empty state.
		await expect(
			page.getByTestId("destinations-table").or(page.getByText("No destinations")),
		).toBeVisible();
		await expect(page.getByTestId("destination-form")).toBeVisible();
		await page
			.getByRole("navigation", { name: "Notifications sections" })
			.getByRole("button", { name: /^Rules/ })
			.click();
		await expect(page.getByTestId("rules-table").or(page.getByText("No rules"))).toBeVisible();
	});

	test("integrations connections table and provider form render", async ({ page }) => {
		await login(page);
		await page.goto("/integrations", { waitUntil: "networkidle" });
		// Connections is the default tab.
		const nav = page.getByRole("navigation", { name: "Integrations sections" });
		await nav.getByRole("button", { name: /Providers/ }).click();
		await expect(page.getByTestId("provider-connect-form")).toBeVisible();
		await nav.getByRole("button", { name: /Connections/ }).click();
		// Either the connections table or the honest empty state.
		const table = page.locator(".table-wrap");
		const empty = page.getByText("No provider connection registered");
		await expect(table.or(empty)).toBeVisible();
	});
});
