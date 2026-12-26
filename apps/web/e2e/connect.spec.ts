import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";
const ORIGIN = process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080";
const SHOT_DIR = process.env.CONNECT_SCREENSHOT_DIR ?? "";

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: ORIGIN },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

test.describe("Connect page for agents and CLI", () => {
	test("defaults to read-only, shows client configs, creates a token and records last connection", async ({
		page,
	}) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/connect", { waitUntil: "networkidle" });

		await expect(
			page.getByRole("heading", { level: 1, name: "Connect agents and CLI" }),
		).toBeVisible();
		// Tokens default to read-only; write scopes are opt-in.
		const scopeGroup = page.getByRole("group", { name: "Token scopes" });
		await expect(scopeGroup.getByRole("checkbox").first()).toBeChecked();
		await expect(
			scopeGroup.getByRole("checkbox", { name: "agent:write", exact: true }),
		).not.toBeChecked();
		await expect(
			scopeGroup.getByRole("checkbox", { name: "write", exact: true }),
		).not.toBeChecked();
		await expect(
			scopeGroup.getByRole("checkbox", { name: "admin", exact: true }),
		).not.toBeChecked();

		const configCard = page.getByTestId("connect-config-card");
		await expect(configCard.getByTestId("connect-config-snippet")).toContainText("parcelot-mcp");
		await expect(configCard.getByTestId("connect-config-snippet")).toContainText("PARCELOT_SERVER");
		await expect(configCard.getByTestId("connect-config-snippet")).toContainText(
			"PARCELOT_API_TOKEN",
		);
		await configCard.getByRole("button", { name: "Streamable HTTP" }).click();
		await expect(configCard.getByTestId("connect-config-snippet")).toContainText("/api/v1/mcp");
		await expect(configCard.getByText(`${ORIGIN}/api/v1/mcp`, { exact: true })).toBeVisible();
		await configCard.getByRole("button", { name: "stdio (parcelot-mcp)" }).click();
		await configCard.getByRole("button", { name: "Codex" }).click();
		await expect(configCard.getByTestId("connect-config-snippet")).toContainText(
			"[mcp_servers.parcelot]",
		);
		await configCard.getByRole("button", { name: "OpenCode" }).click();
		await expect(configCard.getByTestId("connect-config-snippet")).toContainText(
			"{env:PARCELOT_TOKEN}",
		);

		const tokenName = `e2e-agent-${Date.now()}`;
		await page.getByLabel("Token name").fill(tokenName);
		await page.getByRole("button", { name: "Create token" }).click();
		const secret = page.getByTestId("connect-created-token");
		await expect(secret).toBeVisible();
		const token = (await secret.locator("code").innerText()).trim();
		expect(token.startsWith("parcelot_")).toBeTruthy();
		await expect(page.getByTestId("connect-config-snippet")).toContainText(token);
		await expect(page.getByTestId("connect-config-snippet")).not.toContainText("${PARCELOT_TOKEN}");

		// Exercising the token updates last_used_at, which the Connect page shows as last connected.
		const projects = await page.request.get("/api/v1/projects", {
			headers: { Authorization: `Bearer ${token}` },
		});
		expect(projects.ok(), `created token works against API: ${projects.status()}`).toBeTruthy();

		await page.reload({ waitUntil: "networkidle" });
		const table = page.getByTestId("connect-tokens-table");
		await expect(table).toBeVisible();
		const row = table.locator("tr", { hasText: tokenName });
		await expect(row).toBeVisible();
		await expect(row).toContainText("read");
		await expect(row.locator("time")).not.toHaveCount(0);
		await expect(row).not.toContainText("never");
		const tokenStack = row.locator(".stack-inline");
		await expect(tokenStack).toBeVisible();
		const stackStyle = await tokenStack.evaluate((el) => {
			const style = getComputedStyle(el);
			return { display: style.display, columnGap: style.columnGap };
		});
		expect(stackStyle.display).toBe("inline-flex");
		expect(stackStyle.columnGap).not.toBe("0px");
		const activity = page.getByTestId("connect-activity-card");
		await expect(activity.locator("time").first()).toBeVisible();
		await expect(activity).not.toContainText("none yet");
	});

	test("token list failure shows retryable error instead of false empty state", async ({
		page,
	}) => {
		await login(page);
		let failuresRemain = true;
		let tokenGets = 0;
		await page.route(/\/api\/v1\/auth\/tokens$/, async (route) => {
			if (route.request().method() !== "GET") {
				await route.continue();
				return;
			}
			tokenGets++;
			if (failuresRemain) {
				await route.fulfill({
					status: 500,
					contentType: "application/json",
					body: JSON.stringify({
						error: { code: "internal_error", message: "Token list unavailable" },
					}),
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: "application/json",
				body: JSON.stringify({ tokens: [] }),
			});
		});
		await page.goto("/connect", { waitUntil: "networkidle" });
		const activity = page.getByTestId("connect-activity-card");
		await expect(activity.getByRole("alert")).toContainText("Token list unavailable");
		await expect(activity.getByText("No tokens created yet")).toHaveCount(0);
		failuresRemain = false;
		await activity.getByRole("button", { name: "Retry" }).click();
		await expect(activity.getByText("No tokens created yet")).toBeVisible();
		expect(tokenGets).toBeGreaterThanOrEqual(2);
	});

	test("revoke failure shows a visible alert and keeps the token row", async ({ page }) => {
		await login(page);
		const token = {
			id: "11111111-1111-4111-8111-111111111111",
			user_id: "22222222-2222-4222-8222-222222222222",
			name: "mock-agent-token",
			prefix: "parcelot_mock",
			scopes: ["read"],
			expires_at: null,
			last_used_at: null,
			created_at: "2026-12-25T00:00:00Z",
			revoked_at: null,
		};
		await page.route(/\/api\/v1\/auth\/tokens(\/[^/?]+)?$/, async (route) => {
			const request = route.request();
			if (request.method() === "GET") {
				await route.fulfill({
					status: 200,
					contentType: "application/json",
					body: JSON.stringify({ tokens: [token] }),
				});
				return;
			}
			if (request.method() === "DELETE") {
				await route.fulfill({
					status: 500,
					contentType: "application/json",
					body: JSON.stringify({
						error: { code: "internal_error", message: "Revoke backend failed" },
					}),
				});
				return;
			}
			await route.continue();
		});
		await page.goto("/connect", { waitUntil: "networkidle" });
		const activity = page.getByTestId("connect-activity-card");
		const row = activity.locator("tr", { hasText: "mock-agent-token" });
		await expect(row).toBeVisible();
		await row.getByRole("button", { name: "Revoke" }).click();
		await expect(activity.getByRole("alert")).toContainText("Revoke backend failed");
		await expect(row).toBeVisible();
		await row.getByRole("button", { name: "Revoke" }).click();
		await expect(activity.getByRole("alert")).toContainText("Revoke backend failed");
	});

	test("successful revoke announces success and moves focus to Agent activity heading", async ({
		page,
	}) => {
		await login(page);
		const token = {
			id: "33333333-3333-4333-8333-333333333333",
			user_id: "44444444-4444-4444-8444-444444444444",
			name: "mock-revoke-token",
			prefix: "parcelot_rev",
			scopes: ["read"],
			expires_at: null,
			last_used_at: null,
			created_at: "2026-12-25T00:00:00Z",
			revoked_at: null as string | null,
		};
		await page.route(/\/api\/v1\/auth\/tokens(\/[^/?]+)?$/, async (route) => {
			const request = route.request();
			if (request.method() === "GET") {
				await route.fulfill({
					status: 200,
					contentType: "application/json",
					body: JSON.stringify({ tokens: [token] }),
				});
				return;
			}
			if (request.method() === "DELETE") {
				token.revoked_at = "2026-12-26T00:00:00Z";
				await route.fulfill({ status: 204 });
				return;
			}
			await route.continue();
		});
		await page.goto("/connect", { waitUntil: "networkidle" });
		const activity = page.getByTestId("connect-activity-card");
		const row = activity.locator("tr", { hasText: "mock-revoke-token" });
		await expect(row).toBeVisible();
		await row.getByRole("button", { name: "Revoke" }).click();
		await expect(activity).toContainText("Token revoked.");
		await expect(activity.getByRole("heading", { name: "Agent activity" })).toBeFocused();
		await expect(row).toContainText(/revoked/i);
	});

	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`responsive, axe clean and zero overflow: ${theme} ${width}`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => localStorage.setItem("parcelot-theme", t), theme);
				await page.goto("/connect", { waitUntil: "networkidle" });
				await expect(
					page.getByRole("heading", { level: 1, name: "Connect agents and CLI" }),
				).toBeVisible();
				await expect(page.locator("p.note", { hasText: /parcelot doctor checks/ })).toBeVisible();
				await expect(page.getByTestId("connect-cli-snippet")).toContainText("parcelot connect");
				await expect(page.getByTestId("connect-cli-snippet")).toContainText("PARCELOT_TOKEN");
				const preClipping = await page.locator("pre.pre").evaluateAll((elements) =>
					elements.map((el) => ({
						scrollWidth: el.scrollWidth,
						clientWidth: el.clientWidth,
						whiteSpace: getComputedStyle(el).whiteSpace,
					})),
				);
				for (const pre of preClipping) {
					expect(pre.scrollWidth, `${theme}@${width} pre horizontal clipping`).toBeLessThanOrEqual(
						pre.clientWidth + 1,
					);
				}
				const overflow = await page.evaluate(
					() => document.documentElement.scrollWidth - window.innerWidth,
				);
				expect(overflow, `${theme}@${width} horizontal overflow`).toBeLessThanOrEqual(1);
				const results = await new AxeBuilder({ page })
					.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
					.analyze();
				const serious = results.violations.filter(
					(v) => v.impact === "serious" || v.impact === "critical",
				);
				expect(
					serious,
					`${theme}@${width} axe violations: ${serious.map((v) => v.id).join(", ")}`,
				).toEqual([]);
				if (SHOT_DIR) {
					await page.screenshot({
						path: `${SHOT_DIR}/connect-${theme}-${width}.png`,
						fullPage: true,
						animations: "disabled",
					});
				}
			});
		}
	}
});
