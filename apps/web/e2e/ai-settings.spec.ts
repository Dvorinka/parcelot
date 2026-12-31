import { createServer } from "node:http";
import { once } from "node:events";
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

async function assertHealthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

test.describe("optional AI provider settings", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`AI settings panel stays healthy at ${width}px ${theme}`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((value) => {
					localStorage.setItem("parcelot-theme", value);
				}, theme);
				const errors: string[] = [];
				page.on("pageerror", (err) => errors.push(err.message));
				await page.goto("/settings?tab=ai", { waitUntil: "networkidle" });
				await expect(page.getByTestId("ai-panel")).toBeVisible();
				await expect(page.getByText("Optional AI enhancement.")).toBeVisible();
				await expect(page.getByTestId("ai-providers-card")).toBeVisible();
				await expect(page.getByTestId("ai-org-policy")).toBeVisible();
				await expect(page.getByTestId("ai-usage-summary")).toBeVisible();
				await assertHealthy(page, `/settings?tab=ai ${width} ${theme}`, errors);
			});
		}
	}

	test("create, test-failure handling, clear key and delete a provider", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/settings?tab=ai", { waitUntil: "networkidle" });
		const form = page.getByTestId("ai-provider-form");
		const providerName = `e2e-ai-${Date.now()}`;
		await form.getByPlaceholder("team-openai").fill(providerName);
		await form.getByPlaceholder("https://api.openai.com/v1").fill("http://127.0.0.1:9/v1");
		await form.getByPlaceholder("gpt-4.1-mini").fill("e2e-model");
		await form.locator('input[type="password"]').fill("sk-e2e-secret-value");
		await form.getByRole("button", { name: "Add provider" }).click();
		await expect(page.getByText("Provider created.")).toBeVisible();
		await expect(page.getByTestId("ai-provider-table")).toContainText(providerName);
		await expect(page.getByTestId("ai-provider-table")).not.toContainText("sk-e2e-secret-value");

		// The unreachable loopback endpoint produces an honest failed test result, not a crash.
		const row = page.getByTestId("ai-provider-table").locator("tr", { hasText: providerName });
		await row.getByRole("button", { name: "Test" }).click();
		await expect(page.getByText(/Connection test (passed|failed)/)).toBeVisible();

		await row.getByRole("button", { name: "Edit" }).click();
		await form.getByRole("button", { name: "Clear stored key" }).click();
		await expect(page.getByText("Stored API key cleared.")).toBeVisible();
		await form.getByRole("button", { name: "Cancel edit" }).click();

		await row.getByRole("button", { name: "Delete" }).click();
		await page.getByRole("button", { name: "Delete provider" }).click();
		await expect(page.getByText("Provider deleted.")).toBeVisible();
		await expect(page.getByTestId("ai-providers-card")).not.toContainText(providerName);
	});

	test("organization policy saves and usage summary loads", async ({ page }) => {
		await login(page);
		await page.goto("/settings?tab=ai", { waitUntil: "networkidle" });
		const policy = page.getByTestId("ai-org-policy-form");
		const enabled = policy.getByRole("checkbox", { name: /Enable optional AI/ });
		const wasEnabled = await enabled.isChecked();
		if (!wasEnabled) await enabled.check();
		await policy.getByRole("button", { name: "Save organization policy" }).click();
		await expect(page.getByText("Could not save AI policy.")).toHaveCount(0);
		await page.reload({ waitUntil: "networkidle" });
		await expect(
			page.getByTestId("ai-org-policy-form").getByRole("checkbox", { name: /Enable optional AI/ }),
		).toBeChecked();
		// Restore the default-off state so the shared dev database stays optional-by-default.
		if (!wasEnabled) {
			await page
				.getByTestId("ai-org-policy-form")
				.getByRole("checkbox", { name: /Enable optional AI/ })
				.uncheck();
			await page
				.getByTestId("ai-org-policy-form")
				.getByRole("button", { name: "Save organization policy" })
				.click();
			await page.reload({ waitUntil: "networkidle" });
			await expect(
				page
					.getByTestId("ai-org-policy-form")
					.getByRole("checkbox", { name: /Enable optional AI/ }),
			).not.toBeChecked();
		}
	});
});

test("queue a cited draft, reuse it and show usage", async ({ page }, testInfo) => {
	await login(page);
	const headers = { Origin: process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080" };
	const path = "/api/v1/ai";
	const before = await page.request.get(path + "/policy");
	expect(before.ok()).toBeTruthy();
	const { policy } = await before.json();
	const name = "draft-" + Date.now();
	let calls = 0;
	const provider = createServer((req, res) => {
		calls++;
		req.resume();
		res.setHeader("Content-Type", "application/json");
		res.end(
			JSON.stringify({
				choices: [
					{
						message: {
							content: JSON.stringify({
								body: "Review F1 before deploying. Check the affected dependency and run its tests.",
								citations: ["F1"],
							}),
						},
					},
				],
				usage: { prompt_tokens: 81, completion_tokens: 21 },
			}),
		);
	});
	provider.listen(0, "127.0.0.1");
	await once(provider, "listening");
	let id = "";
	try {
		const address = provider.address();
		if (!address || typeof address === "string") throw new Error("Missing local provider port");
		const created = await page.request.post(path + "/providers", {
			headers,
			data: {
				name,
				protocol: "openai-compatible",
				base_url: `http://127.0.0.1:${address.port}/v1`,
				model: "fixture-model",
			},
		});
		expect(created.status()).toBe(201);
		id = (await created.json()).provider.id;
		const enabled = await page.request.put(path + "/policy", {
			headers,
			data: {
				enabled: true,
				all_projects: true,
				use_cases: ["triage_explanation"],
				daily_token_limit: 50000,
				hard_stop: true,
			},
		});
		expect(enabled.ok()).toBeTruthy();
		const fixture = (await (await page.request.get("/api/v1/projects")).json()).projects.find(
			(item: { repo_full_name: string }) => item.repo_full_name === "e2e/intel-fixture",
		);
		expect(fixture).toBeTruthy();
		await page.goto("/projects/" + fixture.id, { waitUntil: "networkidle" });
		await expect(page.getByTestId("ai-analysis")).toBeVisible();
		for (const theme of ["ink", "paper"]) {
			for (const width of [1440, 390]) {
				await page.setViewportSize({ width, height: width === 1440 ? 900 : 844 });
				await page.evaluate((value) => localStorage.setItem("parcelot-theme", value), theme);
				await page.goto("/settings?tab=ai", { waitUntil: "networkidle" });
				await page.getByTestId("ai-project-policy").getByRole("combobox").click();
				await page
					.getByRole("option", { name: /intel-fixture/ })
					.first()
					.click();
				const card = page.getByTestId("ai-analysis");
				await card.getByRole("combobox").first().click();
				await page.getByRole("option", { name, exact: true }).click();
				await card.getByRole("combobox").last().click();
				await page.getByRole("option", { name: "Triage explanation" }).click();
				await card.getByRole("button", { name: "Generate draft" }).click();
				await expect(card).toContainText("AI-generated, not evidence", { timeout: 30000 });
				await expect(card).toContainText("Review F1");
				await expect(card).toContainText("Finding ");
				await expect(card).toContainText("intel-fixture");
				await expect(card.getByRole("link").first()).toHaveAttribute(
					"href",
					/vulnerabilities.*project=.*q=/,
				);
				await expect(card.getByRole("button", { name: "Copy draft" })).toBeVisible();
				await expect(page.getByTestId("ai-usage-summary")).toContainText("fixture-model");
				await assertHealthy(page, `draft ${theme} ${width}`, []);
				await card.screenshot({ path: testInfo.outputPath(`draft-${theme}-${width}.png`) });
			}
		}
		expect(calls).toBe(1);
	} finally {
		provider.close();
		const restored = await page.request.put(path + "/policy", { headers, data: policy });
		if (id)
			expect((await page.request.delete(path + "/providers/" + id, { headers })).ok()).toBeTruthy();
		expect(restored.ok()).toBeTruthy();
	}
});
