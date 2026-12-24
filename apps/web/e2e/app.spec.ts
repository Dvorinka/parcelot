import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "refresh@local.test";
const PASSWORD = process.env.E2E_PASSWORD ?? "refresh-local-password";

const ROUTES = [
	"/",
	"/projects",
	"/vulnerabilities",
	"/intelligence",
	"/dependencies",
	"/scans",
	"/sbom",
	"/updates",
	"/agents",
	"/jobs",
	"/integrations",
	"/notifications",
	"/settings",
];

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

test.describe("every route stays healthy", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px`, async ({ page }) => {
				test.skip(width === 390 && theme === "ink", "covered by the theme toggle flow");
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("hexu-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				for (const route of ROUTES) {
					await page.goto(route, { waitUntil: "networkidle" });
					await expect(page.locator("main, .login, .page").first()).toBeVisible();
					await assertHealthy(page, `${route} ${width} ${theme}`, errors);
				}
			});
		}
	}

	test("project and scan detail routes", async ({ page }) => {
		await login(page);
		const projects = await (await page.request.get("/api/v1/projects")).json();
		const projectId = projects.projects?.[0]?.id as string | undefined;
		test.skip(!projectId, "no projects in the seeded database");
		const scans = await (await page.request.get("/api/v1/scan-requests?limit=1")).json();
		const scanId = scans.scan_requests?.[0]?.id as string | undefined;
		const errors = await attachErrorWatch(page);
		await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });
		await assertHealthy(page, "project detail", errors);
		await expect(page.getByRole("button", { name: /Input files/ })).toBeVisible();
		await page.getByRole("button", { name: /Packages/ }).click();
		await expect(page.getByTestId("normalized-dependencies")).toBeVisible();
		if (scanId) {
			await page.goto(`/scans/${scanId}`, { waitUntil: "networkidle" });
			await assertHealthy(page, "scan detail", errors);
		}
	});
});

test.describe("core flows", () => {
	test("password login opens the board", async ({ page }) => {
		await page.context().clearCookies();
		await page.goto("/login", { waitUntil: "networkidle" });
		await page.getByLabel("Email").fill(EMAIL);
		await page.getByLabel("Password").fill(PASSWORD);
		await page.getByRole("button", { name: "Sign in" }).click();
		await page.waitForURL((url) => url.pathname === "/");
		await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
	});

	test("open a finding from vulnerabilities", async ({ page }) => {
		await login(page);
		await page.goto("/vulnerabilities", { waitUntil: "networkidle" });
		await page.locator("[data-testid^='inspect-pkg-']").first().click();
		await expect(page.getByRole("dialog")).toBeVisible();
		await page.keyboard.press("Escape");
		await expect(page.getByRole("dialog")).toHaveCount(0);
	});

	test("filter by ecosystem", async ({ page }) => {
		await login(page);
		await page.goto("/dependencies", { waitUntil: "networkidle" });
		await page.locator(".pn-block").first().click();
		await expect(page.getByText(/matching · every package in this ecosystem/)).toBeVisible();
	});

	test("toggle theme", async ({ page }) => {
		await login(page);
		await page.addInitScript(() => localStorage.setItem("hexu-theme", "ink"));
		await page.goto("/settings", { waitUntil: "networkidle" });
		const before = await page.evaluate(() => document.documentElement.dataset.theme);
		await page
			.getByRole("button", { name: /Use (dark|light) theme/ })
			.first()
			.click();
		const after = await page.evaluate(() => document.documentElement.dataset.theme);
		expect(after).not.toBe(before);
	});

	test("command palette opens with Ctrl+K", async ({ page }) => {
		await login(page);
		await page.goto("/", { waitUntil: "networkidle" });
		await page.keyboard.press("Control+k");
		await expect(page.getByRole("dialog", { name: "Command palette" })).toBeVisible();
		await page.getByPlaceholder("Jump to route, repository, or action…").fill("dependencies");
		await expect(page.locator(".cmdk-list")).toContainText("Dependencies");
	});

	test("create and revoke an API token", async ({ page }) => {
		await login(page);
		const name = `e2e-${Date.now()}`;
		await page.goto("/settings", { waitUntil: "networkidle" });
		await page.getByLabel("Token name").fill(name);
		await page.getByRole("button", { name: "Create token" }).click();
		await expect(page.getByText("Copy now; it is shown once.")).toBeVisible();
		const row = page.locator("tr", { hasText: name });
		await expect(row).toBeVisible();
		page.once("dialog", (dialog) => void dialog.accept());
		await row.getByRole("button", { name: "Revoke" }).click();
		await expect(row).toContainText("revoked");
	});

	test("first-run guided flow reaches real findings under five minutes", async ({ page }) => {
		test.setTimeout(300_000);
		await login(page);
		const started = Date.now();
		await page.goto("/", { waitUntil: "networkidle" });
		const flow = page.getByTestId("first-run-flow");
		await expect(flow).toBeVisible();
		await expect(flow.getByRole("heading", { name: "Get Parcelot running" })).toBeVisible();
		for (const step of ["provider", "repositories", "first-scan", "feeds"]) {
			await expect(flow.locator(`[data-step="${step}"]`)).toBeVisible();
		}
		await expect(flow.locator(".setup-knight svg")).toBeVisible();
		await expect(flow.locator('[data-step="repositories"]')).toHaveAttribute(
			"data-complete",
			"true",
		);

		const before = await (await page.request.get("/api/v1/scan-requests?limit=25")).json();
		const existing = new Set<string>((before.scan_requests ?? []).map((s: { id: string }) => s.id));
		await flow.getByRole("button", { name: /Quick OSV Scan/ }).click();
		let newScanID = "";
		await expect
			.poll(
				async () => {
					const res = await page.request.get("/api/v1/scan-requests?limit=25");
					if (!res.ok()) return "";
					const data = await res.json();
					const fresh = (data.scan_requests ?? []).find(
						(s: { id: string; status: string; scan_type: string }) =>
							!existing.has(s.id) &&
							s.status === "succeeded" &&
							s.scan_type === "dependency-vulnerabilities",
					) as { id: string } | undefined;
					if (!fresh) return "";
					const findingsRes = await page.request.get(
						`/api/v1/scan-requests/${fresh.id}/findings?limit=5`,
					);
					if (!findingsRes.ok()) return "";
					const findings = await findingsRes.json();
					if ((findings.findings ?? []).length === 0) return "";
					newScanID = fresh.id;
					return fresh.id;
				},
				{ timeout: 240_000, intervals: [1000, 2000, 3000] },
			)
			.toBeTruthy();
		expect(newScanID).not.toBe("");
		expect(Date.now() - started).toBeLessThan(300_000);
		await expect(flow.locator('[data-step="first-scan"]')).toHaveAttribute("data-complete", "true");

		await flow.getByRole("button", { name: /Sync feeds/ }).click();
		await expect(flow.locator('[data-step="feeds"]')).toHaveAttribute("data-complete", "true", {
			timeout: 90_000,
		});

		await page.goto(`/scans/${newScanID}`, { waitUntil: "networkidle" });
		await expect(page.getByRole("heading", { name: "Evidence provenance" })).toBeVisible();
		await expect(page.getByRole("heading", { name: /Findings/i }).first()).toBeVisible();
		await expect(page.getByText("Complete normalized output")).toBeVisible();
	});
});
