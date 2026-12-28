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

/** First project that has at least one policy evaluation, so the verdict card renders. */
async function projectWithPolicyEval(page: Page): Promise<string> {
	const res = await page.request.get("/api/v1/projects");
	expect(res.ok()).toBeTruthy();
	const data = (await res.json()) as { projects: { id: string }[] };
	for (const p of data.projects) {
		const ev = await page.request.get(
			`/api/v1/projects/${encodeURIComponent(p.id)}/policy/evaluations?limit=1`,
		);
		if (!ev.ok()) continue;
		const evData = (await ev.json()) as { evaluations?: unknown[] };
		if ((evData.evaluations ?? []).length > 0) return p.id;
	}
	throw new Error("no project with a policy evaluation found");
}

/** Confirms the next custom Parcelot confirm dialog and returns its text. */
async function acceptNextConfirm(page: Page): Promise<string> {
	const dialog = page.getByRole("alertdialog");
	await expect(dialog).toBeVisible();
	const text = (await dialog.textContent()) ?? "";
	await dialog.locator("button").last().click();
	await expect(dialog).toHaveCount(0);
	return text;
}

test.describe("T-22 controls render healthy", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px`, async ({ page }) => {
				await login(page);
				const projectId = await projectWithPolicyEval(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				const routes = [
					"/",
					`/projects/${projectId}`,
					`/projects/${projectId}?tab=scans`,
					"/jobs?tab=fleet",
				];
				for (const route of routes) {
					await page.goto(route, { waitUntil: "networkidle" });
					await expect(page.locator("main").first()).toBeVisible();
					await assertHealthy(page, `${route} ${width} ${theme}`, errors);
				}
				// The four controls are present on their pages.
				await page.goto("/", { waitUntil: "networkidle" });
				await expect(page.getByTestId("capture-snapshot-button")).toBeVisible();
				await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });
				await expect(page.getByTestId("publish-gate-control")).toBeVisible();
				await expect(page.getByTestId("publish-gate-button")).toBeEnabled();
				await page.goto(`/projects/${projectId}?tab=scans`, { waitUntil: "networkidle" });
				await expect(page.getByTestId("scan-schedule-control")).toBeVisible();
				await expect(page.getByTestId("save-schedule-button")).toBeEnabled();
				await page.goto("/jobs?tab=fleet", { waitUntil: "networkidle" });
				await expect(page.getByTestId("fleet-status-card")).toBeVisible();
				await assertHealthy(page, "controls present", errors);
			});
		}
	}
});

test.describe("publish gate control", () => {
	test("confirm step, then honest error or success state", async ({ page }) => {
		await login(page);
		const projectId = await projectWithPolicyEval(page);
		await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });
		const control = page.getByTestId("publish-gate-control");
		await expect(control).toBeVisible();
		// Optional PR number input is labelled and keyboard focusable.
		const prInput = page.getByLabel("Pull request number (optional)");
		await expect(prInput).toBeVisible();
		await prInput.focus();
		await expect(prInput).toBeFocused();

		const confirmMessage = acceptNextConfirm(page);
		await page.getByTestId("publish-gate-button").click();
		expect(await confirmMessage).toContain("Publish the policy verdict");

		// The seeded projects have no write-capable forge connection, so the API
		// answers 409; a connected forge would answer 200. Either way the control
		// must show a real result, never silence.
		const ok = control.locator(".notice[data-tone='ok']");
		const err = control.locator(".notice[data-tone='err']");
		await expect(ok.or(err)).toBeVisible();
		if (await err.isVisible()) {
			await expect(err).toContainText(/forge|provider|not found|forbidden|invalid/i);
		} else {
			await expect(ok).toContainText("Gate published");
		}
		await expect(page.getByTestId("publish-gate-button")).toBeEnabled();
	});
});

test.describe("scan worker disable control", () => {
	test("disable then enable with confirm and success states", async ({ page }) => {
		await login(page);
		const name = `e2e-t22-worker-${Date.now()}`;
		const created = await page.request.post("/api/v1/scan-workers", {
			headers: { Origin: ORIGIN },
			data: { name, capabilities: { scan_types: ["dependency-vulnerabilities"] } },
		});
		expect(created.status()).toBe(201);
		const worker = (await created.json()) as { worker: { id: string; name: string } };

		await page.goto("/jobs?tab=fleet", { waitUntil: "networkidle" });
		const card = page.getByTestId("fleet-status-card");
		const row = card.locator("tr", { hasText: name });
		await expect(row).toBeVisible();
		const okNotice = card.locator(".notice[data-tone='ok']");

		// Disable: confirm step, then success notice and disabled status.
		let confirmMessage = acceptNextConfirm(page);
		await page.getByTestId(`disable-worker-${worker.worker.id}`).click();
		expect(await confirmMessage).toContain("Disable scan worker");
		await expect(okNotice).toContainText("Worker disabled");
		await expect(row).toContainText(/disabled/i);

		// Enable: confirm step, then success notice.
		confirmMessage = acceptNextConfirm(page);
		await page.getByTestId(`enable-worker-${worker.worker.id}`).click();
		expect(await confirmMessage).toContain("Enable scan worker");
		await expect(okNotice).toContainText("Worker enabled for scan claiming");

		// Leave the worker disabled so repeated runs stay inert.
		confirmMessage = acceptNextConfirm(page);
		await page.getByTestId(`disable-worker-${worker.worker.id}`).click();
		expect(await confirmMessage).toContain("Disable scan worker");
		await expect(okNotice).toContainText("Worker disabled");
	});
});

test.describe("capture posture snapshot control", () => {
	test("confirm step then success state on the overview", async ({ page }) => {
		await login(page);
		await page.goto("/", { waitUntil: "networkidle" });
		const button = page.getByTestId("capture-snapshot-button");
		await expect(button).toBeVisible();
		await expect(button).toBeEnabled();

		const confirmMessage = acceptNextConfirm(page);
		await button.click();
		expect(await confirmMessage).toContain("posture snapshot");
		await expect(
			page.locator(".notice[data-tone='ok']", { hasText: "Snapshot captured" }),
		).toBeVisible();
		await expect(button).toBeEnabled();
	});
});

test.describe("scan schedule control", () => {
	test("save, disable and enable show confirm and success states", async ({ page }) => {
		await login(page);
		const projectId = await projectWithPolicyEval(page);
		// Deterministic starting point: schedule exists and is enabled.
		const put = await page.request.put(
			`/api/v1/projects/${encodeURIComponent(projectId)}/scan-schedules/dependency-vulnerabilities`,
			{
				headers: { Origin: ORIGIN },
				data: { enabled: true, scan_on_push: false, interval_seconds: 86400 },
			},
		);
		expect(put.ok()).toBeTruthy();

		await page.goto(`/projects/${projectId}?tab=scans`, { waitUntil: "networkidle" });
		const control = page.getByTestId("scan-schedule-control");
		await expect(control).toBeVisible();
		const okNotice = control.locator(".notice[data-tone='ok']");

		// Save automation.
		let confirmMessage = acceptNextConfirm(page);
		await page.getByTestId("save-schedule-button").click();
		expect(await confirmMessage).toContain("Save this scan automation policy");
		await expect(okNotice).toContainText("Scan automation saved");

		// The schedule is enabled, so Disable recurring is offered.
		const disableButton = page.getByTestId("disable-schedule-button");
		await expect(disableButton).toBeVisible();
		confirmMessage = acceptNextConfirm(page);
		await disableButton.click();
		expect(await confirmMessage).toContain("Disable recurring scans");
		await expect(okNotice).toContainText("Recurring scans disabled");

		// Now Enable recurring is offered.
		const enableButton = page.getByTestId("enable-schedule-button");
		await expect(enableButton).toBeVisible();
		confirmMessage = acceptNextConfirm(page);
		await enableButton.click();
		expect(await confirmMessage).toContain("Enable recurring scans");
		await expect(okNotice).toContainText("Recurring scans enabled");
		await expect(page.getByTestId("save-schedule-button")).toBeEnabled();
	});
});
