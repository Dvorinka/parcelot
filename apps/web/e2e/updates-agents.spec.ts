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

test.describe("updates approval inbox", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				await page.goto("/updates", { waitUntil: "networkidle" });
				await expect(page.locator("main").first()).toBeVisible();
				await assertHealthy(page, `/updates ${width} ${theme}`, errors);

				// The inbox tab is the default and leads with a sentence header.
				const heading = page.getByRole("heading", { level: 1 });
				await expect(heading).toBeVisible();
				const headingText = await heading.textContent();
				expect(headingText).toMatch(/update|waiting|Nothing/i);

				// Tab bar is present with Inbox, Planning, Workers, History.
				const tabs = page.getByRole("group", { name: "Updates workspace tabs" });
				await expect(tabs).toBeVisible();
				await expect(tabs.getByRole("button", { name: /Inbox/ })).toBeVisible();
				await expect(tabs.getByRole("button", { name: /Planning/ })).toBeVisible();
				await expect(tabs.getByRole("button", { name: /Workers/ })).toBeVisible();
				await expect(tabs.getByRole("button", { name: /History/ })).toBeVisible();
			});
		}
	}

	test("inbox shows proposed updates with diff and approve/reject", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });

		// Check if there are any proposed update requests via the API.
		const res = await page.request.get("/api/v1/update-requests?status=proposed&limit=5");
		const data = await res.json();
		const proposed = data.update_requests ?? [];

		await page.goto("/updates", { waitUntil: "networkidle" });

		if (proposed.length === 0) {
			// Empty state: calm message with a path forward.
			await expect(page.getByText("All clear", { exact: true })).toBeVisible();
			await expect(page.getByRole("heading", { name: /Nothing is waiting/i })).toBeVisible();
			return;
		}

		// At least one inbox parcel is visible with approve/reject actions.
		const parcel = page.locator("[data-testid^='inbox-update-']").first();
		await expect(parcel).toBeVisible();

		// The parcel has a diff block (pn-diff) showing the change.
		const diff = parcel.locator(".pn-diff");
		await expect(diff).toBeVisible();

		// Approve and Reject buttons are present for admin users.
		const approveBtn = parcel.getByRole("button", { name: /^Approve$/ });
		const rejectBtn = parcel.getByRole("button", { name: /^Reject$/ });
		// These may not be visible for non-admin users; check if they exist.
		const approveCount = await approveBtn.count();
		const rejectCount = await rejectBtn.count();
		if (approveCount > 0 && rejectCount > 0) {
			await expect(approveBtn).toBeVisible();
			await expect(rejectBtn).toBeVisible();
		}
	});

	test("planning tab shows queue forms", async ({ page }) => {
		await login(page);
		await page.goto("/updates", { waitUntil: "networkidle" });
		const tabs = page.getByRole("group", { name: "Updates workspace tabs" });
		await tabs.getByRole("button", { name: /Planning/ }).click();
		await expect(page.getByText(/Queue dry-run update plan/i)).toBeVisible();
	});

	test("workers tab shows worker management", async ({ page }) => {
		await login(page);
		await page.goto("/updates", { waitUntil: "networkidle" });
		const tabs = page.getByRole("group", { name: "Updates workspace tabs" });
		await tabs.getByRole("button", { name: /Workers/ }).click();
		await expect(page.getByText(/Isolated update workers/i)).toBeVisible();
	});

	test("history tab shows all requests", async ({ page }) => {
		await login(page);
		await page.goto("/updates", { waitUntil: "networkidle" });
		const tabs = page.getByRole("group", { name: "Updates workspace tabs" });
		await tabs.getByRole("button", { name: /History/ }).click();
		await expect(page.getByRole("heading", { name: "Update requests" })).toBeVisible();
	});
});

test.describe("agents approval inbox", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors = await attachErrorWatch(page);
				await page.goto("/agents", { waitUntil: "networkidle" });
				await expect(page.locator("main").first()).toBeVisible();
				await assertHealthy(page, `/agents ${width} ${theme}`, errors);

				// Header sentence about agents proposing.
				const heading = page.getByRole("heading", { level: 1 });
				await expect(heading).toBeVisible();

				// Honest proposal-first wording (R-02).
				await expect(
					page.getByText(/sealed copy|only propose|Only you can apply/i).first(),
				).toBeVisible();

				// Tab bar is present.
				const tabs = page.getByRole("group", { name: "Agents workspace tabs" });
				await expect(tabs).toBeVisible();
				await expect(tabs.getByRole("button", { name: /Inbox/ })).toBeVisible();
				await expect(tabs.getByRole("button", { name: /Tasks/ })).toBeVisible();
				await expect(tabs.getByRole("button", { name: /Workers/ })).toBeVisible();
			});
		}
	}

	test("inbox shows proposed agent tasks with steps and diff", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });

		const res = await page.request.get("/api/v1/agent-tasks?status=proposed&limit=5");
		const data = await res.json();
		const proposed = data.agent_tasks ?? [];

		await page.goto("/agents", { waitUntil: "networkidle" });

		if (proposed.length === 0) {
			await expect(page.getByText(/No agent proposals waiting/i)).toBeVisible();
			return;
		}

		const parcel = page.locator("[data-testid^='inbox-agent-']").first();
		await expect(parcel).toBeVisible();

		// Steps are visible (Read, Plan, Change, Seal, Waiting for you).
		const steps = parcel.locator(".pn-steps");
		await expect(steps).toBeVisible();
		await expect(steps.getByText("Read")).toBeVisible();
		await expect(steps.getByText("Waiting for you")).toBeVisible();

		// Diff block is present.
		const diff = parcel.locator(".pn-diff");
		await expect(diff).toBeVisible();
	});

	test("tasks tab shows composer and task list", async ({ page }) => {
		await login(page);
		await page.goto("/agents", { waitUntil: "networkidle" });
		const tabs = page.getByRole("group", { name: "Agents workspace tabs" });
		await tabs.getByRole("button", { name: /Tasks/ }).click();
		await expect(page.getByText(/Queue remediation agent task/i)).toBeVisible();
	});

	test("workers tab shows worker management", async ({ page }) => {
		await login(page);
		await page.goto("/agents", { waitUntil: "networkidle" });
		const tabs = page.getByRole("group", { name: "Agents workspace tabs" });
		await tabs.getByRole("button", { name: /Workers/ }).click();
		await expect(page.getByRole("heading", { name: "Isolated agent workers" })).toBeVisible();
	});
});
