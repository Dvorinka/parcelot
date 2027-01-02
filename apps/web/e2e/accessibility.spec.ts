import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";

const AUTHENTICATED_ROUTES = [
	"/",
	"/projects",
	"/vulnerabilities",
	"/intelligence",
	"/watchtower",
	"/dependencies",
	"/packages/risk",
	"/shield",
	"/security",
	"/crypto",
	"/scans",
	"/sbom",
	"/updates",
	"/agents",
	"/jobs",
	"/integrations",
	"/notifications",
	"/settings",
	"/settings?tab=public",
	"/settings?tab=ai",
	"/connect",
];

const PUBLIC_ROUTES = ["/welcome", "/docs"];

async function login(page: Page) {
	const res = await page.request.post("/api/v1/auth/login", {
		headers: { Origin: process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080" },
		data: { email: EMAIL, password: PASSWORD },
	});
	expect(res.ok(), `login ${res.status()}`).toBeTruthy();
}

async function axeScan(page: Page, label: string) {
	const results = await new AxeBuilder({ page })
		.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
		.analyze();

	const serious = results.violations.filter(
		(v) => v.impact === "serious" || v.impact === "critical",
	);
	const summary = results.violations
		.map((v) => `${v.id} (${v.impact}): ${v.nodes.length} nodes - ${v.help}`)
		.join("; ");

	expect(
		serious,
		`${label}: ${serious.length} serious/critical violations. All: ${summary || "none"}`,
	).toEqual([]);

	// Report all violations for visibility, even minor/moderate ones.
	if (results.violations.length > 0) {
		console.log(`[axe ${label}] ${results.violations.length} violations: ${summary}`);
	}
}

test.describe("axe accessibility: authenticated routes", () => {
	for (const width of [1440, 390] as const) {
		test(`zero serious/critical violations at ${width}px`, async ({ page }) => {
			await login(page);
			await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
			await page.addInitScript(() => localStorage.setItem("parcelot-theme", "ink"));

			for (const route of AUTHENTICATED_ROUTES) {
				await page.goto(route, { waitUntil: "networkidle" });
				await expect(page.locator("main, .page").first()).toBeVisible();
				await axeScan(page, `${route} @${width}`);
			}
		});
	}

	test("project and scan detail routes", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		const projects = await (await page.request.get("/api/v1/projects")).json();
		const projectId = projects.projects?.[0]?.id as string | undefined;
		if (!projectId) throw new Error("no projects in the seeded database");
		const scans = await (await page.request.get("/api/v1/scan-requests?limit=1")).json();
		const scanId = scans.scan_requests?.[0]?.id as string | undefined;
		if (!scanId) throw new Error("no scans in the seeded database");

		await page.goto(`/projects/${projectId}`, { waitUntil: "networkidle" });
		await expect(page.locator("main, .page").first()).toBeVisible();
		await axeScan(page, `project detail @1440`);

		await page.goto(`/scans/${scanId}`, { waitUntil: "networkidle" });
		await expect(page.locator("main, .page").first()).toBeVisible();
		await axeScan(page, `scan detail @1440`);
	});
});

test.describe("axe accessibility: public routes", () => {
	for (const width of [1440, 390] as const) {
		test(`zero serious/critical violations at ${width}px`, async ({ page }) => {
			await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
			await page.addInitScript(() => localStorage.setItem("parcelot-theme", "ink"));

			for (const route of PUBLIC_ROUTES) {
				await page.goto(route, { waitUntil: "networkidle" });
				await expect(page.locator("body")).toBeVisible();
				await axeScan(page, `${route} @${width}`);
			}
		});
	}
});

test.describe("keyboard: SlideDrawer focus trap and restore", () => {
	test("drawer traps focus, restores on close, has accessible name", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/vulnerabilities", { waitUntil: "networkidle" });

		// Open the finding drawer via keyboard.
		const trigger = page.locator("[data-testid^='inspect-pkg-']").first();
		await expect(trigger).toBeVisible();
		await trigger.focus();
		await page.keyboard.press("Enter");

		const dialog = page.getByRole("dialog");
		await expect(dialog).toBeVisible();

		// Dialog has an accessible name (aria-labelledby or aria-label).
		const name = await dialog.getAttribute("aria-labelledby");
		const label = await dialog.getAttribute("aria-label");
		expect(
			name || label,
			"SlideDrawer dialog must have aria-labelledby or aria-label",
		).toBeTruthy();

		// Focus moves into the dialog on open.
		const focusInDialog = await page.evaluate(() => {
			const dlg = document.querySelector('[role="dialog"]');
			return dlg?.contains(document.activeElement) ?? false;
		});
		expect(focusInDialog, "focus should move into the drawer on open").toBe(true);

		// Tab cycles within the dialog (focus trap).
		for (let i = 0; i < 15; i++) {
			await page.keyboard.press("Tab");
			const stillInside = await page.evaluate(() => {
				const dlg = document.querySelector('[role="dialog"]');
				return dlg?.contains(document.activeElement) ?? false;
			});
			expect(stillInside, `focus escaped dialog after ${i + 1} Tabs`).toBe(true);
		}

		// Shift+Tab also stays inside.
		for (let i = 0; i < 5; i++) {
			await page.keyboard.press("Shift+Tab");
			const stillInside = await page.evaluate(() => {
				const dlg = document.querySelector('[role="dialog"]');
				return dlg?.contains(document.activeElement) ?? false;
			});
			expect(stillInside, `focus escaped dialog after ${i + 1} Shift+Tabs`).toBe(true);
		}

		// Escape closes and restores focus to the trigger.
		await page.keyboard.press("Escape");
		await expect(dialog).toHaveCount(0);
		await expect(trigger).toBeFocused();
	});

	test("drawer close button restores focus to trigger", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/dependencies", { waitUntil: "networkidle" });

		const rows = page.getByTestId("dependency-package-row");
		await expect(rows.first()).toBeVisible();
		const trigger = rows.first().getByRole("button");
		await trigger.focus();
		await page.keyboard.press("Enter");

		const dialog = page.getByTestId("dependency-blast-radius-drawer");
		await expect(dialog).toBeVisible();

		await page.getByRole("button", { name: "Close panel" }).click();
		await expect(dialog).toHaveCount(0);
		await expect(trigger).toBeFocused();
	});
});

test.describe("keyboard: command palette focus trap and restore", () => {
	test("palette traps focus and restores on Escape", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		// Open via keyboard shortcut.
		await page.keyboard.press("Control+k");
		const dialog = page.getByRole("dialog", { name: "Command palette" });
		await expect(dialog).toBeVisible();

		// Focus is in the search input.
		await expect(page.getByLabel("Search routes, repositories, and actions")).toBeFocused();

		// Tab cycles within the dialog.
		for (let i = 0; i < 20; i++) {
			await page.keyboard.press("Tab");
			const stillInside = await page.evaluate(() => {
				const dlg = document.querySelector('[role="dialog"][aria-label="Command palette"]');
				return dlg?.contains(document.activeElement) ?? false;
			});
			expect(stillInside, `focus escaped palette after ${i + 1} Tabs`).toBe(true);
		}

		// Escape closes.
		await page.keyboard.press("Escape");
		await expect(dialog).toHaveCount(0);
	});

	test("palette opened by button restores focus to that button", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		const trigger = page.locator(".rail-search").first();
		await expect(trigger).toBeVisible();
		await trigger.focus();
		await page.keyboard.press("Enter");

		const dialog = page.getByRole("dialog", { name: "Command palette" });
		await expect(dialog).toBeVisible();
		await page.keyboard.press("Escape");
		await expect(dialog).toHaveCount(0);
		await expect(trigger).toBeFocused();
	});
});

test.describe("keyboard: visible focus indicators", () => {
	test("interactive elements have visible focus ring", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		// Tab to the first focusable element and check it has a visible outline.
		await page.keyboard.press("Tab");
		const focusStyle = await page.evaluate(() => {
			const el = document.activeElement;
			if (!el) return null;
			const cs = getComputedStyle(el);
			return {
				outlineWidth: cs.outlineWidth,
				outlineStyle: cs.outlineStyle,
				boxShadow: cs.boxShadow,
				tag: el.tagName,
			};
		});
		expect(focusStyle).not.toBeNull();
		const hasVisibleFocus =
			focusStyle &&
			((focusStyle.outlineStyle !== "none" && parseFloat(focusStyle.outlineWidth) > 0) ||
				(focusStyle.boxShadow && focusStyle.boxShadow !== "none"));
		expect(
			hasVisibleFocus,
			`focused ${focusStyle?.tag} has no visible focus indicator: ${JSON.stringify(focusStyle)}`,
		).toBe(true);
	});

	test("skip link is visible on focus", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		await page.keyboard.press("Tab");
		const skipLink = page.locator(".skip-link");
		await expect(skipLink).toBeFocused();
		const visible = await skipLink.evaluate((el) => {
			const cs = getComputedStyle(el);
			const rect = el.getBoundingClientRect();
			return (
				cs.visibility !== "hidden" &&
				cs.display !== "none" &&
				rect.width > 0 &&
				rect.height > 0 &&
				rect.top >= 0
			);
		});
		expect(visible, "skip link should be visible when focused").toBe(true);
	});
});

test.describe("keyboard: full navigation without mouse", () => {
	test("can navigate sidebar links with keyboard only", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/", { waitUntil: "networkidle" });

		// Tab to the Projects nav link and activate it.
		const projectsLink = page.getByRole("link", { name: "Projects" }).first();
		await projectsLink.focus();
		await page.keyboard.press("Enter");
		await expect(page).toHaveURL(/\/projects$/);
		await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
	});

	test("login form is fully keyboard operable", async ({ page }) => {
		await page.context().clearCookies();
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto("/login", { waitUntil: "networkidle" });

		// Focus and fill each field via keyboard.
		const email = page.getByLabel("Email");
		await email.focus();
		await page.keyboard.type(EMAIL);
		await expect(email).toHaveValue(EMAIL);

		const password = page.getByLabel("Password");
		await password.focus();
		await page.keyboard.type(PASSWORD);
		await expect(password).toHaveValue(PASSWORD);

		// Submit via keyboard.
		const submit = page.getByRole("button", { name: "Sign in" });
		await submit.focus();
		await page.keyboard.press("Enter");
		await page.waitForURL((url) => url.pathname === "/", { timeout: 10000 });
	});
});
