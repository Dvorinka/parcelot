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

async function seedRiskSurface(
	page: Page,
): Promise<{ purl: string; name: string; version: string }> {
	const packagesRes = await page.request.get("/api/v1/dependency-packages?limit=100&sort=projects");
	expect(packagesRes.ok(), `dependency packages ${packagesRes.status()}`).toBeTruthy();
	const packagesData = (await packagesRes.json()) as {
		packages?: {
			name: string;
			ecosystem: string;
			versions?: { package?: { purl?: string; version?: string } }[];
		}[];
	};
	const group = (packagesData.packages ?? []).find(
		(item) => item.versions && item.versions.some((version) => version.package?.purl),
	);
	if (!group) throw new Error("no dependency packages available for risk surface fixture");
	const version = group.versions?.find((entry) => entry.package?.purl);
	const purl = version?.package?.purl ?? "";
	const pkgVersion = version?.package?.version ?? "";
	expect(purl).toContain("pkg:");

	const signals = [
		{
			signal_id: "pkg.malware.feed",
			signal_version: "1.0.0",
			subject_type: "package",
			subject_key: purl,
			severity: "critical",
			confidence: "confirmed",
			title: "Malicious package feed match",
			explanation: "Recorded malicious package entry in the fixture feed.",
			license: "CC-BY-4.0",
			evidence: [
				{
					evidence_type: "advisory",
					evidence_ref: "MAL-2026-0001",
					description: "Fixture malicious package feed entry",
				},
			],
		},
		{
			signal_id: "pkg.install-script.present",
			signal_version: "1.0.0",
			subject_type: "package",
			subject_key: purl,
			severity: "high",
			confidence: "high",
			title: "Install script present",
			explanation: "Package declares a lifecycle hook that runs before installation.",
			license: "CC-BY-4.0",
			evidence: [
				{
					evidence_type: "package",
					evidence_ref: purl,
					description: "Lifecycle metadata from the recorded package",
				},
			],
		},
	];
	for (const signal of signals) {
		const res = await page.request.post("/api/v1/risk-signals", {
			headers: { Origin: ORIGIN },
			data: signal,
		});
		expect(res.ok(), `POST risk-signal ${signal.signal_id}: ${res.status()}`).toBeTruthy();
	}

	const events = [
		{
			manager: "npm",
			ecosystem: "npm",
			package_name: group.name,
			package_version: pkgVersion,
			purl,
			decision: "block",
			reason: "fixture malicious entry MAL-2026-0001",
			signals: ["pkg.malware.feed"],
			source: "local-feed",
			offline: false,
			fail_open: false,
			override: false,
		},
		{
			manager: "npm",
			ecosystem: "npm",
			package_name: group.name,
			package_version: pkgVersion,
			purl,
			decision: "warn",
			reason: "install script present",
			signals: ["pkg.install-script.present"],
			source: "api",
			offline: false,
			fail_open: false,
			override: false,
		},
		{
			manager: "npm",
			ecosystem: "npm",
			package_name: group.name,
			package_version: pkgVersion,
			purl,
			decision: "allow",
			reason: "audited override",
			signals: [],
			source: "policy",
			offline: false,
			fail_open: false,
			override: true,
		},
	];
	for (const event of events) {
		const res = await page.request.post("/api/v1/shield/events", {
			headers: { Origin: ORIGIN },
			data: event,
		});
		expect(res.status(), `POST shield event ${event.decision}`).toBe(201);
	}
	return { purl, name: group.name, version: pkgVersion };
}

async function assertHealthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

test.describe("P22-07 risk surface UI", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px: package risk, risky board lens and shield events`, async ({
				page,
			}) => {
				await login(page);
				const fixture = await seedRiskSurface(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors: string[] = [];
				page.on("pageerror", (err) => errors.push(err.message));

				// Package risk page carries identity, signals, versions, repositories and registry coverage.
				await page.goto(`/packages/risk?subject_key=${encodeURIComponent(fixture.purl)}`, {
					waitUntil: "networkidle",
				});
				await expect(page.locator("main").first()).toBeVisible();
				await expect(page.locator("h1")).toContainText("recorded");
				await expect(page.getByTestId("risk-signal-pkg.malware.feed")).toBeVisible();
				await expect(page.getByTestId("package-risk-versions")).toBeVisible();
				await expect(page.getByTestId("package-risk-registry")).toBeVisible();
				await expect(page.getByText("MAL-2026-0001").first()).toBeVisible();
				await assertHealthy(page, `package risk ${width} ${theme}`, errors);

				// Risky-packages board lens loads active signals and links to the risk page.
				await page.goto("/", { waitUntil: "networkidle" });
				const riskyLens = page.getByRole("button", { name: "Risky packages" });
				await expect(riskyLens).toBeVisible();
				await riskyLens.click();
				await expect(page.locator("h1")).toContainText(/active risk signals/i);
				const spotlight = page.getByLabel("Spotlight risky packages");
				await spotlight.fill(fixture.name);
				const riskCell = page.locator(".bd-cell", { hasText: fixture.name }).first();
				await expect(riskCell).toBeVisible();
				await riskCell.click();
				await expect(page.getByRole("link", { name: "Open risk page" })).toBeVisible();
				await expect(page.getByText("Malicious package feed match").first()).toBeVisible();
				await assertHealthy(page, `risky board ${width} ${theme}`, errors);
				await page.getByRole("button", { name: "Severity" }).click();
				await expect(page.getByLabel("Spotlight packages on board")).toBeVisible();

				// Shield events page lists decisions, filters, and links to the package risk page.
				await page.goto(`/shield?subject=${encodeURIComponent(fixture.purl)}`, {
					waitUntil: "networkidle",
				});
				await expect(page.locator("h1")).toContainText("install decision");
				const table = page.getByTestId("shield-events-table");
				await expect(table).toBeVisible();
				const row = table.locator("tr", { hasText: fixture.name }).first();
				await expect(row).toBeVisible();
				await expect(table.getByText("Blocked").first()).toBeVisible();
				await expect(
					table.getByText("fixture malicious entry MAL-2026-0001").first(),
				).toBeVisible();
				await page.getByRole("button", { name: /^Blocked/ }).click();
				await expect(page.getByTestId("shield-events-table")).toBeVisible();
				await assertHealthy(page, `shield events ${width} ${theme}`, errors);
			});
		}
	}
});
