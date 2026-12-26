import { expect, test, type Page } from "@playwright/test";

const EMAIL = process.env.E2E_EMAIL ?? "admin@parcelot.local";
const PASSWORD = process.env.E2E_PASSWORD ?? "parcelot-admin-password";

type ScanRow = { id: string; status: string; scan_type: string };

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

async function listScans(page: Page): Promise<ScanRow[]> {
	const res = await page.request.get("/api/v1/scan-requests?limit=50");
	if (!res.ok()) return [];
	const data = await res.json();
	return (data.scan_requests ?? []) as ScanRow[];
}

async function findScan(page: Page, filter: (s: ScanRow) => boolean): Promise<string | null> {
	const rows = await listScans(page);
	return rows.find(filter)?.id ?? null;
}

test.describe("scan detail story (T-14)", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`story renders ${theme} at ${width}px without errors or overflow`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const scanId = await findScan(
					page,
					(s) => s.status === "succeeded" && s.scan_type === "dependency-vulnerabilities",
				);
				if (!scanId) throw new Error("no succeeded dependency scan in the database");
				const errors = await attachErrorWatch(page);
				await page.goto(`/scans/${scanId}`, { waitUntil: "networkidle" });

				// The vertical story: read, could not read, found, changed.
				const story = page.getByRole("region", { name: "Scan story" });
				await expect(story).toBeVisible();
				await expect(story.locator("h3")).toHaveCount(4);
				await expect(story.locator("h3").nth(0)).toContainText(/^Read /);
				await expect(story.locator("h3").nth(1)).toContainText(
					/Nothing was skipped|Could not read/,
				);
				await expect(story.locator("h3").nth(2)).toContainText(/^Found /);
				await expect(story.locator("h3").nth(3)).toContainText(
					/previous scan|First persisted|comparison/i,
				);

				// The opening sentence carries live numbers, not a stat row.
				await expect(page.getByRole("heading", { level: 1 })).toContainText(/Found|Read|scan/i);
				await assertHealthy(page, `scan detail ${width} ${theme}`, errors);
			});
		}
	}

	test("evidence views, diff link and scan actions are preserved", async ({ page }) => {
		await login(page);
		await page.setViewportSize({ width: 1440, height: 900 });
		const scanId = await findScan(
			page,
			(s) => s.status === "succeeded" && s.scan_type === "dependency-vulnerabilities",
		);
		if (!scanId) throw new Error("no succeeded dependency scan in the database");
		const findingsRes = await page.request.get(`/api/v1/scan-requests/${scanId}/findings?limit=1`);
		const findingCount = findingsRes.ok()
			? ((await findingsRes.json()).evidence?.finding_count ?? 0)
			: 0;
		const errors = await attachErrorWatch(page);
		await page.goto(`/scans/${scanId}`, { waitUntil: "networkidle" });

		// Findings/packages/new/resolved views still work below the story.
		await expect(page.getByRole("heading", { name: "Evidence provenance" })).toBeVisible();
		const views = page.getByRole("group", { name: "Evidence view" });
		await expect(views.getByRole("button", { name: /^Findings/ })).toBeVisible();
		if (findingCount > 0) {
			await expect(page.getByTestId("findings")).toBeVisible();
		} else {
			await expect(page.getByText("No findings")).toBeVisible();
		}
		await views.getByRole("button", { name: /^Packages/ }).click();
		await expect(page.getByTestId("scan-packages")).toBeVisible();
		await views.getByRole("button", { name: /^Findings/ }).click();

		// New/resolved views appear exactly when a previous scan exists, and the
		// story links to that base scan.
		const diffRes = await page.request.get(`/api/v1/scan-requests/${scanId}/diff`);
		const diff = diffRes.ok() ? await diffRes.json() : null;
		if (diff?.base) {
			await expect(views.getByRole("button", { name: /^New/ })).toBeVisible();
			await expect(views.getByRole("button", { name: /^Resolved/ })).toBeVisible();
			const story = page.getByRole("region", { name: "Scan story" });
			const baseLink = story.getByRole("link", {
				name: new RegExp(diff.base.scan_request_id.slice(0, 8)),
			});
			await expect(baseLink).toBeVisible();
			await expect(baseLink).toHaveAttribute("href", `/scans/${diff.base.scan_request_id}`);
			await views.getByRole("button", { name: /^New/ }).click();
			if ((diff.added_total ?? 0) > 0) {
				await expect(page.getByTestId("findings")).toBeVisible();
			} else {
				await expect(page.getByText(/No findings are new/)).toBeVisible();
			}
		} else {
			await expect(views.getByRole("button", { name: /^New/ })).toHaveCount(0);
			await expect(page.getByRole("region", { name: "Scan story" })).toContainText(
				/First persisted scan/,
			);
		}

		// SBOM downloads stay for succeeded dependency scans; no cancel on a
		// terminal scan.
		await expect(page.getByRole("link", { name: /CycloneDX 1\.6/ })).toBeVisible();
		await expect(page.getByRole("link", { name: /SPDX 2\.3/ })).toBeVisible();
		await expect(page.getByRole("button", { name: "Cancel scan" })).toHaveCount(0);

		// Raw artifacts stay last on the page.
		const artifacts = page.getByRole("heading", { name: "Artifacts" });
		await expect(artifacts).toBeVisible();
		const storyBox = await page.getByTestId("scan-story").boundingBox();
		const artifactsBox = await artifacts.boundingBox();
		expect(storyBox && artifactsBox && storyBox.y < artifactsBox.y).toBeTruthy();
		await assertHealthy(page, "scan detail actions", errors);
	});

	test("incomplete coverage keeps its honest notice", async ({ page }) => {
		await login(page);
		const rows = await listScans(page);
		let incompleteId: string | null = null;
		for (const row of rows) {
			if (row.status !== "succeeded") continue;
			const res = await page.request.get(
				`/api/v1/scan-requests/${row.id}/${row.scan_type === "secret-detection" || row.scan_type === "misconfiguration-detection" ? "observations" : "findings"}?limit=1`,
			);
			if (!res.ok()) continue;
			const data = await res.json();
			if ((data.evidence?.incomplete_file_count ?? 0) > 0) {
				incompleteId = row.id;
				break;
			}
		}
		if (!incompleteId) throw new Error("no scan with unread files in the database");
		const errors = await attachErrorWatch(page);
		await page.goto(`/scans/${incompleteId}`, { waitUntil: "networkidle" });

		// The story marks the unread files and never presents the scan as clean.
		const story = page.getByRole("region", { name: "Scan story" });
		await expect(story.locator("h3").nth(1)).toContainText(/^Could not read /);
		await expect(story).toContainText("This scan is incomplete, not clean.");
		// The evidence panel keeps the same incomplete-coverage notice.
		await expect(page.getByText(/could not be read/)).toBeVisible();
		await assertHealthy(page, "incomplete scan detail", errors);
	});

	test("non-succeeded scans tell an honest story", async ({ page }) => {
		await login(page);
		const scanId = await findScan(page, (s) => s.status !== "succeeded");
		if (!scanId) throw new Error("no queued, running, failed or cancelled scan in the database");
		const errors = await attachErrorWatch(page);
		await page.goto(`/scans/${scanId}`, { waitUntil: "networkidle" });
		const story = page.getByRole("region", { name: "Scan story" });
		await expect(story).toBeVisible();
		await expect(story.locator("h3")).toHaveCount(4);
		// No evidence claims for scans that persist none.
		await expect(story).not.toContainText("Found nothing known");
		await assertHealthy(page, "non-succeeded scan detail", errors);
	});
});
