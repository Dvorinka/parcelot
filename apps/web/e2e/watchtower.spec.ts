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

const NOW = "2026-12-31T12:00:00Z";
const WATCHTOWER_FIXTURE = {
	generated_at: NOW,
	window_start: "2026-12-01T12:00:00Z",
	window_end: NOW,
	window_days: 30,
	summary: {
		relevant_changes: 3,
		advisory_changes: 1,
		kev_changes: 1,
		epss_changes: 0,
		matched_news: 1,
		unverified_news: 1,
		affected_projects: 1,
	},
	digests: [
		{
			date: "2026-12-31",
			headline: "3 changes on 2026-12-31",
			summary: "1 advisory delta, 1 kev move, 1 matched news, 1 unverified news",
			counts: { advisory_delta: 1, kev_move: 1, matched_news: 1, unverified_news: 1 },
		},
	],
	timeline: [
		{
			id: "delta-1",
			kind: "kev_move",
			occurred_at: "2026-12-31T11:00:00Z",
			title: "KEV exploitation change: Fixture package",
			summary: "Known exploitation changed for CVE-2026-54321",
			source_key: "cisa-kev",
			external_id: "CVE-2026-54321",
			identifiers: ["CVE-2026-54321"],
			projects: [{ id: "00000000-0000-0000-0000-000000000001", name: "acme/watch" }],
			confidence: "confirmed",
			match_basis: "exact_identifier",
			event_type: "kev.changed",
			evidence_url: "https://www.cve.org/CVERecord?id=CVE-2026-54321",
		},
		{
			id: "news-1",
			kind: "matched_news",
			occurred_at: "2026-12-31T10:00:00Z",
			title: "Patch for CVE-2026-54321 released",
			summary: "News headline contains explicit identifier CVE-2026-54321 matched to acme/watch",
			source_key: "news-watchfixture",
			external_id: "NEWS-1",
			identifiers: ["CVE-2026-54321"],
			projects: [{ id: "00000000-0000-0000-0000-000000000001", name: "acme/watch" }],
			confidence: "medium",
			match_basis: "headline_identifier",
			evidence_url: "https://news.example/story-1",
		},
		{
			id: "news-2",
			kind: "unverified_news",
			occurred_at: "2026-12-31T09:00:00Z",
			title: "Opinion: supply chain trends",
			summary:
				"No explicit CVE/GHSA identifier in this news item; shown unverified and never auto-linked to findings.",
			source_key: "news-watchfixture",
			external_id: "NEWS-2",
			identifiers: [],
			projects: [],
			confidence: "unverified",
			match_basis: "unlinked",
			evidence_url: "https://news.example/story-2",
		},
	],
};

async function assertHealthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

test.describe("P23-03 Watchtower timeline", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px renders timeline, digests and unverified label`, async ({
				page,
			}) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => {
					localStorage.setItem("parcelot-theme", t);
				}, theme);
				const errors: string[] = [];
				page.on("pageerror", (err) => errors.push(err.message));
				await page.route("**/api/v1/watchtower*", async (route) => {
					await route.fulfill({
						status: 200,
						contentType: "application/json",
						body: JSON.stringify(WATCHTOWER_FIXTURE),
					});
				});
				await page.goto("/watchtower", { waitUntil: "networkidle" });
				await expect(page.locator("h1")).toContainText("relevant changes");
				await expect(page.getByText("Digests")).toBeVisible();
				await expect(page.getByTestId("watchtower-entry-kev_move")).toBeVisible();
				await expect(page.getByTestId("watchtower-entry-matched_news")).toBeVisible();
				const unverified = page.getByTestId("watchtower-entry-unverified_news");
				await expect(unverified).toBeVisible();
				await expect(unverified.getByText("Unverified", { exact: true })).toBeVisible();
				await expect(unverified.getByText("basis: unlinked")).toBeVisible();
				await expect(page.getByRole("link", { name: "acme/watch" }).first()).toBeVisible();
				await assertHealthy(page, `watchtower ${width} ${theme}`, errors);
			});
		}
	}
});
