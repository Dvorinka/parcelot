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

function confidenceFacts(withOtherEvidence: boolean) {
	const releasedAt = new Date(Date.now() - 730 * 86_400_000).toISOString();
	return {
		ecosystem: "npm",
		package_name: "express",
		from_version: "4.18.0",
		to_version: "4.21.0",
		semver_distance: {
			update_type: "minor",
			from_version: "4.18.0",
			to_version: "4.21.0",
			from_major: 4,
			from_minor: 18,
			from_patch: 0,
			to_major: 4,
			to_minor: 21,
			to_patch: 0,
			majors_behind: 0,
			minors_behind: 3,
			patches_behind: 0,
			parseable: true,
		},
		release_age: withOtherEvidence
			? {
					ecosystem: "npm",
					package_name: "express",
					version: "4.21.0",
					released_at: releasedAt,
					source: "registry.npmjs.org",
				}
			: null,
		other_repositories: withOtherEvidence
			? [
					{
						project_id: "33333333-3333-4333-8333-333333333333",
						repo_full_name: "octo/other-repo",
						status: "merged",
						pr_url: "https://github.com/octo/other-repo/pull/7",
						recorded_at: "2025-02-01T10:00:00Z",
						source: "github_automation_items",
					},
				]
			: [],
	};
}

async function assertHealthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

test.describe("upgrade confidence facts", () => {
	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`${theme} at ${width}px renders facts on board and updates inbox`, async ({ page }) => {
				await login(page);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });
				await page.addInitScript((t) => localStorage.setItem("parcelot-theme", t), theme);
				const errors: string[] = [];
				page.on("pageerror", (err) => errors.push(err.message));

				// Board inspector: mock the facts endpoint so the test is deterministic
				// and verify explicit unknown release/merge wording.
				await page.route(/\/api\/v1\/upgrade-confidence\?/, (route) =>
					route.fulfill({
						status: 200,
						contentType: "application/json",
						body: JSON.stringify({ facts: confidenceFacts(false) }),
					}),
				);
				await page.goto("/", { waitUntil: "networkidle" });
				const next = page.locator(".bd-cell[data-next]").first();
				await expect(next).toBeVisible();
				await next.click();
				const boardFacts = page.getByTestId("confidence-facts");
				await expect(boardFacts).toBeVisible();
				await expect(boardFacts).toContainText("Minor bump (3 minors)");
				await expect(boardFacts).toContainText("Release age unknown");
				await expect(boardFacts).toContainText("No merged PR recorded elsewhere");
				await assertHealthy(page, `/ board facts ${theme} ${width}`, errors);

				// Updates inbox: return one proposed candidate and merged-elsewhere
				// evidence, then verify the candidate facts render with release age.
				await page.unroute(/\/api\/v1\/upgrade-confidence\?/);
				await page.route(/\/api\/v1\/update-requests(\?|$)/, (route) =>
					route.fulfill({
						status: 200,
						contentType: "application/json",
						body: JSON.stringify({
							update_requests: [
								{
									id: "11111111-1111-4111-8111-111111111111",
									org_id: "44444444-4444-4444-8444-444444444444",
									project_id: "22222222-2222-4222-8222-222222222222",
									status: "proposed",
									phase: "plan",
									commit_sha: "a".repeat(40),
									engine: { name: "renovate", version: "39.0.0", policy_sha256: "b".repeat(64) },
									policy: {},
									isolation: {},
									input_digest: "c".repeat(64),
									idempotency_key: "e2e-confidence-facts",
									plan_digest: "d".repeat(64),
									plan_payload: {
										schema: "parcelot.update.plan.v1",
										candidates: [
											{
												package_name: "express",
												ecosystem: "npm",
												from_version: "4.18.0",
												to_version: "4.21.0",
												update_type: "minor",
												branch: "renovate/express",
												source_path: "package.json",
											},
										],
									},
									plan_diff: '-  "express": "4.18.0"\n+  "express": "4.21.0"',
									approved_plan_digest: "",
									approved_by: null,
									approved_at: null,
									decision_note: "",
									pr_number: null,
									pr_url: "",
									pr_branch: "",
									pr_head_sha: "",
									cancellation_reason: "",
									grouping: "none",
									update_schedule_id: null,
									target_paths: [],
									incremental: false,
									portfolio_campaign_id: null,
									requested_by: null,
									engine_name: "renovate",
									target_patches: [],
									created_at: "2026-01-01T00:00:00Z",
									updated_at: "2026-01-01T00:00:00Z",
								},
							],
						}),
					}),
				);
				await page.route(/\/api\/v1\/upgrade-confidence\?/, (route) =>
					route.fulfill({
						status: 200,
						contentType: "application/json",
						body: JSON.stringify({ facts: confidenceFacts(true) }),
					}),
				);
				await page.goto("/updates", { waitUntil: "networkidle" });
				const inboxFacts = page.getByTestId(/^inbox-update-facts-/);
				await expect(inboxFacts).toBeVisible();
				await expect(inboxFacts).toContainText("Minor bump (3 minors)");
				await expect(inboxFacts).toContainText("released 2 years ago");
				await expect(inboxFacts).toContainText("Merged in octo/other-repo");
				await assertHealthy(page, `/updates facts ${theme} ${width}`, errors);
			});
		}
	}
});
