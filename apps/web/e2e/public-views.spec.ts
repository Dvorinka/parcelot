import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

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

async function axeClean(page: Page, label: string) {
	const results = await new AxeBuilder({ page })
		.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
		.analyze();
	const serious = results.violations.filter(
		(v) => v.impact === "serious" || v.impact === "critical",
	);
	expect(
		serious,
		`${label}: ${serious.map((v) => `${v.id} (${v.impact}) ${v.help}`).join("; ")}`,
	).toEqual([]);
}

async function assertHealthy(page: Page, label: string, errors: string[]) {
	await expect(page.getByText("Something went wrong on this page")).toHaveCount(0);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - window.innerWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	expect(errors, `${label} page errors`).toEqual([]);
}

test.describe("public policy gate views", () => {
	test("admin creates a public view, unauthenticated pages render at 1440/390 ink/paper, disable revokes", async ({
		page,
		browser,
	}) => {
		await login(page);
		const projectsRes = await page.request.get("/api/v1/projects");
		expect(projectsRes.ok()).toBeTruthy();
		const projects = await projectsRes.json();
		const projectRows = (projects.projects ?? []) as {
			id: string;
			repo_full_name?: string;
		}[];
		if (projectRows.length === 0) throw new Error("no projects in seeded database");
		let project: { id: string; repo_full_name?: string } | undefined;
		let evaluation: { id: string; verdict: string } | undefined;
		for (const candidate of projectRows) {
			const evalsRes = await page.request.get(
				`/api/v1/projects/${candidate.id}/policy/evaluations?limit=5`,
			);
			if (!evalsRes.ok()) continue;
			const evals = await evalsRes.json();
			const first = evals.evaluations?.[0] as { id: string; verdict: string } | undefined;
			if (first?.id) {
				project = candidate;
				evaluation = first;
				break;
			}
		}
		if (!project || !evaluation?.id) {
			throw new Error("no policy evaluations in seeded database");
		}

		const createRes = await page.request.post("/api/v1/public-views", {
			headers: { Origin: ORIGIN },
			data: {
				scope: "project",
				project_id: project.id,
				enabled: true,
				title: "Acme release gates",
				subtitle: "Shared policy gate results for the release team.",
				sections: ["verdict", "pull_request", "evidence", "repository", "history"],
			},
		});
		expect(createRes.ok(), `create public view ${createRes.status()}`).toBeTruthy();
		const created = (await createRes.json()).view as {
			id: string;
			public_id: string;
		};
		try {
			for (const theme of ["ink", "paper"] as const) {
				for (const width of [1440, 390] as const) {
					const context = await browser.newContext({
						viewport: { width, height: width > 800 ? 900 : 844 },
					});
					await context.addInitScript((t) => {
						localStorage.setItem("parcelot-theme", t);
					}, theme);
					const publicPage = await context.newPage();
					const errors: string[] = [];
					publicPage.on("pageerror", (err) => errors.push(err.message));

					await publicPage.goto(`/public/${created.public_id}`, { waitUntil: "networkidle" });
					await expect(
						publicPage.getByRole("heading", { level: 1, name: "Acme release gates" }),
					).toBeVisible();
					await expect(publicPage.getByTestId("public-view-page")).toBeVisible();
					await expect(publicPage.getByText(project.repo_full_name ?? "").first()).toBeVisible();
					await assertHealthy(publicPage, `public view ${theme} ${width}`, errors);
					await axeClean(publicPage, `public view ${theme} ${width}`);

					await publicPage.goto(`/gates/${evaluation.id}`, { waitUntil: "networkidle" });
					await expect(publicPage.getByTestId("public-gate-page")).toBeVisible();
					await expect(
						publicPage.getByRole("heading", {
							level: 1,
							name: /Policy gate (passed|warned|failed)\./,
						}),
					).toBeVisible();
					await expect(publicPage.getByRole("heading", { name: "Pull request" })).toBeVisible();
					await expect(
						publicPage.getByRole("link", { name: "All shared gates", exact: true }),
					).toBeVisible();
					await assertHealthy(publicPage, `public gate ${theme} ${width}`, errors);
					await axeClean(publicPage, `public gate ${theme} ${width}`);
					await context.close();
				}
			}

			const disableRes = await page.request.put(`/api/v1/public-views/${created.id}`, {
				headers: { Origin: ORIGIN },
				data: { enabled: false },
			});
			expect(disableRes.ok()).toBeTruthy();
			const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
			const publicPage = await context.newPage();
			await publicPage.goto(`/gates/${evaluation.id}`, { waitUntil: "networkidle" });
			await expect(publicPage.getByTestId("gate-not-public")).toBeVisible();
			await expect(
				publicPage.getByRole("link", { name: "Sign in to view this gate" }),
			).toBeVisible();
			await context.close();
		} finally {
			await page.request.delete(`/api/v1/public-views/${created.id}`, {
				headers: { Origin: ORIGIN },
			});
		}
	});

	test("settings public views panel customizes and copies share link", async ({ page }) => {
		await login(page);
		const projectsRes = await page.request.get("/api/v1/projects");
		const projects = await projectsRes.json();
		const project = projects.projects?.[0] as { id: string } | undefined;
		if (!project?.id) throw new Error("no projects in seeded database");
		const createRes = await page.request.post("/api/v1/public-views", {
			headers: { Origin: ORIGIN },
			data: {
				scope: "project",
				project_id: project.id,
				enabled: false,
				title: "Panel share",
			},
		});
		expect(createRes.ok()).toBeTruthy();
		const view = (await createRes.json()).view as { id: string };
		try {
			await page.setViewportSize({ width: 1440, height: 900 });
			await page.goto("/settings?tab=public", { waitUntil: "networkidle" });
			await expect(page.getByTestId("public-views-panel")).toBeVisible();
			const card = page.getByTestId(`public-view-card-${view.id}`);
			await expect(card).toBeVisible();
			const titleInput = card.getByLabel(/^Title for/);
			await titleInput.fill("Panel share updated");
			await card.getByRole("button", { name: "Save changes" }).click();
			await expect(card.getByText("Saved.")).toBeVisible();
			const listRes = await page.request.get("/api/v1/public-views");
			const list = await listRes.json();
			const saved = list.views.find((v: { id: string }) => v.id === view.id);
			expect(saved.title).toBe("Panel share updated");
			await expect(card.getByRole("button", { name: "Copy link" })).toBeVisible();
			await page.setViewportSize({ width: 390, height: 844 });
			await assertHealthy(page, "settings public views 390", []);
		} finally {
			await page.request.delete(`/api/v1/public-views/${view.id}`, {
				headers: { Origin: ORIGIN },
			});
		}
	});
});
