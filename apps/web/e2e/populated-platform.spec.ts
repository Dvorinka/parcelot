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

async function seedPopulatedData(page: Page) {
	const headers = { Origin: ORIGIN };

	// Seed verified live asset, observation, sensor, and correlated alert.
	const assetRes = await page.request.post("/api/v1/live/assets", {
		headers,
		data: { kind: "domain", value: "e2e.parcelot.internal" },
	});
	if (assetRes.ok()) {
		const { asset } = (await assetRes.json()) as { asset: { id: string } };
		await page.request.post(`/api/v1/live/assets/${asset.id}/verify`, {
			headers,
			data: { method: "dns_txt" },
		});
		await page.request.post(`/api/v1/live/assets/${asset.id}/check`, {
			headers,
			data: {
				check_kind: "dns",
				prev_dns: { A: "198.51.100.10" },
				dns: { A: "198.51.100.11" },
			},
		});
		const sensorRes = await page.request.post("/api/v1/live/sensors", {
			headers,
			data: { name: "e2e-passive-sensor" },
		});
		if (sensorRes.ok()) {
			const { token } = (await sensorRes.json()) as { token: string };
			await page.request.post("/api/v1/live/sensors/ingest", {
				headers: { Authorization: `Bearer ${token}` },
				data: { alerts: [{ title: "Passive DNS anomaly", severity: "HIGH" }] },
			});
		}
		await page.request.post("/api/v1/live/correlate", {
			headers,
			data: {
				asset_id: asset.id,
				kev_vuln_ids: ["CVE-2026-4242"],
				drift_count: 1,
				sensor_alerts: 1,
			},
		});
	}

	// Seed policy-as-code bundle and security case with comment.
	await page.request.post("/api/v1/policy-as-code/bundles", {
		headers,
		data: {
			name: "e2e-prod-gate",
			format: "yaml",
			raw: "schema: parcelot.policy.v1\nname: e2e-prod-gate\nfail_mode: fail_closed\nblock_reachable_kev: true\n",
		},
	});
	const caseRes = await page.request.post("/api/v1/cases", {
		headers,
		data: {
			title: "E2E OpenSSL review",
			description: "Populated security case record for layout and accessibility QA.",
			severity: "HIGH",
			sla_hours: 72,
			finding_refs: ["CVE-2026-4242"],
		},
	});
	if (caseRes.ok()) {
		const { case: sc } = (await caseRes.json()) as { case: { id: string } };
		await page.request.post(`/api/v1/cases/${sc.id}/comments`, {
			headers,
			data: { body: "Confirmed reproducible fixture." },
		});
	}

	// Seed AARTS policy, CBOM snapshot, quantum watch item, and compliance evidence pack.
	await page.request.put("/api/v1/aarts/policy", {
		headers,
		data: { profile: "ci", fail_mode: "fail_closed", require_pr_verification: true },
	});
	await page.request.post("/api/v1/pqc/cbom/scan", {
		headers,
		data: {
			target: "e2e-fixture",
			files: {
				"nginx.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
				"id_rsa.pub": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyKeyDataForE2EOnly e2e@host\n",
			},
		},
	});
	await page.request.post("/api/v1/pqc/watch", {
		headers,
		data: {
			standard_id: "E2E-INTERNAL-2028",
			title: "Internal PQC rollout milestone",
			authority: "SecEng",
			status: "tracking",
			effective_year: 2028,
		},
	});
	await page.request.post("/api/v1/reports/evidence-pack", {
		headers,
		data: { framework: "soc2" },
	});
}

async function checkLayoutAndAxe(page: Page, label: string) {
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - document.documentElement.clientWidth,
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
	const axe = await new AxeBuilder({ page })
		.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"])
		.analyze();
	const serious = axe.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
	const summary = serious.map((v) => `${v.id} (${v.impact}): ${v.help}`).join("; ");
	expect(serious, `${label} axe: ${summary}`).toEqual([]);
}

test.describe("populated platform QA across all major surfaces", () => {
	test.beforeAll(async ({ browser }) => {
		const ctx = await browser.newContext({ baseURL: ORIGIN });
		const page = await ctx.newPage();
		await login(page);
		await seedPopulatedData(page);
		await ctx.close();
	});

	for (const theme of ["ink", "paper"] as const) {
		for (const width of [1440, 390] as const) {
			test(`populated pages render cleanly with zero serious/critical axe (${theme} ${width}px)`, async ({
				page,
			}) => {
				await login(page);
				await page.addInitScript((t) => localStorage.setItem("parcelot-theme", t), theme);
				await page.setViewportSize({ width, height: width > 800 ? 900 : 844 });

				const routes = [
					"/",
					"/vulnerabilities",
					"/updates",
					"/security?tab=overview",
					"/security?tab=malware",
					"/security?tab=threats",
					"/security?tab=surface",
					"/security?tab=posture",
					"/security?tab=aibom",
					"/security?tab=live",
					"/security?tab=cases",
					"/security?tab=provenance",
					"/crypto",
					"/watchtower",
					"/settings",
				];
				for (const route of routes) {
					await page.goto(route, { waitUntil: "networkidle" });
					await expect(page.locator("main, .page").first()).toBeVisible();
					await checkLayoutAndAxe(page, `${theme} ${width}px ${route}`);
				}
			});
		}
	}
});
