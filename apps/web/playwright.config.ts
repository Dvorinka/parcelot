import { defineConfig } from "@playwright/test";

const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:18080";
const chrome = process.env.PLAYWRIGHT_CHROME;

export default defineConfig({
	testDir: "./e2e",
	timeout: 120_000,
	expect: { timeout: 15_000 },
	fullyParallel: false,
	workers: 1,
	reporter: process.env.CI ? "github" : "list",
	use: {
		baseURL,
		trace: "retain-on-failure",
		locale: "en-US",
		timezoneId: "UTC",
		reducedMotion: "reduce",
		...(chrome ? { launchOptions: { executablePath: chrome } } : {}),
	},
});
