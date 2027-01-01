// Exercise the built API, CLI and stdio MCP against a disposable Compose database.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium, expect } from "@playwright/test";

const root = resolve(import.meta.dirname, "../../..");
const db = "parcelot_settings_" + randomUUID().replaceAll("-", "");
const pg = (cmd) =>
	execFileSync("docker", ["exec", "parcelot-postgres", cmd, "-U", "parcelot", db]);
const portProbe = createServer().listen(0, "127.0.0.1");
await once(portProbe, "listening");
const addr = "127.0.0.1:" + portProbe.address().port;
await new Promise((done) => portProbe.close(done));
const url = "http://" + addr;
const dir = mkdtempSync(join(tmpdir(), "parcelot-settings-"));
const envFile = join(dir, "api.env");
const password = randomUUID();
const secret = randomUUID();
const logs = [];
const env = { HOME: dir };
let api;
function checkRedaction(text) {
	assert(!text.includes(secret), "Setting secret disclosed in response or logs");
	assert(!text.includes("postgres://parcelot:"), "Database credentials disclosed");
	return text;
}
async function start() {
	api = spawn(join(root, "bin/parcelot-api"), [], {
		cwd: dir,
		env: {
			HOME: dir,
			PARCELOT_ENV: "development",
			PARCELOT_HTTP_ADDR: addr,
			PARCELOT_DATABASE_URL:
				"postgres://parcelot:parcelot@127.0.0.1:15432/" + db + "?sslmode=disable",
			PARCELOT_BOOTSTRAP_PASSWORD: password,
			PARCELOT_WEB_DIR: join(root, "apps/web/dist"),
			PARCELOT_ENV_FILE: envFile,
			PARCELOT_WORKERS_ENV_FILE: join(dir, "workers.env"),
		},
	});
	for (const stream of [api.stdout, api.stderr]) stream.on("data", (chunk) => logs.push(chunk));
	for (let i = 0; i < 150 && api.exitCode === null; i++) {
		if ((await fetch(url + "/readyz").catch(() => null))?.ok) return;
		await delay(200);
	}
	throw new Error("Temporary API did not become ready");
}
async function stop() {
	if (api && api.exitCode === null && !api.signalCode) {
		const stopped = once(api, "close");
		api.kill();
		await stopped;
	}
}
function cli(...args) {
	const out = execFileSync(join(root, "bin/parcelot"), ["settings", ...args, "--json"], {
		env,
		cwd: dir,
		encoding: "utf8",
		timeout: 15000,
	});
	return JSON.parse(checkRedaction(out));
}
function mcp(name, args) {
	const input =
		[
			{
				id: 1,
				method: "initialize",
				params: {
					protocolVersion: "2025-03-26",
					capabilities: {},
					clientInfo: { name: "settings-proof", version: "1" },
				},
			},
			{ method: "notifications/initialized" },
			{ id: 2, method: "tools/call", params: { name, arguments: args } },
		]
			.map((msg) => JSON.stringify({ jsonrpc: "2.0", ...msg }))
			.join("\n") + "\n";
	const out = execFileSync(join(root, "bin/parcelot-mcp"), [], {
		env,
		cwd: dir,
		input,
		encoding: "utf8",
		timeout: 15000,
	});
	const reply = checkRedaction(out)
		.trim()
		.split("\n")
		.map((line) => JSON.parse(line))
		.find((msg) => msg.id === 2);
	assert(!reply.error && !reply.result.isError, "MCP action failed: " + args.action);
	return reply.result.structuredContent;
}
let browser;
let created = false;
try {
	pg("createdb");
	created = true;
	await start();
	browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROME });
	const page = await browser.newPage({ baseURL: url });
	const post = (path, data) =>
		page.request.post("/api/v1/auth/" + path, {
			headers: { Origin: url },
			data,
			failOnStatusCode: true,
		});
	const login = () => post("login", { email: "admin@parcelot.local", password });
	await login();
	const { token } = await (
		await post("tokens", { name: "runtime proof", scopes: ["read", "write"], days: 1 })
	).json();
	assert(token);
	Object.assign(env, {
		PARCELOT_TOKEN: token,
		PARCELOT_URL: url,
		PARCELOT_API_TOKEN: token,
		PARCELOT_SERVER: url,
		PARCELOT_MCP_ENABLE_WRITE: "true",
	});
	await page.goto("/settings?tab=runtime");
	const input = page.getByLabel(/^intel\.ghsa\.token /);
	await input.fill(secret);
	const saved = page.waitForResponse(
		(r) => r.request().method() === "PUT" && r.url().endsWith("/settings/runtime"),
	);
	await page.getByRole("button", { name: "Save 1 change", exact: true }).click();
	const response = await saved;
	checkRedaction(await response.text());
	assert(response.ok());
	await expect(input).toHaveValue("");
	const ttl = JSON.stringify({ "session.ttl": "48h" });
	assert.equal(cli("set", "--values", ttl, "--dry_run", "--yes").dry_run, true);
	assert(!readFileSync(envFile, "utf8").includes("PARCELOT_SESSION_TTL="));
	cli("set", "--values", ttl, "--yes");
	const args = { action: "set_runtime_settings", values: { "db.max.conns": "32" } };
	const preview = mcp("parcelot_config_actions", {
		...args,
		values: { ...args.values, "intel.nvd.api.key": secret },
	});
	assert.equal(preview.requires_confirmation, true);
	assert.equal(preview.body.values["intel.nvd.api.key"], "[redacted]");
	assert(!readFileSync(envFile, "utf8").includes("PARCELOT_DB_MAX_CONNS="));
	mcp("parcelot_config_actions", { ...args, confirm: true });
	assert.equal(statSync(envFile).mode & 0o777, 0o600);
	const managed = readFileSync(envFile, "utf8");
	assert(
		managed.includes("PARCELOT_DB_MAX_CONNS=32") &&
			managed.includes("PARCELOT_SESSION_TTL=48h") &&
			managed.includes(secret),
	);
	await stop();
	await start();
	assert(
		/Max-Age=172800\b/.test((await login()).headers()["set-cookie"]),
		"New session TTL was not applied",
	);
	const { settings } = mcp("parcelot_overview", { action: "runtime_settings" });
	assert(settings.find((s) => s.key === "intel.ghsa.token").has_value);
	assert.equal(settings.find((s) => s.key === "db.max.conns").value, "32");
	cli("list");
	writeFileSync(envFile, managed.replace("PARCELOT_SESSION_TTL=48h", "PARCELOT_SESSION_TTL=99h"));
	assert.equal(cli("diff").env_sync.status, "pending");
	assert.equal(cli("sync", "--yes").env_sync.status, "synced");
	assert(readFileSync(envFile, "utf8").includes("PARCELOT_SESSION_TTL=48h"));
	for (const key of ["session.ttl", "db.max.conns", "intel.ghsa.token"])
		cli("unset", "--key", key, "--yes");
	assert(!cli("list").settings.some((s) => s.source === "app_override"));
	assert(!readFileSync(envFile, "utf8").includes(secret));
} finally {
	await browser?.close();
	await stop();
	if (created) pg("dropdb");
	rmSync(dir, { recursive: true, force: true });
	checkRedaction(Buffer.concat(logs).toString());
}
console.log("Runtime settings proof passed (UI, CLI, MCP, restart, drift, sync, reset, redaction)");
