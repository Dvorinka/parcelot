import type { paths } from "./api.gen";

type JSONContent<T> = T extends { content: { "application/json": infer J } } ? J : never;
export type ResponseOf<P extends keyof paths, M extends keyof paths[P]> = JSONContent<
	NonNullable<paths[P][M]> extends { responses: infer R }
		? R extends { 200: infer OK }
			? OK
			: R extends { 201: infer Created }
				? Created
				: R extends { 202: infer Accepted }
					? Accepted
					: never
		: never
>;

export class APIError extends Error {
	status: number;
	code: string;
	constructor(status: number, code: string, message: string) {
		super(message);
		this.status = status;
		this.code = code;
	}
}

export function apiErrorMessage(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

interface CacheEntry {
	etag: string;
	data: unknown;
}

// ponytail: per-path revalidation cache in memory; ETags are content hashes so
// stale entries only ever cost an extra 304, never stale data. Cleared on auth changes.
const GET_CACHE = new Map<string, CacheEntry>();
const MAX_CACHE_ENTRIES = 256;

export function clearApiCache() {
	GET_CACHE.clear();
}

function parseError(res: Response, data: unknown): APIError {
	const err = data as { error?: { code?: string; message?: string } };
	return new APIError(
		res.status,
		err.error?.code ?? "request_failed",
		err.error?.message ?? res.statusText,
	);
}

async function readResponseError(res: Response): Promise<APIError> {
	const data: unknown = await res.json().catch(() => ({}));
	return parseError(res, data);
}

function rememberGet(path: string, etag: string, data: unknown) {
	if (GET_CACHE.size >= MAX_CACHE_ENTRIES && !GET_CACHE.has(path)) {
		const oldest = GET_CACHE.keys().next().value;
		if (oldest !== undefined) GET_CACHE.delete(oldest);
	}
	GET_CACHE.set(path, { etag, data });
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
	const res = await fetch(`/api/v1${path}`, {
		method,
		credentials: "include",
		headers: body === undefined ? {} : { "content-type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	if (res.status === 401) clearApiCache();
	if (res.status === 204) return undefined as T;
	const data: unknown = await res.json().catch(() => ({}));
	if (!res.ok) throw parseError(res, data);
	return data as T;
}

async function getJSON(path: string, headers: Record<string, string>): Promise<Response> {
	return fetch(`/api/v1${path}`, {
		method: "GET",
		credentials: "include",
		headers,
	});
}

async function cachedGet<T>(path: string): Promise<T> {
	const cached = GET_CACHE.get(path);
	const headers: Record<string, string> = {};
	if (cached) headers["if-none-match"] = cached.etag;
	let res = await getJSON(path, headers);
	if (res.status === 401) clearApiCache();
	if (res.status === 304) {
		if (cached) return cached.data as T;
		// Defensive: never leave the caller stuck if the server returns 304 without a cache entry.
		res = await getJSON(path, {});
		if (res.status === 401) clearApiCache();
	}
	if (!res.ok) throw await readResponseError(res);
	if (res.status === 204) return undefined as T;
	const data: unknown = await res.json().catch(() => ({}));
	const etag = res.headers.get("etag");
	if (etag) rememberGet(path, etag, data);
	else if (GET_CACHE.has(path)) GET_CACHE.delete(path);
	return data as T;
}

export const api = {
	get: <T>(path: string) => cachedGet<T>(path),
	post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
	postRaw: async <T>(
		path: string,
		rawBody: BodyInit,
		contentType = "application/json",
	): Promise<T> => {
		const res = await fetch(`/api/v1${path}`, {
			method: "POST",
			credentials: "include",
			headers: { "content-type": contentType },
			body: rawBody,
		});
		if (res.status === 401) clearApiCache();
		if (res.status === 204) return undefined as T;
		const data: unknown = await res.json().catch(() => ({}));
		if (!res.ok) throw parseError(res, data);
		return data as T;
	},
	put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
	patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body),
	delete: <T>(path: string) => request<T>("DELETE", path),
	clearCache: clearApiCache,
};
