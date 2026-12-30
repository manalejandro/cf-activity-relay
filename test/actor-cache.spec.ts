import { env } from 'cloudflare:test';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config';
import { getRelayIdentity } from '../src/ap/identity';
import { forceRefreshActor, resolveRemoteActor } from '../src/ap/remote';
import { ensureSchema } from '../src/store/repo';
import type { Env } from '../src/env';

// Proves the two-tier actor cache keeps the verification hot path off KV:
// one bulk read + one write to warm L1, then zero KV operations for the rest
// of the isolate lifetime, and the refresh throttle is in-memory too.

const CONFIG = loadConfig(env as unknown as Parameters<typeof loadConfig>[0]);
const MAIN_KEY = 'https://kvtest.example/actor#main-key';
const ROTATED_KEY = 'https://kvtest.example/actor#rotated-key';

let identity: Awaited<ReturnType<typeof getRelayIdentity>>;
let kvCounts: { get: number; put: number; delete: number };
let fetchStub: ReturnType<typeof vi.fn>;

const FAKE_DOCS: Record<string, Record<string, unknown>> = {
	'https://kvtest.example/actor': {
		id: 'https://kvtest.example/actor',
		type: 'Application',
		inbox: 'https://kvtest.example/inbox',
		endpoints: { sharedInbox: 'https://kvtest.example/inbox' },
		publicKey: [
			{ id: MAIN_KEY, owner: 'https://kvtest.example/actor', publicKeyPem: 'MAIN-PEM' },
			{ id: ROTATED_KEY, owner: 'https://kvtest.example/actor', publicKeyPem: 'ROTATED-PEM' },
		],
	},
	'https://kvtest.example/users/alice': {
		id: 'https://kvtest.example/users/alice',
		type: 'Person',
		publicKey: { id: 'https://kvtest.example/users/alice#key1', owner: 'https://kvtest.example/users/alice', publicKeyPem: 'ALICE-PEM' },
	},
};

function makeFetchStub(flipUrl?: string): ReturnType<typeof vi.fn> {
	const calls: string[] = [];
	let flips = 0;
	const stub = vi.fn(async (input: RequestInfo | URL) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
		calls.push(url);
		if (url.endsWith('/inbox')) return new Response('', { status: 202 });
		if (flipUrl && url === flipUrl) {
			// Unstable origin edge cache: 404 once, then serves the document.
			flips += 1;
			if (flips === 1) return new Response('not found', { status: 404 });
		}
		const doc = FAKE_DOCS[url];
		if (doc) return new Response(JSON.stringify(doc), { headers: { 'Content-Type': 'application/activity+json' } });
		return new Response('gone', { status: 410 });
	});
	vi.stubGlobal('fetch', stub);
	return stub;
}

/** Wraps the KV binding and counts every operation routed through it. */
function installCountedKV(): Env {
	kvCounts = { get: 0, put: 0, delete: 0 };
	const kv = env.CACHE;
	const counted = {
		get: (...args: unknown[]) => {
			kvCounts.get += 1;
			return (kv.get as (...a: never[]) => unknown)(args[0] as never);
		},
		put: (...args: unknown[]) => {
			kvCounts.put += 1;
			return (kv.put as (...a: never[]) => unknown)(args[0] as never, args[1] as never, args[2] as never);
		},
		delete: (...args: unknown[]) => {
			kvCounts.delete += 1;
			return (kv.delete as (...a: never[]) => unknown)(args[0] as never);
		},
	};
	return { ...(env as unknown as Record<string, unknown>), CACHE: counted } as unknown as Env;
}

beforeAll(async () => {
	await ensureSchema(env.DB);
	identity = await getRelayIdentity(env as unknown as Parameters<typeof getRelayIdentity>[0], CONFIG);
});

describe('two-tier actor cache', () => {
	it('warms L1 with a single bulk KV read and one write, then never touches KV again', async () => {
		fetchStub = makeFetchStub();
		const counted = installCountedKV();
		const url = 'https://kvtest.example/actor';

		const first = await resolveRemoteActor(counted, CONFIG, identity, url, MAIN_KEY);
		expect(first.status).toBe(200);
		expect(first.actor?.publicKeyPem).toBe('MAIN-PEM');
		// One bulk read of document + marker (L1 was cold), one write of the
		// freshly fetched document. No delete: a live document outranks a stale
		// marker, and the marker ages out on its own.
		expect(kvCounts).toEqual({ get: 1, put: 1, delete: 0 });

		const second = await resolveRemoteActor(counted, CONFIG, identity, url, MAIN_KEY);
		expect(second.status).toBe(200);
		expect(kvCounts).toEqual({ get: 1, put: 1, delete: 0 });
		expect(fetchStub).toHaveBeenCalledTimes(1);
	});

	it('re-resolves a rotated key from the cached raw document without KV or fetch', async () => {
		const counted = installCountedKV();
		const url = 'https://kvtest.example/actor';
		// L1 was warmed by the previous test for this isolate.
		const rotated = await resolveRemoteActor(counted, CONFIG, identity, url, ROTATED_KEY);
		expect(rotated.status).toBe(200);
		expect(rotated.actor?.publicKeyId).toBe(ROTATED_KEY);
		expect(rotated.actor?.publicKeyPem).toBe('ROTATED-PEM');
	});

	it('suppresses repeated fetches of an unreachable actor via the negative tier', async () => {
		fetchStub = makeFetchStub();
		const counted = installCountedKV();
		const url = 'https://kvtest.example/users/deleted';
		const first = await resolveRemoteActor(counted, CONFIG, identity, url);
		// The real HTTP status is reported on the attempt that fetched.
		expect(first).toEqual({ actor: null, status: 410 });
		const afterFetch = kvCounts;
		expect(afterFetch.get).toBeGreaterThanOrEqual(1);
		expect(afterFetch.put).toBeGreaterThanOrEqual(1);

		const second = await resolveRemoteActor(counted, CONFIG, identity, url);
		// A cached negative entry returns status 0, and costs nothing.
		expect(second).toEqual({ actor: null, status: 0 });
		expect(kvCounts).toEqual(afterFetch);
		expect(fetchStub).toHaveBeenCalledTimes(1);
	});

	it('throttles forced refreshes in memory instead of through KV', async () => {
		fetchStub = makeFetchStub();
		const counted = installCountedKV();
		const url = 'https://kvtest.example/users/broken-key';
		const first = await forceRefreshActor(counted, CONFIG, identity, url);
		expect(first.status).toBe(410);
		const afterFirst = kvCounts;

		// Within the refresh window: no fetch, no KV, status 0.
		const second = await forceRefreshActor(counted, CONFIG, identity, url);
		expect(second).toEqual({ actor: null, status: 0 });
		expect(kvCounts).toEqual(afterFirst);
		expect(fetchStub).toHaveBeenCalledTimes(1);
	});

	it('recovers an actor whose edge cache 404s, without any KV delete', async () => {
		const flipUrl = 'https://kvtest.example/notes/flaky-actor';
		FAKE_DOCS[flipUrl] = {
			id: flipUrl,
			type: 'Person',
			publicKey: { id: `${flipUrl}#k`, owner: flipUrl, publicKeyPem: 'FLAKY-PEM' },
		};
		fetchStub = makeFetchStub(flipUrl);
		const counted = installCountedKV();
		const after = kvCounts;

		const first = await resolveRemoteActor(counted, CONFIG, identity, flipUrl);
		expect(first.status).toBe(404);
		const afterFailure = kvCounts;
		expect(afterFailure.put).toBeGreaterThanOrEqual(after.put);

		// A forced refresh bypasses the negative tier, fetches the fresh
		// document, and publishes it. No delete is ever issued: the negative
		// marker's 60 s TTL always expires before the document's 5 min, and a
		// live document outranks a stale marker on warm-up.
		const refreshed = await forceRefreshActor(counted, CONFIG, identity, flipUrl);
		expect(refreshed.status).toBe(200);
		expect(refreshed.actor?.publicKeyPem).toBe('FLAKY-PEM');
		expect(kvCounts.delete).toBe(0);

		const stable = await resolveRemoteActor(counted, CONFIG, identity, flipUrl);
		expect(stable.status).toBe(200);
		expect(kvCounts).toEqual(afterFailure);
	});
});
