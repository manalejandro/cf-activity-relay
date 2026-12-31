/**
 * Remote actor resolution with signed GET requests and capability learning.
 *
 * Actor documents are cached in two tiers: a per-isolate in-memory tier
 * (positive 5 min, negative 60 s) so the hot verification path never touches
 * KV, and a shared KV tier that keeps the document plus a 60-second
 * negative-lookup marker so that *other* isolates stop re-fetching
 * unreachable actors.
 */
import {
	ACTOR_CACHE_TTL_SECONDS,
	ACTOR_FAILURE_TTL_SECONDS,
	CAPABILITY_LEGACY_TTL_SECONDS,
	CAPABILITY_RFC9421_TTL_SECONDS,
	FETCH_TIMEOUT_MS,
	MAX_ERROR_BODY_BYTES,
	MAX_REMOTE_DOCUMENT_BYTES,
	RELAY_SOFTWARE_NAME,
	RELAY_SOFTWARE_VERSION,
	type RelayConfig,
	type SignatureProfile,
} from '../config';
import type { Env } from '../env';
import { signLegacyRequest } from '../crypto/legacy';
import { signRfc9421Request } from '../crypto/rfc9421';
import { getCapability, setCapability } from '../store/repo';

/**
 * Capability evidence is per-origin state that rarely changes; rewriting the
 * same row on every request was a steady source of D1 writes. Writes are
 * throttled to one per origin/scope/hour unless the profile changes.
 */
const capabilityWriteCache = new Map<string, { profile: SignatureProfile; at: number }>();
const CAPABILITY_WRITE_THROTTLE_MS = 3_600_000;

export async function rememberCapability(
	env: Env,
	origin: string,
	scope: 'fetch' | 'delivery',
	profile: SignatureProfile,
	ttlSeconds: number,
): Promise<void> {
	const key = `${scope}:${origin}`;
	const cached = capabilityWriteCache.get(key);
	const now = Date.now();
	if (cached && cached.profile === profile && now - cached.at < CAPABILITY_WRITE_THROTTLE_MS) return;
	await setCapability(env.DB, origin, scope, profile, ttlSeconds);
	capabilityWriteCache.set(key, { profile, at: now });
}

// ---------------------------------------------------------------------------
// Two-tier actor cache
// ---------------------------------------------------------------------------
// L1 lives in this isolate: positive entries for 5 minutes, negative for
// 60 seconds. The verification hot path re-resolves the same signer on nearly
// every inbound request, and each of those lookups used to cost two KV
// reads; with L1 the steady-state cost is a memory hit. A recycled isolate
// re-warms from KV once, in a single bulk read of the document and the
// negative marker.
//
// L2 (KV) keeps the shared document and a 60-second negative marker so that
// *other* isolates stop re-fetching unreachable actors for a short window. KV
// writes happen only when this isolate actually fetched a fresh document (or
// observed a failure), never per request.
//
// L1 is byte-budgeted: a hostile document can be up to 2 MiB and the isolate
// memory limit is 128 MiB, so expired and then oldest entries are evicted
// when the budget would be exceeded.

const ACTOR_CACHE_TTL_MS = ACTOR_CACHE_TTL_SECONDS * 1000;
const ACTOR_FAILURE_TTL_MS = ACTOR_FAILURE_TTL_SECONDS * 1000;
const ACTOR_REFRESH_THROTTLE_MS = ACTOR_CACHE_TTL_SECONDS * 1000;
const ACTOR_CACHE_MAX_BYTES = 8 * 1024 * 1024;
const ACTOR_FAILURE_CACHE_MAX_ENTRIES = 4096;

const actorCache = new Map<string, { actor: RemoteActor; bytes: number; at: number }>();
let actorCacheBytes = 0;
/**
 * URL → absolute expiry. An L1 failure entry suppresses refetches for 60 s
 * (matching the legacy negative-cache window). The marker read in `lookupActor`
 * warms L1 with the same 60 s window; if a new isolate comes up within that
 * window it re-reads the KV marker (one KV op) and re-warms — the marker is
 * what keeps *other* isolates from fetching.
 */
const actorFailureCache = new Map<string, number>();
const refreshThrottle = new Map<string, number>();
const inFlightActor = new Map<string, Promise<ActorResolution>>();

function rememberActorSuccess(url: string, actor: RemoteActor): void {
	const bytes = JSON.stringify(actor).length;
	const now = Date.now();
	const existing = actorCache.get(url);
	if (existing) {
		actorCache.delete(url);
		actorCacheBytes -= existing.bytes;
	}
	if (actorCacheBytes + bytes > ACTOR_CACHE_MAX_BYTES) {
		for (const [key, entry] of [...actorCache]) {
			if (actorCacheBytes + bytes <= ACTOR_CACHE_MAX_BYTES) break;
			if (now - entry.at <= ACTOR_CACHE_TTL_MS) continue;
			actorCache.delete(key);
			actorCacheBytes -= entry.bytes;
		}
		if (actorCacheBytes + bytes > ACTOR_CACHE_MAX_BYTES) {
			for (const [key, entry] of [...actorCache]) {
				if (actorCacheBytes + bytes <= ACTOR_CACHE_MAX_BYTES) break;
				actorCache.delete(key);
				actorCacheBytes -= entry.bytes;
			}
		}
	}
	actorCache.set(url, { actor, bytes, at: now });
	actorCacheBytes += bytes;
}

/** Records a locally observed failure; suppresses refetches for 60 s. */
function rememberActorFailure(url: string): void {
	if (!actorFailureCache.has(url) && actorFailureCache.size >= ACTOR_FAILURE_CACHE_MAX_ENTRIES) actorFailureCache.clear();
	actorFailureCache.set(url, Date.now() + ACTOR_FAILURE_TTL_MS);
}

/** True when the in-memory negative tier says this actor is unreachable. */
function isActorFailureCached(url: string): boolean {
	const until = actorFailureCache.get(url);
	return until !== undefined && Date.now() < until;
}
/**
 * Single bulk KV read of the shared document and the negative marker (one KV
 * operation for both keys, one per isolate per cache window). The document is
 * consulted first, matching the legacy warm-up order: a successfully cached
 * document beats a later failure marker (stale-while-revalidate), so a
 * transient fetch error does not invalidate an actor that was reachable
 * moments ago.
 */
async function lookupActor(env: Env, url: string): Promise<{ actor: RemoteActor | null; marker: boolean }> {
	const docKey = `actor:${url}`;
	const failKey = `actor-fail:${url}`;
	const values = await env.CACHE.get([docKey, failKey]).catch(() => null);
	if (!values) return { actor: null, marker: false };
	const raw = values.get(docKey);
	let actor: RemoteActor | null = null;
	if (raw) {
		try {
			const parsed = JSON.parse(raw) as RemoteActor;
			actor = parsed && typeof parsed.id === 'string' ? parsed : null;
		} catch {
			actor = null;
		}
	}
	if (actor) {
		rememberActorSuccess(url, actor);
		return { actor, marker: false };
	}
	// Document absent or invalid: consult the negative marker. A missing key
	// reads null; an empty value is not a marker (the writer stores `'1'`).
	const markerRaw = values.get(failKey);
	const marker = markerRaw !== null && markerRaw !== '';
	if (marker) rememberActorFailure(url);
	return { actor: null, marker };
}

/**
 * Coalesces concurrent non-force resolutions of the same actor URL inside one
 * isolate so a burst of verifications for the same signer issues a single
 * fetch (and a single KV write).
 */
function resolveOnce(url: string, job: () => Promise<ActorResolution>): Promise<ActorResolution> {
	const pending = inFlightActor.get(url);
	if (pending) return pending;
	const promise = job().finally(() => {
		if (inFlightActor.get(url) === promise) inFlightActor.delete(url);
	});
	inFlightActor.set(url, promise);
	return promise;
}
import { hostOf, isPrivateHost, normalizeOrigin, parseHttpUrl, stripFragment } from '../utils/domains';
import { discardBody, readTextBounded } from '../utils/http';
import type { RemoteActor } from '../types';
import type { RelayIdentity } from './identity';

const MAX_REDIRECTS = 5;

/**
 * Raw remote actor fetch shared by the cache layer. Follows same-host
 * redirects (the signature binding must hold), bounds the body and validates
 * the id host. Returns the complete document plus the HTTP status so callers
 * can distinguish a permanently removed actor (404/410) from a transient
 * failure. `raw` is null when the document was unfetchable or failed
 * validation; `status` is then 0 for network/redirect failures and 200 for a
 * fetched-but-invalid document (matching the legacy contract).
 */
async function fetchActorDocument(
	env: Env,
	config: RelayConfig,
	identity: RelayIdentity,
	cleaned: string,
): Promise<{ raw: Record<string, unknown> | null; status: number }> {
	const invalid = (): { raw: Record<string, unknown> | null; status: number } => ({ raw: null, status: 200 });
	let location: Response;
	try {
		({ response: location } = await signedFetch(env, config, identity, cleaned, { method: 'GET', scope: 'fetch' }));
	} catch (error) {
		console.warn('actor fetch failed', { host: hostOf(cleaned), error: error instanceof Error ? error.message : String(error) });
		return { raw: null, status: 0 };
	}
	for (let hop = 0; hop < MAX_REDIRECTS && location.status >= 300 && location.status < 400; hop += 1) {
		const target = location.headers.get('location');
		await discardBody(location);
		if (!target) return { raw: null, status: 0 };
		let next: URL;
		try {
			next = new URL(target, cleaned);
		} catch {
			return { raw: null, status: 0 };
		}
		// A redirect must stay on the same host: the actor document host has to
		// match the requested actor host for the signature binding to hold.
		if (hostOf(next.toString()) !== hostOf(cleaned)) return { raw: null, status: 0 };
		({ response: location } = await signedFetch(env, config, identity, next.toString(), { method: 'GET', scope: 'fetch' }));
	}
	if (!location.ok) {
		console.warn('actor fetch rejected', { host: hostOf(cleaned), status: location.status });
		await discardBody(location);
		return { raw: null, status: location.status };
	}
	const text = await readTextBounded(location, MAX_REMOTE_DOCUMENT_BYTES);
	if (text === null) return invalid();
	let raw: Record<string, unknown>;
	try {
		raw = JSON.parse(text) as Record<string, unknown>;
	} catch {
		return invalid();
	}
	if (typeof raw.id !== 'string' || hostOf(raw.id) !== hostOf(cleaned)) return invalid();
	return { raw, status: 200 };
}

export interface SignedFetchOptions {
	method: 'GET' | 'POST';
	body?: string | null;
	scope: 'fetch' | 'delivery';
	/** Forces a concrete profile, bypassing capability negotiation. */
	profile?: SignatureProfile;
	accept?: string;
	timeoutMs?: number;
}

export interface SignedFetchResult {
	response: Response;
	profile: SignatureProfile;
}

/**
 * True when the response is an explicit signature challenge that justifies
 * one bounded fallback to the other wire profile.
 */
export function shouldFallbackToLegacy(response: Response): boolean {
	if (response.status === 400) return true;
	if (response.status === 401 || response.status === 403) {
		const challenge = response.headers.get('www-authenticate') ?? '';
		return /signature/i.test(challenge);
	}
	return false;
}

async function performSignedFetch(
	config: RelayConfig,
	identity: RelayIdentity,
	url: string,
	profile: SignatureProfile,
	options: SignedFetchOptions,
): Promise<Response> {
	const headers: Record<string, string> = {
		Accept: options.accept ?? 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
		'User-Agent': `${RELAY_SOFTWARE_NAME}/${RELAY_SOFTWARE_VERSION} (+${config.baseUrl})`,
	};
	const signing =
		profile === 'legacy'
			? await signLegacyRequest({ method: options.method, url, body: options.body, privateKeyPem: identity.privateKeyPem, keyId: identity.keyId })
			: await signRfc9421Request({ method: options.method, url, body: options.body, privateKeyPem: identity.privateKeyPem, keyId: identity.keyId });
	Object.assign(headers, signing);
	return fetch(url, {
		method: options.method,
		headers,
		body: options.body ?? undefined,
		redirect: 'manual',
		signal: AbortSignal.timeout(options.timeoutMs ?? FETCH_TIMEOUT_MS),
	});
}

/**
 * Performs a signed request using the configured outbound profile policy.
 *
 * `dual` preserves legacy delivery for unknown peers while probing RFC 9421
 * for idempotent fetches, with one legacy fallback after an explicit
 * signature challenge.
 */
export async function signedFetch(env: Env, config: RelayConfig, identity: RelayIdentity, url: string, options: SignedFetchOptions): Promise<SignedFetchResult> {
	const origin = normalizeOrigin(url);
	const capability = origin ? await getCapability(env.DB, origin, options.scope) : null;
	let profile: SignatureProfile;
	if (options.profile) profile = options.profile;
	else if (config.outboundProfile === 'legacy') profile = 'legacy';
	else if (config.outboundProfile === 'rfc9421') profile = 'rfc9421';
	else profile = capability ?? (options.scope === 'fetch' ? 'rfc9421' : 'legacy');

	let response = await performSignedFetch(config, identity, url, profile, options);

	const canLearn = config.outboundProfile === 'dual' && !options.profile;
	if (canLearn && options.scope === 'fetch' && profile === 'rfc9421' && capability === null && shouldFallbackToLegacy(response)) {
		await discardBody(response);
		response = await performSignedFetch(config, identity, url, 'legacy', options);
		if (response.ok && origin) {
			await rememberCapability(env, origin, 'fetch', 'legacy', CAPABILITY_LEGACY_TTL_SECONDS);
		}
		return { response, profile: 'legacy' };
	}
	if (canLearn && response.ok && origin) {
		await rememberCapability(env, origin, options.scope, profile, profile === 'rfc9421' ? CAPABILITY_RFC9421_TTL_SECONDS : CAPABILITY_LEGACY_TTL_SECONDS);
	}
	return { response, profile };
}

/** Pure delivery-profile selection using preloaded capability evidence. */
export function profileForDelivery(config: RelayConfig, inboxUrl: string, capabilities: Map<string, SignatureProfile>): SignatureProfile {
	if (config.outboundProfile === 'legacy') return 'legacy';
	if (config.outboundProfile === 'rfc9421') return 'rfc9421';
	const origin = normalizeOrigin(inboxUrl);
	return (origin ? capabilities.get(origin) : undefined) ?? 'legacy';
}

interface ResolvedPublicKey {
	id?: string;
	owner?: string;
	pem: string;
}

/** Extracts the best matching RSA public key from an actor document. */
export function resolvePublicKey(raw: Record<string, unknown>, keyId?: string): ResolvedPublicKey | null {
	const candidates: Array<{ id?: string; owner?: string; pem?: string }> = [];
	const collect = (entry: unknown): void => {
		if (!entry || typeof entry !== 'object') return;
		const object = entry as Record<string, unknown>;
		candidates.push({
			id: typeof object.id === 'string' ? object.id : undefined,
			owner: typeof object.owner === 'string' ? object.owner : undefined,
			pem: typeof object.publicKeyPem === 'string' ? object.publicKeyPem : undefined,
		});
	};
	if (Array.isArray(raw.publicKey)) raw.publicKey.forEach(collect);
	else collect(raw.publicKey);
	if (Array.isArray(raw.assertionMethod)) raw.assertionMethod.forEach(collect);
	else collect(raw.assertionMethod);
	if (typeof raw.publicKeyPem === 'string') {
		candidates.push({ id: typeof raw.id === 'string' ? raw.id : undefined, pem: raw.publicKeyPem });
	}
	const valid = candidates.filter((candidate) => Boolean(candidate.pem));
	if (valid.length === 0) return null;
	if (keyId) {
		const match = valid.find((candidate) => candidate.id === keyId);
		if (match) return { ...match, pem: match.pem as string };
		if (valid.some((candidate) => candidate.id)) return null;
	}
	const first = valid[0];
	return { ...first, pem: first.pem as string };
}

function toRemoteActor(raw: Record<string, unknown>, keyId?: string): RemoteActor | null {
	if (typeof raw.id !== 'string' || !raw.id) return null;
	const endpoints = raw.endpoints && typeof raw.endpoints === 'object' ? (raw.endpoints as Record<string, unknown>) : undefined;
	const sharedInbox = endpoints && typeof endpoints.sharedInbox === 'string' ? endpoints.sharedInbox : undefined;
	const key = resolvePublicKey(raw, keyId);
	return {
		id: raw.id,
		type: typeof raw.type === 'string' ? raw.type : '',
		inbox: typeof raw.inbox === 'string' ? raw.inbox : undefined,
		sharedInbox,
		preferredUsername: typeof raw.preferredUsername === 'string' ? raw.preferredUsername : undefined,
		publicKeyId: key?.id,
		publicKeyPem: key?.pem,
		publicKeyOwner: key?.owner,
		raw,
	};
}

/**
 * Re-resolves the signature key against the cached raw document. Actors that
 * rotate keys publish several keys at once, and the verification keyId is only
 * known per request.
 */
function withResolvedKey(actor: RemoteActor, keyId?: string): RemoteActor {
	if (!keyId) return actor;
	const key = resolvePublicKey(actor.raw, keyId);
	if (!key) return { ...actor, publicKeyId: undefined, publicKeyPem: undefined, publicKeyOwner: undefined };
	return { ...actor, publicKeyId: key.id, publicKeyPem: key.pem, publicKeyOwner: key.owner };
}

export interface ActorResolution {
	actor: RemoteActor | null;
	/** HTTP status of the last fetch attempt (0 for network or validation errors). */
	status: number;
}

/**
 * Resolves an actor document through the cache or a signed remote fetch,
 * reporting the HTTP status so callers can tell a permanently removed actor
 * (404/410) from a transient failure.
 */
export async function resolveRemoteActor(
	env: Env,
	config: RelayConfig,
	identity: RelayIdentity,
	actorUrl: string,
	keyId?: string,
	options: { forceRefresh?: boolean } = {},
): Promise<ActorResolution> {
	const cleaned = stripFragment(actorUrl);
	const parsed = parseHttpUrl(cleaned);
	if (!parsed || isPrivateHost(parsed.hostname)) return { actor: null, status: 0 };

	// The relay's own actor is resolved locally. A Worker subrequest to its own
	// hostname can deadlock and time out (HTTP 522), and there is no reason to
	// spend a network round trip on data the relay already owns.
	if (hostOf(cleaned) === config.domain) {
		if (cleaned !== config.actorId) return { actor: null, status: 0 };
		const { buildRelayActor } = await import('./actor');
		const raw = await buildRelayActor(env, config);
		return {
			status: 200,
			actor: {
				id: config.actorId,
				type: 'Application',
				inbox: `${config.baseUrl}/inbox`,
				sharedInbox: `${config.baseUrl}/inbox`,
				preferredUsername: 'relay',
				publicKeyId: config.keyId,
				publicKeyPem: identity.publicKeyPem,
				publicKeyOwner: config.actorId,
				raw,
			},
		};
	}

	const docKey = `actor:${cleaned}`;
	const failKey = `actor-fail:${cleaned}`;

	// Steady-state path: L1 hit, or an L1 warm-up miss that is answered by the
	// single bulk KV read. Neither case fetches.
	if (!options.forceRefresh) {
		const hit = actorCache.get(cleaned);
		if (hit && Date.now() - hit.at <= ACTOR_CACHE_TTL_MS) return { actor: withResolvedKey(hit.actor, keyId), status: 200 };
		if (isActorFailureCached(cleaned)) return { actor: null, status: 0 };
		const found = await lookupActor(env, cleaned);
		if (found.actor) return { actor: withResolvedKey(found.actor, keyId), status: 200 };
		if (found.marker) return { actor: null, status: 0 };
	}

	// Cold path: fetch, coalescing concurrent resolutions of the same URL so a
	// burst of verifications issues one network round trip and one KV write.
	const recordFailure = async (failureStatus: number): Promise<ActorResolution> => {
		rememberActorFailure(cleaned);
		await env.CACHE.put(failKey, '1', { expirationTtl: ACTOR_FAILURE_TTL_SECONDS }).catch(() => undefined);
		return { actor: null, status: failureStatus };
	};
	const storeActor = async (raw: Record<string, unknown>): Promise<ActorResolution> => {
		const actor = toRemoteActor(raw, keyId);
		if (!actor) {
			// A fetched document without a usable signature key is recorded as
			// unfetchable (status 200, matching the legacy contract) so peers do
			// not retry it on every request.
			return recordFailure(200);
		}
		rememberActorSuccess(cleaned, actor);
		await env.CACHE.put(docKey, JSON.stringify(actor), { expirationTtl: ACTOR_CACHE_TTL_SECONDS }).catch(() => undefined);
		// No marker deletion needed here: a live document outranks a stale
		// negative marker in `lookupActor` (stale-while-revalidate), and the
		// marker's 60 s TTL always expires before the document's 5 min.
		return { actor, status: 200 };
	};
	const job = async (): Promise<ActorResolution> => {
		const { raw, status } = await fetchActorDocument(env, config, identity, cleaned);
		if (raw) return storeActor(raw);
		// Network / redirect failures report 0; a non-ok HTTP status is passed
		// through so callers can tell a removed actor from a transient error.
		return recordFailure(status === 0 ? 0 : status);
	};

	if (options.forceRefresh) {
		// A forced refresh must observe a fresh document, not this isolate's
		// warm entry, so it runs outside the coalesced job.
		const { raw, status } = await fetchActorDocument(env, config, identity, cleaned);
		if (raw) return storeActor(raw);
		return recordFailure(status === 0 ? 0 : status);
	}
	const resolution = await resolveOnce(cleaned, job);
	if (resolution.actor) {
		// The coalesced job may have resolved the key for a concurrent caller's
		// keyId; the cached document carries the full `raw` document, so
		// re-resolution is a memory-only step.
		return { ...resolution, actor: withResolvedKey(resolution.actor, keyId) };
	}
	return resolution;
}

/** Resolves an actor document, discarding the fetch status. */
export async function fetchRemoteActor(
	env: Env,
	config: RelayConfig,
	identity: RelayIdentity,
	actorUrl: string,
	keyId?: string,
	options: { forceRefresh?: boolean } = {},
): Promise<RemoteActor | null> {
	return (await resolveRemoteActor(env, config, identity, actorUrl, keyId, options)).actor;
}

/**
 * Re-resolves an actor once, bypassing the positive and negative caches, and
 * throttles refreshes per actor so a failing signature cannot cause a fetch on
 * every request. Used after a verification failure to pick up key rotation and
 * to recover from a stale negative entry.
 */
export async function forceRefreshActor(env: Env, config: RelayConfig, identity: RelayIdentity, actorUrl: string, keyId?: string): Promise<ActorResolution> {
	const cleaned = stripFragment(actorUrl);
	if (!cleaned || hostOf(cleaned) === config.domain) return { actor: null, status: 0 };
	// Per-isolate throttle: a failing signature cannot cause a fetch on every
	// request, and the state no longer costs a KV read/write pair.
	const now = Date.now();
	const last = refreshThrottle.get(cleaned);
	if (last !== undefined && now - last < ACTOR_REFRESH_THROTTLE_MS) return { actor: null, status: 0 };
	if (refreshThrottle.size > ACTOR_FAILURE_CACHE_MAX_ENTRIES) refreshThrottle.clear();
	refreshThrottle.set(cleaned, now);
	return resolveRemoteActor(env, config, identity, cleaned, keyId, { forceRefresh: true });
}

/** Fetches an arbitrary ActivityPub JSON document with a signed GET. */
export async function fetchRemoteJson(env: Env, config: RelayConfig, identity: RelayIdentity, url: string): Promise<{ document: Record<string, unknown> | null; retryable: boolean }>  {
	const parsed = parseHttpUrl(url);
	if (!parsed || isPrivateHost(parsed.hostname)) return { document: null, retryable: false };
	// Never subrequest the relay's own hostname; see `fetchRemoteActor`.
	if (hostOf(url) === config.domain) return { document: null, retryable: false };
	try {
		const { response, profile } = await signedFetch(env, config, identity, url, { method: 'GET', scope: 'fetch' });
		if (!response.ok) {
			const snippet = ((await readTextBounded(response, MAX_ERROR_BODY_BYTES)) ?? '').slice(0, 200);
			const details = { host: hostOf(url), url, status: response.status, profile, body: snippet };
			if (response.status === 404 || response.status === 410) console.info('remote json unavailable', details);
			else console.warn('remote json fetch rejected', details);
			return { document: null, retryable: response.status === 404 || response.status === 408 || response.status >= 500 };
		}
		const text = await readTextBounded(response, MAX_REMOTE_DOCUMENT_BYTES);
		if (text === null) return { document: null, retryable: false };
		let raw: unknown;
		try {
			raw = JSON.parse(text);
		} catch {
			console.warn('remote json parse failed', { host: hostOf(url) });
			return { document: null, retryable: false };
		}
		if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { document: null, retryable: false };
		return { document: raw as Record<string, unknown>, retryable: false };
	} catch (error) {
		console.warn('remote json fetch failed', { host: hostOf(url), error: error instanceof Error ? error.message : String(error) });
		return { document: null, retryable: false };
	}
}
