/**
 * Ephemeral file sharing on Cloudflare Workers.
 *
 *   R2   - ciphertext only
 *   KV   - metadata (auto-expires, which is what makes links die on time)
 *   Cron - sweeps expired / burned objects out of R2
 *   DO   - optional: a strongly consistent download counter (COUNTER binding)
 *
 * The Worker is deliberately dumb about content. Files are encrypted in the
 * browser with AES-256-GCM before the first byte leaves it; the key lives in
 * the URL fragment, which is never sent to any server. This Worker stores an
 * opaque blob of equal-sized encrypted chunks and an encrypted header, and
 * cannot recover the filename, the media type, or the bytes.
 *
 * Uploads always go through R2 multipart, so a 2 KB note and a 40 GB tarball
 * take the same code path and neither is bounded by the Worker body limit.
 */

const MIN_CHUNK = 1 << 20;          // 1 MiB
const MAX_CHUNK = 64 << 20;         // 64 MiB
const R2_MIN_PART = 5 << 20;        // R2 multipart: every part but the last
const GCM_TAG = 16;                 // AES-GCM tag appended to every chunk
const MAX_PARTS = 10000;            // R2 multipart ceiling
const MAX_HEADER = 4096;            // encrypted name/type blob, base64
const MAX_TTL = 30 * 86400;         // nothing lives longer than 30 days
const PENDING_MAX_AGE = 6 * 3600e3; // abandoned multipart uploads get aborted
// KV backstops in case the sweep stops running: tombstones outlive any share
// (objects also carry their own expiry), pending records outlive R2's default
// 7-day abort-incomplete-multipart lifecycle rule.
const TOMBSTONE_TTL = MAX_TTL + 5 * 86400;
const PENDING_TTL = 8 * 86400;
// A burn download may still be streaming when its tombstone is written; give
// it this long before the sweep deletes the object underneath it.
const TOMBSTONE_GRACE = 10 * 60e3;
// KV allows about 1000 operations per invocation; stay well inside it and let
// the next hourly run pick up the rest.
const SWEEP_TOMBSTONES = 500;
const SWEEP_PENDING = 200;
const DEFAULT_MAX_SIZE_MB = 5120;
const ID_ALPHABET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
// Resume tickets live as long as a burned object is guaranteed to survive, and
// a chain of renewed tickets never outlasts RESUME_SPAN from the counted
// download that started it. A ticket is a bearer value and can be replayed
// until it expires; a chain that stops moving forward through the file dies
// after RESUME_REPEATS reissues, so it cannot keep a full re-read alive for
// the whole span.
const TICKET_TTL = TOMBSTONE_GRACE;
const RESUME_SPAN = 6 * 3600e3;
const RESUME_REPEATS = 8;
const TICKET_LABEL = 'ephemeral-files/v1/resume-ticket';
const MAX_TICKET = 1024;
// KV entry holding a random 32-byte ticket secret when TICKET_SECRET is unset.
const TICKET_SECRET_KEY = 'k:ticket-secret';
// A download counter object clears itself this long after its share expires.
const COUNTER_MARGIN = 3600e3;
// base64url of a 32-byte value: the download auth key and its verifier.
const AUTH_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const KID_SHAPE = /^[A-Za-z0-9_-]{11}$/;
const SEALED_SINGLE = /^r1\.[A-Za-z0-9_-]{87}\.([A-Za-z0-9_-]{11})\.[A-Za-z0-9_-]{64}$/;
const REQ_MAX_FILES_CAP = 100;
const REQ_DEFAULT_FILES = 5;
const REQ_DEFAULT_TOTAL_BYTES = 500 * 1024 * 1024;
const REQ_MAX_CONCURRENT = 6;
const REQ_SESSION_IDLE = 30 * 60e3;
const REQ_FINALIZE_LEASE = 2 * 60e3;
const REQ_RETRY_DELAY = 60e3;
const REQ_INIT_KEY = /^[A-Za-z0-9_-]{16,43}$/;
const REQ_MAX_CLEANUP_BATCH = 50;

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  // No includeSubDomains: this is a template, and a deploy on an apex or parent
  // name must not pin unrelated sibling hosts to HTTPS for a year.
  'strict-transport-security': 'max-age=31536000',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()',
};

// Mirrors public/_headers so the /f/<id> share pages, which the Worker serves,
// are locked down exactly like the statically served ones.
const PAGE_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/* ---------------------------------------------------------------- helpers */

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...SECURITY_HEADERS,
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

const fail = (message, status = 400) => json({ error: message }, status);

function randomId(len = 16) {
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  let out = '';
  // 57-char alphabet: 16 chars is ~93 bits, far past guessing range.
  for (const b of bytes) out += ID_ALPHABET[b % ID_ALPHABET.length];
  return out;
}

async function sha256(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function b64url(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64url(text) {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/**
 * Compare two secrets without leaking their contents or length through timing:
 * hash both to a fixed width first, then diff every byte.
 */
async function secretEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const [ha, hb] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  return diff === 0;
}

let warnedMaxSize = false;

/** MAX_SIZE_MB as a positive number of MiB; a typo or negative value falls back loudly. */
function maxSizeMB(env) {
  const raw = env.MAX_SIZE_MB;
  if (raw === undefined || raw === null || raw === '') return DEFAULT_MAX_SIZE_MB;
  const value = Number(raw);
  if (Number.isFinite(value) && value > 0) return value;
  if (!warnedMaxSize) {
    warnedMaxSize = true;
    console.warn(JSON.stringify({ ev: 'config', warning: `MAX_SIZE_MB is not a positive number; using ${DEFAULT_MAX_SIZE_MB}` }));
  }
  return DEFAULT_MAX_SIZE_MB;
}

const maxBytes = (env) => maxSizeMB(env) * 1024 * 1024;
const validId = (id) => typeof id === 'string' && /^[A-Za-z0-9]{16,32}$/.test(id);

const BRAND_DEFAULTS = {
  name: 'ephemeral',
  tagline: 'Encrypted in your browser. Gone when it expires.',
  footer: 'AES-256-GCM in browser \u00b7 server stores ciphertext only',
  logo: '',
  accent: '#0b6b5f',
  accentDark: '#3bb5a5',
};

function brandText(value, fallback, maxLength, allowEmpty = false) {
  if (typeof value !== 'string') return fallback;
  const text = value.trim().slice(0, maxLength);
  return text || (allowEmpty ? '' : fallback);
}

function brandColor(value, fallback) {
  return typeof value === 'string' && /^#[0-9a-f]{6}$/i.test(value.trim())
    ? value.trim().toLowerCase()
    : fallback;
}

function brandAssetPath(value) {
  if (typeof value !== 'string' || !value.trim()) return '';
  const path = value.trim();
  try {
    const url = new URL(path, 'https://brand.invalid');
    const normalized = `${url.pathname}${url.search}`;
    if (!path.startsWith('/') || path.startsWith('//') || !normalized.startsWith('/') || normalized.startsWith('//')
      || url.origin !== 'https://brand.invalid' || url.hash) return '';
    return normalized;
  } catch {
    return '';
  }
}

export function getBrandConfig(env = {}) {
  return {
    name: brandText(env.BRAND_NAME, BRAND_DEFAULTS.name, 60),
    tagline: brandText(env.BRAND_TAGLINE, BRAND_DEFAULTS.tagline, 160, true),
    footer: brandText(env.BRAND_FOOTER, BRAND_DEFAULTS.footer, 240, true),
    logo: brandAssetPath(env.BRAND_LOGO),
    accent: brandColor(env.BRAND_ACCENT, BRAND_DEFAULTS.accent),
    accentDark: brandColor(env.BRAND_ACCENT_DARK, BRAND_DEFAULTS.accentDark),
  };
}

/**
 * Uploading is owner-only and fails closed: with no UPLOAD_TOKEN configured
 * nobody can upload, so a fresh deploy is never an open file dump. Downloads
 * stay open to whoever holds the link - that is what the link is for.
 */
async function authorized(request, env) {
  if (!env.UPLOAD_TOKEN) return false;
  const header = request.headers.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : header;
  return secretEquals(token, env.UPLOAD_TOKEN);
}

const denied = (env) =>
  env.UPLOAD_TOKEN
    ? fail('invalid upload token', 401)
    : fail('uploads are disabled: set UPLOAD_TOKEN with `wrangler secret put UPLOAD_TOKEN`', 503);

/**
 * Per-IP throttle. Enabled by uncommenting the [[ratelimits]] binding in
 * wrangler.toml; absent binding means no throttle, never a broken deploy.
 */
async function throttled(request, env, limiter, scope = limiter) {
  const binding = env[limiter];
  if (!binding?.limit) return false;
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const { success } = await binding.limit({ key: `${scope}:${ip}` });
  return !success;
}

const missingLogged = new Set();

/** A clear 503 instead of a TypeError-turned-500 when wrangler config lost a binding. */
function misconfigured(env, names) {
  const missing = names.find((name) => !env[name]);
  if (!missing) return null;
  if (!missingLogged.has(missing)) {
    missingLogged.add(missing);
    console.error(JSON.stringify({ ev: 'config', error: `missing ${missing} binding` }));
  }
  return fail(`server misconfigured: the ${missing} binding is missing from wrangler config`, 503);
}

const errorText = (err) => String(err?.stack || err);

// Share ids never reach the logs: observability retains them for days, which an
// ephemeral service should not do.
const routeOf = (pathname) => pathname.replace(/\/[A-Za-z0-9]{16,32}(?=\/|$)/g, '/:id');

function logError(request, err, extra = {}) {
  console.error(JSON.stringify({
    ev: 'error',
    method: request.method,
    route: routeOf(new URL(request.url).pathname),
    ray: request.headers.get('cf-ray') || undefined,
    ...extra,
    error: errorText(err),
  }));
}

const ttlUntil = (expires) => Math.max(Math.ceil((expires - Date.now()) / 1000), 60);

const putTombstone = (env, id) =>
  env.META.put(`x:${id}`, '1', { expirationTtl: TOMBSTONE_TTL, metadata: { at: Date.now() } });

/* --------------------------------------------------------- download auth */

// Off by default so cached web clients and older CLI copies, which never send
// x-ef-auth, keep working; the owner sets DOWNLOAD_AUTH = "enforce" once they
// have had time to refresh.
const authEnforced = (env) => env.DOWNLOAD_AUTH === 'enforce';

/**
 * Shares uploaded by current clients carry `auth`: base64url(sha256(authKey)),
 * where authKey is derived from the link key in the browser. A downloader
 * proves it holds the link key by sending authKey itself in x-ef-auth, so a
 * leaked id alone (logs, history without the fragment) cannot spend a view.
 * Returns a Response to refuse with, or the request's auth state, which resume
 * tickets carry: 'none' (share has no auth), 'key' (verified) or 'open' (share
 * has auth, the request did not present it, and the policy allowed that).
 */
async function downloadAuth(request, env, record) {
  if (!record.auth) return 'none';
  const presented = request.headers.get('x-ef-auth');
  if (presented === null) {
    return authEnforced(env) ? fail('this link needs an up-to-date client: reload the page or update the CLI', 401) : 'open';
  }
  if (!AUTH_SHAPE.test(presented)) return fail('wrong link key', 403);
  const verifier = b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', fromB64url(presented))));
  return (await secretEquals(verifier, record.auth)) ? 'key' : fail('wrong link key', 403);
}

/* -------------------------------------------------------- resume tickets */

let storedSecret = null;     // Promise<Uint8Array>: the KV-held secret, once per isolate
let ticketKeyCache = { tag: null, key: null };

/**
 * The high-entropy secret tickets are keyed with: TICKET_SECRET if set, else a
 * random 32 bytes created once and kept in KV. Never UPLOAD_TOKEN alone: a
 * ticket is a known message and its MAC, so a key derived only from the token
 * would let anyone holding a ticket test guesses at the token offline.
 */
function ticketSecret(env) {
  if (env.TICKET_SECRET) return Promise.resolve(new TextEncoder().encode(env.TICKET_SECRET));
  if (!storedSecret) {
    const secret = (async () => {
      const stored = await env.META.get(TICKET_SECRET_KEY);
      if (typeof stored === 'string' && AUTH_SHAPE.test(stored)) return fromB64url(stored);
      // Two locations creating it at once each keep their own for a while;
      // a ticket that then fails to verify is refused, never counted.
      const fresh = crypto.getRandomValues(new Uint8Array(32));
      await env.META.put(TICKET_SECRET_KEY, b64url(fresh));
      return fresh;
    })();
    secret.catch(() => { if (storedSecret === secret) storedSecret = null; });
    storedSecret = secret;
  }
  return storedSecret;
}

/**
 * HMAC key for resume tickets: the ticket secret, bound to UPLOAD_TOKEN so
 * rotating the token still invalidates every ticket. Null without a token.
 */
function ticketKey(env) {
  if (!env.UPLOAD_TOKEN) return null;
  const tag = `${env.TICKET_SECRET ? 's' : 'kv'}:${env.TICKET_SECRET || ''}:${env.UPLOAD_TOKEN}`;
  if (ticketKeyCache.tag !== tag) {
    const token = env.UPLOAD_TOKEN;
    const hmac = { name: 'HMAC', hash: 'SHA-256' };
    const key = (async () => {
      const base = await crypto.subtle.importKey('raw', await ticketSecret(env), hmac, false, ['sign']);
      const derived = await crypto.subtle.sign('HMAC', base, new TextEncoder().encode(`${TICKET_LABEL}\n${token}`));
      return crypto.subtle.importKey('raw', derived, hmac, false, ['sign', 'verify']);
    })();
    key.catch(() => { if (ticketKeyCache.key === key) ticketKeyCache = { tag: null, key: null }; });
    ticketKeyCache = { tag, key };
  }
  return ticketKeyCache.key;
}

/**
 * Opaque to clients: base64url(JSON payload) "." base64url(HMAC-SHA-256).
 * Payload: id, s (object size), a (auth state), exp (this ticket), end (the
 * whole chain), c (ciphertext chunk size), o (furthest start served), r
 * (reissues since the start last moved forward by a chunk). Null when no
 * UPLOAD_TOKEN is configured, or when the ticket secret cannot be read: the
 * download then goes ahead without one.
 */
async function issueTicket(env, { id, s, a, end, c, o = 0, r = 0 }) {
  const key = ticketKey(env);
  if (!key) return null;
  try {
    const exp = Math.min(Date.now() + TICKET_TTL, end);
    const payload = b64url(new TextEncoder().encode(JSON.stringify({ id, s, a, exp, end, c, o, r })));
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', await key, new TextEncoder().encode(payload)));
    return `${payload}.${b64url(mac)}`;
  } catch (err) {
    console.error(JSON.stringify({ ev: 'error', step: 'ticket', error: errorText(err) }));
    return null;
  }
}

/** The ticket's payload if it is authentic, unexpired and for this id; otherwise null. */
async function readTicket(env, ticket, id) {
  const key = ticketKey(env);
  if (!key || typeof ticket !== 'string' || ticket.length > MAX_TICKET) return null;
  const parts = ticket.split('.');
  if (parts.length !== 2 || !parts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))) return null;
  try {
    const valid = await crypto.subtle.verify('HMAC', await key, fromB64url(parts[1]), new TextEncoder().encode(parts[0]));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    const now = Date.now();
    if (payload?.id !== id || !(payload.exp > now) || !(payload.end > now)) return null;
    if (!Number.isSafeInteger(payload.s) || payload.s <= 0) return null;
    return payload;
  } catch {
    return null;
  }
}

/* ----------------------------------------------------------------- ranges */

/**
 * undefined when there is no Range header, null for anything but the single
 * `bytes=N-` / `bytes=N-M` form this Worker serves, else { start, end }.
 */
function parseRange(header) {
  if (header === null) return undefined;
  const m = /^bytes=(\d{1,15})-(\d{0,15})$/.exec(header.trim());
  if (!m) return null;
  const start = Number(m[1]);
  const end = m[2] === '' ? null : Number(m[2]);
  return end !== null && end < start ? null : { start, end };
}

/** The slice of a `size`-byte object a parsed range asks for, or null if none of it exists. */
function rangeSpan(range, size) {
  if (!range || range.start >= size) return null;
  const last = range.end === null ? size - 1 : Math.min(range.end, size - 1);
  return { offset: range.start, length: last - range.start + 1, last };
}

const unsatisfiable = (size) => {
  const response = fail('range not satisfiable: send a single bytes=N- or bytes=N-M range inside the file', 416);
  if (size) response.headers.set('content-range', `bytes */${size}`);
  return response;
};

/** The download response, whole or partial. Always opaque, always an attachment. */
function fileResponse(id, object, { head = false, span = null, remaining, ticket = null }) {
  const headers = {
    ...SECURITY_HEADERS,
    // Always opaque and always an attachment: the origin can never be talked
    // into serving user content as HTML, SVG or script.
    'content-type': 'application/octet-stream',
    'content-length': String(span ? span.length : object.size),
    'content-disposition': `attachment; filename="${id}.bin"`,
    'content-security-policy': "default-src 'none'; sandbox",
    'cache-control': 'no-store',
    'accept-ranges': 'bytes',
  };
  if (span) headers['content-range'] = `bytes ${span.offset}-${span.last}/${object.size}`;
  if (remaining !== undefined) headers['x-downloads-remaining'] = remaining;
  if (ticket) headers['x-resume-ticket'] = ticket;
  return new Response(head ? null : object.body, { status: span ? 206 : 200, headers });
}

const ticketRefused = () => fail('resume ticket expired or not valid; start the download again', 410);

/**
 * A Range request with a valid ticket continues a download that was already
 * counted: served straight from R2 without loading or counting the record, so
 * a burned one-read link can still finish inside the grace period before the
 * sweep deletes its object. Null means "no usable ticket"; the caller refuses
 * it for a limited share rather than count it as a new download.
 */
async function resumeDownload(request, env, id, range) {
  const ticket = await readTicket(env, request.headers.get('x-resume-ticket'), id);
  if (!ticket) return null;
  // Issued while unauthenticated downloads were allowed; once the owner turns
  // enforcement on, that ticket must go through the full check again.
  if (ticket.a === 'open' && authEnforced(env)) return null;
  const span = rangeSpan(range, ticket.s);
  if (!span) return unsatisfiable(ticket.s);
  // Forward progress: a request starting at least one chunk past the furthest
  // start served so far resets the count; anything else (a retry at the same
  // offset, a renewal, a restart from 0) uses up one of RESUME_REPEATS.
  const step = Number.isSafeInteger(ticket.c) && ticket.c > 0 ? ticket.c : ticket.s;
  let o = Number.isSafeInteger(ticket.o) && ticket.o >= 0 ? ticket.o : 0;
  let r = Number.isSafeInteger(ticket.r) && ticket.r >= 0 ? ticket.r : 0;
  if (span.offset >= o + step) { o = span.offset; r = 0; } else r += 1;
  if (r > RESUME_REPEATS) return ticketRefused();
  const object = await env.BUCKET.get(id, { range: { offset: span.offset, length: span.length } });
  if (!object) return fail('not found or expired', 404);
  const next = await issueTicket(env, { id, s: ticket.s, a: ticket.a, end: ticket.end, c: ticket.c, o, r });
  return fileResponse(id, object, { span, ticket: next });
}

/* ------------------------------------------------------- download counter */

const counterStub = (env, id) => env.COUNTER.get(env.COUNTER.idFromName(id));
const requestStub = (env, id) => env.REQUESTS.get(env.REQUESTS.idFromName(id));
const requestsEnabled = (env) => Boolean(env.REQUESTS) && env.REQUESTS_ENABLED !== 'false';

function parseSealedKid(sealed) {
  if (typeof sealed !== 'string') return null;
  const match = SEALED_SINGLE.exec(sealed);
  return match ? match[1] : null;
}

async function hashSecretHex(secret) {
  if (typeof secret !== 'string' || !AUTH_SHAPE.test(secret)) return null;
  return sha256(secret);
}

/**
 * Shared multipart parameter check for ordinary uploads and guest file
 * requests. Returns { size, chunk, lastPart } or a Response to refuse with.
 */
function checkUploadParams(body, env) {
  const size = Number(body?.size);       // ciphertext length, in bytes
  const chunk = Number(body?.chunkSize); // plaintext chunk length, in bytes
  if (!Number.isSafeInteger(size) || size <= 0) return fail('size required');
  if (size > maxBytes(env)) return fail(`file exceeds the ${maxSizeMB(env)} MiB limit`, 413);
  if (!Number.isSafeInteger(chunk) || chunk < MIN_CHUNK || chunk > MAX_CHUNK) return fail('bad chunk size');
  const lastPart = Math.ceil(size / (chunk + GCM_TAG));
  if (lastPart > MAX_PARTS) return fail('too many chunks', 413);
  if (size > chunk + GCM_TAG && chunk + GCM_TAG < R2_MIN_PART) {
    return fail(`bad chunk size: a file of more than one chunk needs chunks of at least ${R2_MIN_PART - GCM_TAG} bytes`);
  }
  return { size, chunk, lastPart };
}

function checkHeaderAndAuth(body) {
  if (typeof body?.header !== 'string' || body.header.length > MAX_HEADER || !/^[A-Za-z0-9_-]+={0,2}$/.test(body.header)) {
    return fail('bad header');
  }
  if (body.auth != null && (typeof body.auth !== 'string' || !AUTH_SHAPE.test(body.auth))) {
    return fail('bad auth: expected the base64url SHA-256 of the download key');
  }
  return null;
}

function checkPartList(bodyParts, lastPart) {
  if (!Array.isArray(bodyParts) || !bodyParts.length) return fail('bad request');
  if (bodyParts.length > MAX_PARTS) return fail('too many parts');
  const seen = new Set();
  const parts = [];
  for (const p of bodyParts) {
    const partNumber = Number(p?.partNumber);
    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > lastPart || seen.has(partNumber)) {
      return fail('bad part list: part numbers must be unique integers within the file');
    }
    if (typeof p.etag !== 'string' || !p.etag) return fail('bad part list: every part needs its etag');
    seen.add(partNumber);
    parts.push({ partNumber, etag: p.etag });
  }
  parts.sort((a, b) => a.partNumber - b.partNumber);
  return parts;
}

function expectedPartLength(size, chunk, partNumber) {
  const cipherChunk = chunk + GCM_TAG;
  const lastPart = Math.ceil(size / cipherChunk);
  if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > lastPart) return null;
  if (partNumber < lastPart) return cipherChunk;
  return size - (lastPart - 1) * cipherChunk;
}

async function revokeById(env, ctx, id, limit = 0) {
  await env.META.delete(`f:${id}`);
  await env.BUCKET.delete(id);
  if (env.COUNTER && limit > 0) {
    ctx.waitUntil(
      counterStub(env, id).fetch('https://counter/clear', { method: 'POST' })
        .catch(() => {}),
    );
  }
}

/**
 * Strongly consistent coordinator for one file request link. Keeps the guest
 * secret digest, pinned receiving key ID, limits, active reservations,
 * immutable commit records, receipts and pending cleanup inside transactional
 * storage.
 */
export class FileRequest {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  hasPendingWork(sessions, receipts, cleanup) {
    if (cleanup.length > 0) return true;
    for (const r of Object.values(receipts)) {
      if (r.deleteState === 'deleting' || (r.pendingRecord && r.deleteState !== 'deleted')) return true;
    }
    return false;
  }

  async scheduleNextAlarm({ fromAlarm = false } = {}) {
    await this.state.blockConcurrencyWhile(() => this.updateAlarm(fromAlarm));
  }

  async updateAlarm(fromAlarm) {
    const meta = await this.state.storage.get('meta');
    if (!meta) return;
    const now = Date.now();
    const sessions = (await this.state.storage.get('sessions')) || {};
    const receipts = (await this.state.storage.get('receipts')) || {};
    const cleanup = (await this.state.storage.get('cleanup')) || [];
    const candidates = [];

    for (const s of Object.values(sessions)) {
      if (s.state === 'open') {
        const idleAt = s.updated + REQ_SESSION_IDLE;
        candidates.push(idleAt > now ? idleAt : now + REQ_RETRY_DELAY);
      } else if (s.state === 'finalizing') {
        const leaseAt = Number.isFinite(s.leaseUntil) ? s.leaseUntil : s.updated + REQ_FINALIZE_LEASE;
        candidates.push(leaseAt > now ? leaseAt : now + REQ_RETRY_DELAY);
      }
    }
    if (meta.status === 'open') {
      candidates.push(meta.expires > now ? meta.expires : now + REQ_RETRY_DELAY);
    }
    if (this.hasPendingWork(sessions, receipts, cleanup)) {
      candidates.push(now + REQ_RETRY_DELAY);
    }
    const maxReceiptExp = Object.values(receipts)
      .filter((r) => !r.deleted && r.deleteState !== 'deleted')
      .reduce((max, r) => Math.max(max, r.expires), meta.expires);
    const purgeAt = maxReceiptExp + COUNTER_MARGIN;
    if (purgeAt > now) candidates.push(purgeAt);

    if (!candidates.length) {
      await this.state.storage.deleteAll();
      await this.state.storage.deleteAlarm?.();
      return;
    }
    const next = Math.max(Math.min(...candidates), now + 5000);
    const scheduled = fromAlarm ? null : await this.state.storage.getAlarm();
    if (scheduled === null || next < scheduled) await this.state.storage.setAlarm(next);
  }

  async abortMultipartBestEffort(fileId, uploadId) {
    if (!this.env?.BUCKET || !fileId) return true;
    try {
      if (uploadId) await this.env.BUCKET.resumeMultipartUpload(fileId, uploadId).abort().catch((err) => {
        if (!/no such upload|not found|404/i.test(String(err?.message || err))) throw err;
      });
      await this.env.META?.delete(`u:${fileId}`).catch(() => {});
      return true;
    } catch {
      return false;
    }
  }

  async removeObjectBestEffort(fileId, limit = 0) {
    if (!this.env?.BUCKET || !this.env?.META || !fileId) return false;
    try {
      await this.env.META.delete(`f:${fileId}`);
      await this.env.BUCKET.delete(fileId);
      if (this.env.COUNTER && limit > 0) {
        await counterStub(this.env, fileId).fetch('https://counter/clear', { method: 'POST' }).catch(() => {});
      }
      return true;
    } catch {
      return false;
    }
  }

  async drainCleanup(items) {
    if (!items.length) return [];
    const remaining = [];
    for (const item of items.slice(0, REQ_MAX_CLEANUP_BATCH)) {
      let ok = false;
      if (item.kind === 'object') ok = await this.removeObjectBestEffort(item.fileId, item.limit || 0);
      else ok = await this.abortMultipartBestEffort(item.fileId, item.uploadId);
      if (!ok) remaining.push(item);
    }
    return remaining.concat(items.slice(REQ_MAX_CLEANUP_BATCH));
  }

  usageOf(sessions, receipts, now) {
    let usedFiles = 0;
    let usedBytes = 0;
    let reservedFiles = 0;
    let reservedBytes = 0;
    let activeSessions = 0;
    for (const r of Object.values(receipts)) {
      usedFiles += 1;
      usedBytes += r.size;
    }
    for (const s of Object.values(sessions)) {
      if (s.state === 'open') {
        const stale = now - s.updated >= REQ_SESSION_IDLE || s.fileExpires <= now;
        if (!stale) {
          reservedFiles += 1;
          reservedBytes += s.size;
          activeSessions += 1;
        }
      } else if (s.state === 'finalizing') {
        const expiredLease = now >= (s.leaseUntil || (s.updated + REQ_FINALIZE_LEASE)) || s.fileExpires <= now;
        if (!expiredLease) {
          reservedFiles += 1;
          reservedBytes += s.size;
          activeSessions += 1;
        }
      }
    }
    return { usedFiles, usedBytes, reservedFiles, reservedBytes, activeSessions };
  }

  pruneState(meta, sessions, cleanup, now) {
    let changed = false;
    if (meta.status === 'open' && meta.expires <= now) {
      meta.status = 'expired';
      meta.expiredAt = meta.expiredAt || now;
      changed = true;
    }
    const newlyQueued = [];
    for (const [key, s] of Object.entries(sessions)) {
      const openStale = s.state === 'open' && (meta.status !== 'open' || now - s.updated >= REQ_SESSION_IDLE || s.fileExpires <= now);
      const finalizeExpired = s.state === 'finalizing' && (now >= (s.leaseUntil || (s.updated + REQ_FINALIZE_LEASE)) || s.fileExpires <= now);
      if (openStale) {
        newlyQueued.push({ kind: 'multipart', fileId: s.fileId, uploadId: s.uploadId });
        if (s.completionHash) newlyQueued.push({ kind: 'object', fileId: s.fileId });
        delete sessions[key];
        changed = true;
      } else if (finalizeExpired) {
        // R2 object may already exist if completion ran before dying; clean both.
        newlyQueued.push({ kind: 'multipart', fileId: s.fileId, uploadId: s.uploadId });
        newlyQueued.push({ kind: 'object', fileId: s.fileId, limit: meta.downloadLimit || 0 });
        delete sessions[key];
        changed = true;
      } else if (s.state === 'aborted') {
        delete sessions[key];
        changed = true;
      }
    }
    if (newlyQueued.length) cleanup.push(...newlyQueued);
    return { changed, newlyQueued };
  }

  async checkSecret(meta, secretHash) {
    if (!meta || typeof secretHash !== 'string' || secretHash.length !== 64 || meta.secretHash.length !== 64) return false;
    let diff = 0;
    for (let i = 0; i < 64; i++) diff |= secretHash.charCodeAt(i) ^ meta.secretHash.charCodeAt(i);
    return diff === 0;
  }

  async fetch(request) {
    const { pathname } = new URL(request.url);
    const body = request.method === 'POST' ? await request.json().catch(() => null) : null;
    const out = (data, status = 200) => new Response(JSON.stringify(data), {
      status,
      headers: { 'content-type': 'application/json; charset=utf-8' },
    });

    let immediateCleanup = [];
    let response;

    await this.state.blockConcurrencyWhile(async () => {
      const storage = this.state.storage;
      const now = Date.now();
      let meta = await storage.get('meta');
      const sessions = (await storage.get('sessions')) || {};
      const receipts = (await storage.get('receipts')) || {};
      const cleanup = (await storage.get('cleanup')) || [];

      if (pathname === '/create') {
        if (meta) { response = out({ error: 'request already exists' }, 409); return; }
        meta = {
          id: body.id,
          secretHash: body.secretHash,
          kid: body.kid,
          label: body.label,
          maxFiles: body.maxFiles,
          maxTotalBytes: body.maxTotalBytes,
          maxFileBytes: body.maxFileBytes,
          expires: body.expires,
          fileTtl: body.fileTtl,
          downloadLimit: body.downloadLimit,
          created: now,
          status: 'open',
        };
        await storage.put('meta', meta);
        await storage.put('sessions', {});
        await storage.put('receipts', {});
        await storage.put('cleanup', []);
        response = out({ meta });
        return;
      }

      if (!meta) { response = out({ error: 'request not found or expired' }, 404); return; }

      const pruned = this.pruneState(meta, sessions, cleanup, now);
      if (pruned.changed) {
        await storage.put('meta', meta);
        await storage.put('sessions', sessions);
        await storage.put('cleanup', cleanup);
        immediateCleanup = pruned.newlyQueued;
      }

      if (pathname === '/owner') {
        const usage = this.usageOf(sessions, receipts, now);
        const list = Object.values(receipts)
          .filter((r) => !r.deleted && r.deleteState !== 'deleted' && r.expires > now)
          .sort((a, b) => b.created - a.created)
          .map(({ pendingRecord, ...pub }) => pub);
        response = out({
          id: meta.id,
          label: meta.label,
          kid: meta.kid,
          status: meta.status,
          created: meta.created,
          expires: meta.expires,
          fileTtl: meta.fileTtl,
          downloadLimit: meta.downloadLimit,
          maxFiles: meta.maxFiles,
          maxTotalBytes: meta.maxTotalBytes,
          maxFileBytes: meta.maxFileBytes,
          usedFiles: usage.usedFiles,
          usedBytes: usage.usedBytes,
          reservedFiles: usage.reservedFiles,
          reservedBytes: usage.reservedBytes,
          receipts: list,
          now,
        });
        return;
      }

      if (pathname === '/close') {
        meta.status = 'closed';
        meta.closedAt = meta.closedAt || now;
        for (const [key, s] of Object.entries(sessions)) {
          if (s.state === 'open') {
            const item = { kind: 'multipart', fileId: s.fileId, uploadId: s.uploadId };
            cleanup.push(item);
            immediateCleanup.push(item);
            if (s.completionHash) cleanup.push({ kind: 'object', fileId: s.fileId });
            delete sessions[key];
          }
        }
        await storage.put('meta', meta);
        await storage.put('sessions', sessions);
        await storage.put('cleanup', cleanup);
        response = out({ ok: true, status: 'closed', aborted: immediateCleanup.length });
        return;
      }

      if (pathname === '/begin-delete') {
        const receipt = receipts[body?.fileId];
        if (!receipt || receipt.deleted || receipt.deleteState === 'deleted') {
          response = out({ error: 'file not found in this request' }, 404);
          return;
        }
        receipt.deleteState = 'deleting';
        await storage.put('receipts', receipts);
        response = out({ ok: true, fileId: receipt.fileId, limit: meta.downloadLimit || 0 });
        return;
      }

      if (pathname === '/finish-delete') {
        const receipt = receipts[body?.fileId];
        if (!receipt) { response = out({ error: 'file not found' }, 404); return; }
        receipt.deleteState = 'deleted';
        receipt.deleted = true;
        delete receipt.pendingRecord;
        await storage.put('receipts', receipts);
        response = out({ ok: true });
        return;
      }

      // Guest endpoints below all require a matching secret digest.
      if (!(await this.checkSecret(meta, body?.secretHash))) {
        response = out({ error: 'invalid request link' }, 403);
        return;
      }

      if (pathname === '/info') {
        const usage = this.usageOf(sessions, receipts, now);
        const status = meta.status !== 'open'
          ? meta.status
          : usage.usedFiles >= meta.maxFiles || usage.usedBytes >= meta.maxTotalBytes
            ? 'full'
            : 'open';
        response = out({
          id: meta.id,
          label: meta.label,
          kid: meta.kid,
          status,
          expires: meta.expires,
          fileTtl: meta.fileTtl,
          downloadLimit: meta.downloadLimit,
          maxFiles: meta.maxFiles,
          usedFiles: usage.usedFiles,
          reservedFiles: usage.reservedFiles,
          maxTotalBytes: meta.maxTotalBytes,
          usedBytes: usage.usedBytes,
          reservedBytes: usage.reservedBytes,
          maxFileBytes: meta.maxFileBytes,
          now,
        });
        return;
      }

      if (pathname === '/reserve') {
        // Idempotent init retry support: if the client retries after a lost /init
        // response with the same initKey and matching sessionHash, return the
        // existing session instead of consuming another slot.
        if (body.initKey && REQ_INIT_KEY.test(body.initKey)) {
          const existing = Object.values(sessions).find((s) => s.initKey === body.initKey);
          if (existing) {
            if (existing.size !== body.size || existing.chunk !== body.chunk
              || !(await this.checkSecret({ secretHash: existing.sessionHash }, body.sessionHash))) {
              response = out({ error: 'idempotency key conflict' }, 409); return;
            }
            if (existing.state === 'committed' && existing.receipt) {
              response = out({ ok: true, idempotent: true, fileId: existing.fileId, uploadId: existing.uploadId, fileExpires: existing.fileExpires, alreadyCommitted: true, receipt: existing.receipt });
              return;
            }
            if (existing.state === 'open' && !existing.uploadId) {
              response = out({ error: 'upload is being initialized' }, 429); return;
            }
            if (existing.state === 'open' && existing.uploadId) {
              response = out({ ok: true, idempotent: true, fileId: existing.fileId, uploadId: existing.uploadId, fileExpires: existing.fileExpires });
              return;
            }
          }
        }

        if (meta.status !== 'open') {
          response = out({ error: meta.status === 'closed' ? 'this file request has been closed' : 'this file request has expired' }, 410); return;
        }
        if (body.kid && body.kid !== meta.kid) {
          response = out({ error: 'receiving key does not match this request' }, 400); return;
        }
        const usage = this.usageOf(sessions, receipts, now);
        if (cleanup.length >= REQ_MAX_CLEANUP_BATCH || usage.activeSessions >= REQ_MAX_CONCURRENT) {
          response = out({ error: 'too many uploads in progress for this request; wait a moment and retry' }, 429); return;
        }
        if (usage.usedFiles + usage.reservedFiles + 1 > meta.maxFiles) {
          response = out({ error: 'this request has reached its file limit' }, 409); return;
        }
        if (body.size > meta.maxFileBytes) {
          response = out({ error: `file exceeds this request's per-file limit` }, 413); return;
        }
        if (usage.usedBytes + usage.reservedBytes + body.size > meta.maxTotalBytes) {
          response = out({ error: 'not enough space left in this request for that file' }, 413); return;
        }
        const fileExpires = Math.min(now + meta.fileTtl * 1000, meta.expires + meta.fileTtl * 1000);
        const session = {
          fileId: body.fileId,
          uploadId: null,
          initKey: body.initKey && REQ_INIT_KEY.test(body.initKey) ? body.initKey : null,
          sessionHash: body.sessionHash,
          size: body.size,
          chunk: body.chunk,
          fileExpires,
          created: now,
          updated: now,
          state: 'open',
        };
        sessions[body.fileId] = session;
        await storage.put('sessions', sessions);
        response = out({ ok: true, fileId: body.fileId, fileExpires });
        return;
      }

      if (pathname === '/attach-upload') {
        const s = sessions[body?.fileId];
        if (!s || s.state !== 'open') { response = out({ error: 'unknown upload session' }, 404); return; }
        s.uploadId = body.uploadId;
        s.updated = now;
        await storage.put('sessions', sessions);
        response = out({ ok: true });
        return;
      }

      if (pathname === '/release-reserve') {
        const s = sessions[body?.fileId];
        if (s && s.state === 'open' && !s.uploadId
          && (await this.checkSecret({ secretHash: s.sessionHash }, body?.sessionHash))) {
          delete sessions[body.fileId];
          await storage.put('sessions', sessions);
        }
        response = out({ ok: true });
        return;
      }

      if (pathname === '/check-part' && meta.status !== 'open') {
        response = out({ error: 'this file request is no longer accepting uploads' }, 410); return;
      }

      // Session-scoped guest operations below.
      const session = sessions[body?.fileId];
      if (!session || session.uploadId !== body?.uploadId
        || !(await this.checkSecret({ secretHash: session.sessionHash }, body?.sessionHash))) {
        response = out({ error: 'invalid upload session' }, 403);
        return;
      }

      if (pathname === '/check-part') {
        if (session.state !== 'open' || session.completionHash || session.fileExpires <= now) {
          response = out({ error: 'this upload session is no longer active' }, 410); return;
        }
        session.updated = now;
        await storage.put('sessions', sessions);
        response = out({ ok: true, size: session.size, chunk: session.chunk });
        return;
      }

      if (pathname === '/begin-finalize') {
        if (session.state === 'committed' && session.receipt) {
          if (body.completionHash && session.completionHash && body.completionHash !== session.completionHash) {
            response = out({ error: 'upload already finalized with different parameters' }, 409); return;
          }
          const rec = receipts[session.fileId];
          response = out({
            alreadyCommitted: true,
            receipt: session.receipt,
            published: Boolean(rec?.published),
            pendingPublication: Boolean(rec?.pendingRecord),
          });
          return;
        }
        if (meta.status !== 'open') {
          response = out({ error: 'this file request is no longer accepting uploads' }, 410); return;
        }
        if (session.state === 'aborted' || session.fileExpires <= now) {
          response = out({ error: 'this upload session has expired or was cancelled' }, 410); return;
        }
        if (session.completionHash && body.completionHash !== session.completionHash) {
          response = out({ error: 'finalization payload does not match previous attempt' }, 409); return;
        }
        // Only the current finalizer can release its claim for a matching retry.
        if (session.state === 'finalizing') {
          response = out({ error: 'finalization already in progress; retry shortly' }, 429);
          return;
        }
        session.state = 'finalizing';
        session.completionHash = body.completionHash || session.completionHash || null;
        session.leaseUntil = now + REQ_FINALIZE_LEASE;
        session.updated = now;
        await storage.put('sessions', sessions);
        response = out({
          ok: true,
          size: session.size,
          chunk: session.chunk,
          fileExpires: session.fileExpires,
          downloadLimit: meta.downloadLimit,
        });
        return;
      }

      if (pathname === '/revert-finalize') {
        if (session.state === 'finalizing' && body.completionHash === session.completionHash) {
          session.state = 'open';
          delete session.leaseUntil;
          if (body.invalidParts) delete session.completionHash;
          session.updated = now;
          await storage.put('sessions', sessions);
        }
        response = out({ ok: true });
        return;
      }

      if (pathname === '/commit') {
        if (session.state === 'committed' && session.receipt) {
          if (body.completionHash && session.completionHash && body.completionHash !== session.completionHash) {
            response = out({ error: 'upload already committed with different parameters' }, 409); return;
          }
          const rec = receipts[session.fileId];
          response = out({
            ok: true,
            receipt: session.receipt,
            alreadyCommitted: true,
            published: Boolean(rec?.published),
            pendingPublication: Boolean(rec?.pendingRecord),
          });
          return;
        }
        if (meta.status !== 'open' || session.state !== 'finalizing' || session.fileExpires <= now) {
          const item = { kind: 'object', fileId: session.fileId, limit: meta.downloadLimit || 0 };
          cleanup.push(item);
          immediateCleanup.push(item);
          delete sessions[session.fileId];
          await storage.put('sessions', sessions);
          await storage.put('cleanup', cleanup);
          response = out({ error: 'this file request closed before completion finished', discard: true }, 410);
          return;
        }
        if (body.completionHash && session.completionHash && body.completionHash !== session.completionHash) {
          response = out({ error: 'completion payload mismatch' }, 409); return;
        }
        const receipt = {
          fileId: session.fileId,
          size: session.size,
          created: session.created,
          expires: session.fileExpires,
          sealed: body.sealed,
          auth: Boolean(body.auth),
          protected: false,
          published: false,
          deleteState: 'live',
          deleted: false,
          pendingRecord: body.record,
        };
        receipts[session.fileId] = receipt;
        session.state = 'committed';
        session.receipt = { id: receipt.fileId, size: receipt.size, created: receipt.created, expires: receipt.expires };
        delete session.leaseUntil;
        session.updated = now;
        await storage.put('receipts', receipts);
        await storage.put('sessions', sessions);
        response = out({ ok: true, receipt: session.receipt });
        return;
      }

      if (pathname === '/publish') {
        const published = await this.publishReceipt(storage, receipts, session.fileId, now);
        response = published ? out({ ok: true }) : out({ error: 'could not publish delivery' }, 503);
        return;
      }

      if (pathname === '/abort') {
        if (session.state === 'open') {
          const item = { kind: 'multipart', fileId: session.fileId, uploadId: session.uploadId };
          cleanup.push(item);
          immediateCleanup.push(item);
          if (session.completionHash) cleanup.push({ kind: 'object', fileId: session.fileId });
          delete sessions[session.fileId];
          await storage.put('sessions', sessions);
          await storage.put('cleanup', cleanup);
        }
        response = out({ ok: true });
        return;
      }

      response = out({ error: 'not found' }, 404);
    });

    if (immediateCleanup.length) {
      const remaining = await this.drainCleanup(immediateCleanup);
      if (remaining.length < immediateCleanup.length) {
        const doneSet = new Set(immediateCleanup.filter((i) => !remaining.includes(i)).map((i) => `${i.kind}:${i.fileId}`));
        await this.state.blockConcurrencyWhile(async () => {
          const cur = (await this.state.storage.get('cleanup')) || [];
          const filtered = cur.filter((i) => !doneSet.has(`${i.kind}:${i.fileId}`));
          await this.state.storage.put('cleanup', filtered);
        });
      }
    }
    await this.scheduleNextAlarm();
    return response;
  }

  // Serialize publication with begin-delete so a late KV write cannot undo
  // a revocation. The committed receipt is already durable if KV fails.
  async publishReceipt(storage, receipts, fileId, now) {
    const receipt = receipts[fileId];
    if (!receipt?.pendingRecord || receipt.deleteState !== 'live') return true;
    if (receipt.expires > now) {
      try {
        await this.env.META.put(`f:${fileId}`, JSON.stringify(receipt.pendingRecord), {
          expirationTtl: ttlUntil(receipt.expires),
        });
      } catch {
        return false;
      }
      receipt.published = true;
    }
    delete receipt.pendingRecord;
    await storage.put('receipts', receipts);
    await this.env.META.delete(`u:${fileId}`).catch(() => {});
    return true;
  }

  async alarm() {
    const now = Date.now();
    let cleanupSnapshot = [];
    let toPublish = [];
    let toDelete = [];
    let purged = false;

    await this.state.blockConcurrencyWhile(async () => {
      const storage = this.state.storage;
      const meta = await storage.get('meta');
      if (!meta) return;
      const sessions = (await storage.get('sessions')) || {};
      const receipts = (await storage.get('receipts')) || {};
      const cleanup = (await storage.get('cleanup')) || [];

      const pruned = this.pruneState(meta, sessions, cleanup, now);
      if (pruned.changed) {
        await storage.put('meta', meta);
        await storage.put('sessions', sessions);
        await storage.put('cleanup', cleanup);
      }

      cleanupSnapshot = [...cleanup];
      for (const r of Object.values(receipts)) {
        if (r.deleteState === 'deleting') toDelete.push({ fileId: r.fileId, limit: meta.downloadLimit || 0 });
        else if (!r.published && r.pendingRecord && r.deleteState !== 'deleted') {
          toPublish.push(r.fileId);
        }
      }

      const maxReceiptExp = Object.values(receipts)
        .filter((r) => !r.deleted && r.deleteState !== 'deleted')
        .reduce((max, r) => Math.max(max, r.expires), meta.expires);
      if (now >= maxReceiptExp + COUNTER_MARGIN && !this.hasPendingWork(sessions, receipts, cleanup)) {
        await storage.deleteAll();
        purged = true;
      }
    });

    if (purged) return;

    // Retry pending multipart/object cleanups.
    if (cleanupSnapshot.length) {
      const remaining = await this.drainCleanup(cleanupSnapshot);
      const doneKeys = new Set(cleanupSnapshot.filter((i) => !remaining.includes(i)).map((i) => `${i.kind}:${i.fileId}`));
      if (doneKeys.size) {
        await this.state.blockConcurrencyWhile(async () => {
          const cur = (await this.state.storage.get('cleanup')) || [];
          await this.state.storage.put('cleanup', cur.filter((i) => !doneKeys.has(`${i.kind}:${i.fileId}`)));
        });
      }
    }

    for (const fileId of toPublish) {
      await this.state.blockConcurrencyWhile(async () => {
        const storage = this.state.storage;
        const receipts = (await storage.get('receipts')) || {};
        await this.publishReceipt(storage, receipts, fileId, Date.now());
      });
    }

    // Retry owner-initiated deletions.
    for (const item of toDelete) {
      const ok = await this.removeObjectBestEffort(item.fileId, item.limit);
      if (ok) {
        await this.state.blockConcurrencyWhile(async () => {
          const receipts = (await this.state.storage.get('receipts')) || {};
          if (receipts[item.fileId]) {
            receipts[item.fileId].deleteState = 'deleted';
            receipts[item.fileId].deleted = true;
            delete receipts[item.fileId].pendingRecord;
            await this.state.storage.put('receipts', receipts);
          }
        });
      }
    }

    // Let setAlarm errors propagate so Cloudflare retries the alarm properly.
    await this.scheduleNextAlarm({ fromAlarm: true });
  }
}

/**
 * Atomically spends one download of a limited share in its DownloadCounter.
 * Resolves to { ok, count }; ok false means the limit is already reached.
 */
async function claimDownload(env, record) {
  const response = await counterStub(env, record.id).fetch('https://counter/claim', {
    method: 'POST',
    body: JSON.stringify({ limit: record.limit, seed: record.downloads, expires: record.expires }),
  });
  if (!response.ok) throw new Error(`download counter answered ${response.status}`);
  return response.json();
}

/**
 * Optional strongly consistent download counter, one object per share id.
 * Only used when the COUNTER binding exists (see wrangler.toml): KV is
 * eventually consistent, so without it two downloads racing on a one-read
 * link in different locations can both be served. Every claim takes the
 * higher of its own count and the KV record's, so links created before the
 * binding keep what they have left, and downloads counted only in KV while the
 * binding was removed still count when it comes back.
 */
export class DownloadCounter {
  constructor(state) {
    this.state = state;
  }

  async fetch(request) {
    const { pathname } = new URL(request.url);
    const storage = this.state.storage;
    if (request.method === 'POST' && pathname === '/clear') {
      await storage.deleteAlarm();
      await storage.deleteAll();
      return new Response(JSON.stringify({ ok: true }));
    }
    if (request.method !== 'POST' || pathname !== '/claim') return new Response('not found', { status: 404 });

    const body = await request.json().catch(() => null);
    const limit = Number(body?.limit);
    const seed = Number(body?.seed);
    const expires = Number(body?.expires);
    if (!Number.isSafeInteger(limit) || limit < 1 || !Number.isFinite(expires)) {
      return new Response(JSON.stringify({ error: 'bad claim' }), { status: 400 });
    }

    // Read, decide and write as one step: no other claim runs in between.
    const result = await this.state.blockConcurrencyWhile(async () => {
      const stored = await storage.get('count');
      if (stored === undefined) await storage.setAlarm(expires + COUNTER_MARGIN);
      // Always take the larger of this object's count and the KV record's:
      // downloads served while the binding was removed are counted only in
      // KV, and KV can only lag this object while the binding exists.
      const seeded = Number.isSafeInteger(seed) && seed > 0 ? Math.min(seed, limit) : 0;
      let count = Math.max(Number.isSafeInteger(stored) ? stored : 0, seeded);
      if (count >= limit) {
        if (count !== stored) await storage.put('count', count);
        return { ok: false, count };
      }
      count += 1;
      await storage.put('count', count);
      return { ok: true, count };
    });
    return new Response(JSON.stringify(result));
  }

  // The share has expired: nothing will ask about it again.
  async alarm() {
    await this.state.storage.deleteAll();
  }
}

/* ------------------------------------------------------------------- api */

async function loadRecord(env, id) {
  if (!validId(id)) return null;
  const record = await env.META.get(`f:${id}`, 'json');
  if (!record) return null;
  // Expired: KV's own expirationTtl removes the record and the object's
  // customMetadata.expires gets it swept, so a read path writes nothing.
  if (record.expires <= Date.now()) return null;
  return record;
}

async function uploadInit(request, env) {
  if (!(await authorized(request, env))) return denied(env);
  if (await throttled(request, env, 'UPLOAD_LIMIT')) return fail('too many uploads, slow down', 429);

  const body = await request.json().catch(() => null);
  if (!body) return fail('bad request');

  const checked = checkUploadParams(body, env);
  if (checked instanceof Response) return checked;
  const { size, chunk } = checked;

  const ttl = Math.min(Math.max(Math.trunc(Number(body.ttl)) || 86400, 60), MAX_TTL);
  // A garbled limit used to become "unlimited". Absent or null (what older CLI
  // copies send for a bad --limit) still means unlimited; anything else must be
  // a number, numeric strings included. Older CLI copies send --limit
  // unchecked, so their fractions are truncated and their negative numbers
  // (`--limit -1`) still mean unlimited, as they always did. Current clients
  // refuse a negative limit before sending it.
  if (body.limit != null) {
    const n = Number(body.limit);
    if (!Number.isFinite(n)) return fail('bad limit: use a non-negative integer, 0 for unlimited');
    if (n < 0) console.warn(JSON.stringify({ ev: 'compat', warning: 'negative download limit treated as unlimited' }));
  }
  const limit = Math.min(Math.max(Math.trunc(Number(body.limit)) || 0, 0), 1e6); // 0 = unlimited

  const id = randomId();
  const expires = Date.now() + ttl * 1000;
  const multipart = await env.BUCKET.createMultipartUpload(id, {
    httpMetadata: { contentType: 'application/octet-stream' },
    customMetadata: { expires: String(expires) },
  });

  try {
    await env.META.put(
      `u:${id}`,
      JSON.stringify({ id, size, chunk, ttl, expires, limit, uploadId: multipart.uploadId }),
      { metadata: { created: Date.now() }, expirationTtl: PENDING_TTL },
    );
  } catch (err) {
    // Without the record the sweep could never find this upload to abort it.
    await multipart.abort().catch(() => {});
    throw err;
  }

  return json({ id, uploadId: multipart.uploadId });
}

async function uploadPart(request, env, url) {
  if (!(await authorized(request, env))) return denied(env);

  const id = url.searchParams.get('id');
  const uploadId = url.searchParams.get('uploadId');
  const partNumber = Number(url.searchParams.get('part'));
  if (!validId(id) || !uploadId) return fail('bad part request');
  if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > MAX_PARTS) return fail('bad part number');

  const pending = await env.META.get(`u:${id}`, 'json');
  if (!pending || pending.uploadId !== uploadId) return fail('unknown upload', 404);

  // Bound what a client can push: no part past the declared end of the file,
  // and no part larger than one encrypted chunk.
  const cipherChunk = pending.chunk + GCM_TAG;
  if (partNumber > Math.ceil(pending.size / cipherChunk)) return fail('part out of range');
  // Refuse before buffering when the client says up front it is too big.
  // Chunked bodies carry no length, so the check after reading stays.
  const declared = request.headers.get('content-length');
  if (declared !== null && Number(declared) > cipherChunk) return fail('bad part size', 413);

  const bytes = await request.arrayBuffer();
  if (bytes.byteLength === 0 || bytes.byteLength > cipherChunk) return fail('bad part size', 413);

  const part = await env.BUCKET.resumeMultipartUpload(id, uploadId).uploadPart(partNumber, bytes);
  return json({ partNumber: part.partNumber, etag: part.etag });
}

async function uploadComplete(request, env, ctx, url) {
  if (!(await authorized(request, env))) return denied(env);

  const body = await request.json().catch(() => null);
  if (!body || !validId(body.id) || !Array.isArray(body.parts) || !body.parts.length) return fail('bad request');
  const headerErr = checkHeaderAndAuth(body);
  if (headerErr) return headerErr;

  const pending = await env.META.get(`u:${body.id}`, 'json');
  if (!pending || pending.uploadId !== body.uploadId) return fail('unknown upload', 404);

  const lastPart = Math.ceil(pending.size / (pending.chunk + GCM_TAG));
  const parts = checkPartList(body.parts, lastPart);
  if (parts instanceof Response) return parts;

  const multipart = env.BUCKET.resumeMultipartUpload(pending.id, pending.uploadId);

  // The expiry clock starts at init. An upload that outlasted it would hand
  // back a link that is already dead.
  if (pending.expires <= Date.now()) {
    await multipart.abort().catch(() => {});
    await env.META.delete(`u:${pending.id}`);
    return fail('the upload took longer than the chosen expiry, so the link would already be dead; upload again with a longer expiry', 410);
  }

  const object = await multipart.complete(parts);
  if (typeof object?.size === 'number' && object.size !== pending.size) {
    await env.BUCKET.delete(pending.id);
    await env.META.delete(`u:${pending.id}`);
    return fail('uploaded size does not match declared size');
  }

  const deleteToken = randomId(32);
  const record = {
    id: pending.id,
    size: pending.size,
    chunk: pending.chunk,
    header: body.header,          // AES-GCM blob: filename + media type
    protected: Boolean(body.protected),
    created: Date.now(),
    expires: pending.expires,
    limit: pending.limit,
    downloads: 0,
    del: await sha256(deleteToken),
  };
  if (body.auth != null) record.auth = body.auth; // base64url(sha256(authKey)), see downloadAuth

  try {
    await env.META.put(`f:${pending.id}`, JSON.stringify(record), { expirationTtl: ttlUntil(record.expires) });
  } catch (err) {
    // No record means no link: drop the bytes rather than orphan them, and
    // say so in a way the client can act on.
    logError(request, err, { step: 'complete' });
    await env.BUCKET.delete(pending.id).catch(() => {});
    ctx.waitUntil(env.META.delete(`u:${pending.id}`).catch(() => {}));
    return fail('could not save the share; please upload again', 503);
  }
  ctx.waitUntil(env.META.delete(`u:${pending.id}`).catch((err) => logError(request, err, { step: 'complete' })));

  return json({
    id: record.id,
    url: new URL(`/f/${record.id}`, url).toString(),
    expires: record.expires,
    deleteToken,
  });
}

async function uploadAbort(request, env) {
  if (!(await authorized(request, env))) return denied(env);

  const body = await request.json().catch(() => null);
  if (!body || !validId(body.id)) return fail('bad request');

  const pending = await env.META.get(`u:${body.id}`, 'json');
  if (pending && pending.uploadId === body.uploadId) {
    await env.BUCKET.resumeMultipartUpload(body.id, body.uploadId).abort().catch(() => {});
    await env.META.delete(`u:${body.id}`);
  }
  return json({ ok: true });
}

/** Everything the share page needs. None of it is readable without the link key. */
async function meta(env, id) {
  const record = await loadRecord(env, id);
  if (!record) return fail('not found or expired', 404);
  return json({
    id: record.id,
    size: record.size,
    chunk: record.chunk,
    header: record.header,
    protected: record.protected,
    expires: record.expires,
    remaining: record.limit ? Math.max(record.limit - record.downloads, 0) : null,
    now: Date.now(), // lets clients correct `expires` for their own clock skew
    auth: Boolean(record.auth), // downloads should send x-ef-auth
  });
}

async function download(request, env, ctx, id) {
  // HEAD only asks whether the link is live: it must not spend a read, and
  // it has no reason to open the object body or honour a range.
  const head = request.method === 'HEAD';
  const range = head ? undefined : parseRange(request.headers.get('range'));
  const resuming = Boolean(range) && request.headers.has('x-resume-ticket');
  if (range && validId(id)) {
    const resumed = await resumeDownload(request, env, id, range);
    if (resumed) return resumed;
  }

  const record = await loadRecord(env, id);
  if (!record) return fail('not found or expired', 404);
  // Spent, but a stale KV read in this location has not caught up with the burn.
  if (record.limit > 0 && record.downloads >= record.limit) return fail('not found or expired', 404);
  // A resume whose ticket did not verify (expired, rotated token, refused
  // under enforce): counting it would quietly spend another download while
  // the client takes the answer as its continuation. Unlimited shares are
  // never counted, so they just serve the range.
  if (resuming && record.limit > 0) return ticketRefused();

  // Refusals before this point and in the next few lines spend nothing.
  const auth = await downloadAuth(request, env, record);
  if (auth instanceof Response) return auth;
  let span = null;
  if (range !== undefined) {
    span = rangeSpan(range, record.size);
    if (!span) return unsatisfiable(record.size);
  }
  // Minted up front so nothing can fail between opening the body and returning it.
  const ticket = head ? null : await issueTicket(env, {
    id: record.id,
    s: record.size,
    a: auth,
    end: Math.min(Date.now() + RESUME_SPAN, record.expires + TICKET_TTL),
    c: record.chunk + GCM_TAG,
    o: span ? span.offset : 0,
  });

  // Opened before anything is counted: a failed R2 read spends nothing.
  const object = head
    ? await env.BUCKET.head(record.id)
    : await env.BUCKET.get(record.id, span ? { range: { offset: span.offset, length: span.length } } : undefined);
  if (!object) {
    await env.META.delete(`f:${id}`);
    return fail('not found or expired', 404);
  }

  // Unlimited shares are never counted: nothing reads the number, and a KV
  // write per download would let one link holder drain the write quota.
  if (!head && record.limit > 0) {
    let claimed = false;
    try {
      if (env.COUNTER) {
        // The authoritative count. KV still gets the burn and the new number
        // below, for meta and for deploys without the binding.
        const claim = await claimDownload(env, record);
        if (!claim.ok) {
          await object.body?.cancel().catch(() => {});
          return fail('not found or expired', 404);
        }
        record.downloads = claim.count;
        claimed = true;
      } else {
        record.downloads += 1;
      }
      if (record.downloads >= record.limit) {
        // Kill the link before the first byte goes out; the sweep reclaims the
        // bytes after a grace period, so the object is never deleted out from
        // under this response while it streams.
        await env.META.delete(`f:${id}`);
        await putTombstone(env, id);
      } else {
        ctx.waitUntil(
          env.META.put(`f:${id}`, JSON.stringify(record), { expirationTtl: ttlUntil(record.expires) })
            .catch((err) => logError(request, err, { step: 'count' })),
        );
      }
    } catch (err) {
      if (!claimed) {
        // Fail closed: without the counter, a burn that did not land must not
        // serve the bytes; a counter that did not answer spent nothing.
        await object.body?.cancel().catch(() => {});
        throw err;
      }
      // The counter has already spent this download and refuses any more, so
      // serve it rather than burn a view for nothing. KV catches up on the
      // next count; without a tombstone the object goes at its expiry.
      logError(request, err, { step: 'burn' });
    }
  }

  return fileResponse(record.id, object, {
    head,
    span,
    ticket,
    remaining: record.limit ? String(Math.max(record.limit - record.downloads, 0)) : 'unlimited',
  });
}

async function revoke(request, env, ctx, id) {
  const record = await loadRecord(env, id);
  if (!record) return fail('not found or expired', 404);

  const token = request.headers.get('x-delete-token') || '';
  if (!token || !(await secretEquals(record.del, await sha256(token)))) return fail('bad delete token', 403);

  await revokeById(env, ctx, id, record.limit);
  return json({ ok: true });
}

/* ---------------------------------------------------------- file requests */

async function callDO(env, requestId, pathname, payload = null) {
  const res = await requestStub(env, requestId).fetch(new Request(`https://request${pathname}`, {
    method: payload ? 'POST' : 'GET',
    ...(payload ? { body: JSON.stringify(payload), headers: { 'content-type': 'application/json' } } : {}),
  }));
  const data = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, data };
}

function requestsUnavailable(env) {
  if (!requestsEnabled(env)) {
    return fail('file requests are disabled: configure the REQUESTS Durable Object binding in wrangler.toml', 503);
  }
  return null;
}

async function createRequest(request, env) {
  if (!(await authorized(request, env))) return denied(env);
  if (await throttled(request, env, 'UPLOAD_LIMIT')) return fail('too many requests, slow down', 429);
  const off = requestsUnavailable(env);
  if (off) return off;

  const body = await request.json().catch(() => null);
  if (!body) return fail('bad request');

  const id = validId(body.id) ? body.id : randomId();
  const secretHash = typeof body.secretHash === 'string' && /^[0-9a-f]{64}$/.test(body.secretHash)
    ? body.secretHash
    : await hashSecretHex(body.secret);
  if (!secretHash) return fail('secretHash or 32-byte base64url secret required');
  if (typeof body.kid !== 'string' || !KID_SHAPE.test(body.kid)) return fail('valid receiving key id (kid) required');

  const label = typeof body.label === 'string' ? body.label.trim().slice(0, 80) : '';
  const ttl = Math.min(Math.max(Math.trunc(Number(body.ttl)) || 86400, 60), MAX_TTL);
  const fileTtl = Math.min(Math.max(Math.trunc(Number(body.fileTtl)) || ttl, 60), MAX_TTL);
  const maxFiles = Math.min(Math.max(Math.trunc(Number(body.maxFiles)) || REQ_DEFAULT_FILES, 1), REQ_MAX_FILES_CAP);
  const instanceCap = maxBytes(env);
  const rawTotal = Number(body.maxTotalBytes);
  const maxTotalBytes = Number.isSafeInteger(rawTotal) && rawTotal > 0
    ? Math.min(rawTotal, instanceCap * maxFiles)
    : Math.min(REQ_DEFAULT_TOTAL_BYTES, instanceCap * maxFiles);
  const maxFileBytes = Math.min(instanceCap, maxTotalBytes);
  const downloadLimit = body.downloadLimit != null
    ? Math.min(Math.max(Math.trunc(Number(body.downloadLimit)) || 0, 0), 1e6)
    : 0;
  const expires = Date.now() + ttl * 1000;

  const out = await callDO(env, id, '/create', {
    id, secretHash, kid: body.kid, label, maxFiles, maxTotalBytes, maxFileBytes, expires, fileTtl, downloadLimit,
  });
  if (!out.ok) return fail(out.data.error || 'could not create request', out.status);
  return json({
    id,
    label,
    kid: body.kid,
    expires,
    fileTtl,
    maxFiles,
    maxTotalBytes,
    maxFileBytes,
    downloadLimit,
    status: 'open',
  }, 201);
}

async function getOwnerRequest(request, env, id) {
  if (!(await authorized(request, env))) return denied(env);
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const out = await callDO(env, id, '/owner', {});
  return json(out.data, out.status);
}

async function closeOwnerRequest(request, env, id) {
  if (!(await authorized(request, env))) return denied(env);
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const out = await callDO(env, id, '/close', {});
  if (!out.ok) return fail(out.data.error || 'could not close request', out.status);
  return json({ ok: true, status: 'closed' });
}

async function deleteRequestFile(request, env, ctx, id, fileId) {
  if (!(await authorized(request, env))) return denied(env);
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id) || !validId(fileId)) return fail('not found', 404);
  const out = await callDO(env, id, '/begin-delete', { fileId });
  if (!out.ok) return fail(out.data.error || 'file not found', out.status);
  // Only mark deleted after BOTH KV and R2 removals succeed; otherwise the
  // receipt stays in 'deleting' state so retries and alarms finish revocation.
  await revokeById(env, ctx, fileId, out.data.limit || 0);
  await callDO(env, id, '/finish-delete', { fileId });
  return json({ ok: true });
}

async function guestSecretHash(request) {
  return hashSecretHex(request.headers.get('x-request-secret'));
}

async function guestSessionHash(request) {
  return hashSecretHex(request.headers.get('x-request-session'));
}

async function guestRequestInfo(request, env, id) {
  if (await throttled(request, env, 'DOWNLOAD_LIMIT', 'DOWNLOAD_LIMIT:req')) return fail('too many requests', 429);
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const secretHash = await guestSecretHash(request);
  if (!secretHash) return fail('invalid request link', 403);
  const out = await callDO(env, id, '/info', { secretHash });
  return json(out.data, out.status);
}

async function guestRequestInit(request, env, id) {
  if (await throttled(request, env, 'UPLOAD_LIMIT')) return fail('too many uploads, slow down', 429);
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const secretHash = await guestSecretHash(request);
  if (!secretHash) return fail('invalid request link', 403);

  const body = await request.json().catch(() => null);
  if (!body) return fail('bad request');
  const checked = checkUploadParams(body, env);
  if (checked instanceof Response) return checked;
  const { size, chunk } = checked;

  const initKey = typeof body.initKey === 'string' && REQ_INIT_KEY.test(body.initKey) ? body.initKey : undefined;
  const clientSession = typeof body.session === 'string' && AUTH_SHAPE.test(body.session) ? body.session : null;
  const session = clientSession || b64url(crypto.getRandomValues(new Uint8Array(32)));
  const sessionHash = await sha256(session);
  const fileId = randomId();

  const reserveParams = {
    secretHash, fileId, sessionHash, initKey, size, chunk,
    kid: typeof body.kid === 'string' && KID_SHAPE.test(body.kid) ? body.kid : undefined,
  };
  const reserved = await callDO(env, id, '/reserve', reserveParams).catch(async (err) => {
    await callDO(env, id, '/release-reserve', { secretHash, fileId, sessionHash }).catch(() => {});
    throw err;
  });
  if (!reserved.ok) return fail(reserved.data.error || 'upload rejected', reserved.status);
  if (reserved.data.idempotent) {
    return json({
      id: reserved.data.fileId,
      uploadId: reserved.data.uploadId,
      session,
      expires: reserved.data.fileExpires,
      alreadyCommitted: Boolean(reserved.data.alreadyCommitted),
      ...(reserved.data.receipt ? { receipt: reserved.data.receipt } : {}),
    });
  }

  const { fileExpires } = reserved.data;
  let multipart = null;
  try {
    multipart = await env.BUCKET.createMultipartUpload(fileId, {
      httpMetadata: { contentType: 'application/octet-stream' },
      customMetadata: { expires: String(fileExpires) },
    });
    await env.META.put(
      `u:${fileId}`,
      JSON.stringify({ id: fileId, size, chunk, ttl: ttlUntil(fileExpires), expires: fileExpires, limit: 0, uploadId: multipart.uploadId, requestId: id }),
      { metadata: { created: Date.now() }, expirationTtl: PENDING_TTL },
    );
    const attached = await callDO(env, id, '/attach-upload', { secretHash, fileId, sessionHash, uploadId: multipart.uploadId });
    if (!attached.ok) throw new Error(attached.data.error || 'failed to attach upload');
  } catch (err) {
    if (multipart) {
      await multipart.abort().catch(() => {});
      await env.META.delete(`u:${fileId}`).catch(() => {});
      await callDO(env, id, '/abort', { secretHash, fileId, sessionHash, uploadId: multipart.uploadId }).catch(() => {});
    }
    await callDO(env, id, '/release-reserve', { secretHash, fileId, sessionHash }).catch(() => {});
    throw err;
  }

  return json({ id: fileId, uploadId: multipart.uploadId, session, expires: fileExpires });
}

async function guestRequestPart(request, env, url, id) {
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const secretHash = await guestSecretHash(request);
  const sessionHash = await guestSessionHash(request);
  if (!secretHash || !sessionHash) return fail('invalid upload credentials', 403);

  const fileId = url.searchParams.get('id');
  const uploadId = url.searchParams.get('uploadId');
  const partNumber = Number(url.searchParams.get('part'));
  if (!validId(fileId) || !uploadId) return fail('bad part request');
  if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > MAX_PARTS) return fail('bad part number');

  const check = await callDO(env, id, '/check-part', { secretHash, sessionHash, fileId, uploadId });
  if (!check.ok) return fail(check.data.error || 'upload rejected', check.status);

  const expectedLen = expectedPartLength(check.data.size, check.data.chunk, partNumber);
  if (expectedLen === null) return fail('part out of range');
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isSafeInteger(n) || n !== expectedLen) return fail('bad part size', 413);
  }

  // Stream with a strict byte ceiling so chunked bodies cannot bypass expectedLen.
  const reader = request.body?.getReader();
  if (!reader) return fail('empty part', 400);
  const buf = new Uint8Array(expectedLen);
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (total + value.byteLength > expectedLen) {
      await reader.cancel().catch(() => {});
      return fail('bad part size', 413);
    }
    buf.set(value, total);
    total += value.byteLength;
  }
  if (total !== expectedLen) return fail('bad part size', 400);

  const part = await env.BUCKET.resumeMultipartUpload(fileId, uploadId).uploadPart(partNumber, buf);
  return json({ partNumber: part.partNumber, etag: part.etag });
}

async function guestRequestComplete(request, env, ctx, id) {
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const secretHash = await guestSecretHash(request);
  const sessionHash = await guestSessionHash(request);
  if (!secretHash || !sessionHash) return fail('invalid upload credentials', 403);

  const body = await request.json().catch(() => null);
  if (!body || !validId(body.id) || !body.uploadId || !Array.isArray(body.parts) || !body.parts.length) return fail('bad request');
  const headerErr = checkHeaderAndAuth(body);
  if (headerErr) return headerErr;
  const sealedKid = parseSealedKid(body.sealed);
  if (!sealedKid) return fail('a valid single-recipient sealed fragment is required');

  const info = await callDO(env, id, '/info', { secretHash });
  if (!info.ok) return fail(info.data.error || 'invalid request link', info.status);
  if (sealedKid !== info.data.kid) return fail('sealed fragment does not match this request receiving key', 400);

  const canonicalParts = [...body.parts]
    .map((p) => ({ partNumber: Number(p?.partNumber), etag: String(p?.etag || '') }))
    .sort((a, b) => a.partNumber - b.partNumber);
  const completionHash = await sha256(JSON.stringify({
    parts: canonicalParts,
    header: body.header,
    sealed: body.sealed,
    auth: body.auth ?? null,
  }));

  const begin = await callDO(env, id, '/begin-finalize', {
    secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId, completionHash,
  });
  if (!begin.ok) return fail(begin.data.error || 'cannot complete upload', begin.status);
  if (begin.data.alreadyCommitted) {
    if (begin.data.pendingPublication) {
      const published = await callDO(env, id, '/publish', { secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId });
      if (!published.ok) return fail('could not publish delivery', 503);
    }
    return json({ receipt: begin.data.receipt });
  }

  const claim = { secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId, completionHash };
  const releaseClaim = (invalidParts = false) =>
    callDO(env, id, '/revert-finalize', { ...claim, invalidParts }).catch(() => {});
  const { size, chunk, fileExpires, downloadLimit } = begin.data;
  const lastPart = Math.ceil(size / (chunk + GCM_TAG));
  const parts = checkPartList(body.parts, lastPart);
  if (parts instanceof Response) {
    await releaseClaim(true);
    return parts;
  }

  if (fileExpires <= Date.now()) {
    await env.BUCKET.resumeMultipartUpload(body.id, body.uploadId).abort().catch(() => {});
    await env.META.delete(`u:${body.id}`).catch(() => {});
    await callDO(env, id, '/abort', { secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId }).catch(() => {});
    return fail('this upload took too long and expired before finishing', 410);
  }

  let object;
  try {
    object = await env.BUCKET.resumeMultipartUpload(body.id, body.uploadId).complete(parts);
  } catch (err) {
    object = await env.BUCKET.head(body.id).catch(() => null);
    if (!object) {
      await releaseClaim();
      throw err;
    }
  }

  if (typeof object?.size === 'number' && object.size !== size) {
    await env.BUCKET.delete(body.id).catch(() => {});
    await env.META.delete(`u:${body.id}`).catch(() => {});
    await callDO(env, id, '/abort', { secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId }).catch(() => {});
    return fail('uploaded size does not match declared size');
  }

  const deleteToken = randomId(32);
  const record = {
    id: body.id,
    size,
    chunk,
    header: body.header,
    protected: false,
    created: Date.now(),
    expires: fileExpires,
    limit: downloadLimit || 0,
    downloads: 0,
    del: await sha256(deleteToken),
  };
  if (body.auth != null) record.auth = body.auth;

  // Commit in the Durable Object BEFORE writing KV f:<id> so an uncommitted
  // delivery can never become downloadable if close/expiry wins the race.
  const committed = await callDO(env, id, '/commit', {
    secretHash,
    sessionHash,
    fileId: body.id,
    uploadId: body.uploadId,
    completionHash,
    sealed: body.sealed,
    auth: Boolean(body.auth),
    record,
  }).catch(async (err) => {
    await releaseClaim();
    throw err;
  });
  if (!committed.ok) {
    if (committed.status >= 500) await releaseClaim();
    if (committed.status === 410 || committed.status === 403) {
      await env.BUCKET.delete(body.id).catch(() => {});
      ctx.waitUntil(env.META.delete(`u:${body.id}`).catch(() => {}));
    }
    return fail(committed.data.error || 'this file request closed before completion', committed.status);
  }

  const published = await callDO(env, id, '/publish', { secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId });
  if (!published.ok) return fail('could not publish delivery', 503);
  return json({ receipt: committed.data.receipt });
}

async function guestRequestAbort(request, env, id) {
  const off = requestsUnavailable(env);
  if (off) return off;
  if (!validId(id)) return fail('not found', 404);
  const secretHash = await guestSecretHash(request);
  const sessionHash = await guestSessionHash(request);
  if (!secretHash || !sessionHash) return fail('invalid upload credentials', 403);

  const body = await request.json().catch(() => null);
  if (!body || !validId(body.id) || !body.uploadId) return fail('bad request');

  const aborted = await callDO(env, id, '/abort', { secretHash, sessionHash, fileId: body.id, uploadId: body.uploadId });
  return json(aborted.data, aborted.status);
}

async function handleApi(request, env, ctx, url) {
  const path = url.pathname.slice(4); // strip "/api"
  const method = request.method;

  if (method === 'GET' && path === '/config') {
    return json({
      maxSizeMB: maxSizeMB(env),
      configured: Boolean(env.UPLOAD_TOKEN),
      brand: getBrandConfig(env),
      downloadAuth: authEnforced(env) ? 'enforce' : 'optional',
      requestsEnabled: requestsEnabled(env),
      requestDefaults: {
        maxFiles: REQ_DEFAULT_FILES,
        maxTotalBytes: REQ_DEFAULT_TOTAL_BYTES,
        ttl: 86400,
        fileTtl: 86400,
      },
    });
  }
  // Lets the UI unlock without starting an upload. Rate-limited like uploads,
  // and it reveals nothing beyond whether the presented token is the right one.
  if (method === 'GET' && path === '/auth') {
    if (await throttled(request, env, 'UPLOAD_LIMIT')) return fail('too many attempts', 429);
    return (await authorized(request, env)) ? json({ ok: true }) : denied(env);
  }

  const broken = misconfigured(env, ['META', 'BUCKET']);
  if (broken) return broken;

  if (method === 'POST' && path === '/upload/init') return uploadInit(request, env);
  if (method === 'PUT' && path === '/upload/part') return uploadPart(request, env, url);
  if (method === 'POST' && path === '/upload/complete') return uploadComplete(request, env, ctx, url);
  if (method === 'POST' && path === '/upload/abort') return uploadAbort(request, env);

  if (method === 'POST' && path === '/requests') return createRequest(request, env);
  const reqOwner = path.match(/^\/requests\/([^/]+)$/);
  if (reqOwner && method === 'GET') return getOwnerRequest(request, env, reqOwner[1]);
  const reqClose = path.match(/^\/requests\/([^/]+)\/close$/);
  if (reqClose && method === 'POST') return closeOwnerRequest(request, env, reqClose[1]);
  const reqDelFile = path.match(/^\/requests\/([^/]+)\/files\/([^/]+)$/);
  if (reqDelFile && method === 'DELETE') return deleteRequestFile(request, env, ctx, reqDelFile[1], reqDelFile[2]);

  const reqInfo = path.match(/^\/requests\/([^/]+)\/info$/);
  if (reqInfo && method === 'GET') return guestRequestInfo(request, env, reqInfo[1]);
  const reqInit = path.match(/^\/requests\/([^/]+)\/init$/);
  if (reqInit && method === 'POST') return guestRequestInit(request, env, reqInit[1]);
  const reqPart = path.match(/^\/requests\/([^/]+)\/part$/);
  if (reqPart && method === 'PUT') return guestRequestPart(request, env, url, reqPart[1]);
  const reqComplete = path.match(/^\/requests\/([^/]+)\/complete$/);
  if (reqComplete && method === 'POST') return guestRequestComplete(request, env, ctx, reqComplete[1]);
  const reqAbort = path.match(/^\/requests\/([^/]+)\/abort$/);
  if (reqAbort && method === 'POST') return guestRequestAbort(request, env, reqAbort[1]);

  const file = path.match(/^\/f\/([^/]+)$/);
  if (file && method === 'GET') {
    // Same binding as downloads but its own counter, so the share page's
    // meta + download pair does not halve anyone's existing download budget.
    if (await throttled(request, env, 'DOWNLOAD_LIMIT', 'DOWNLOAD_LIMIT:meta')) return fail('too many requests', 429);
    return meta(env, file[1]);
  }
  // Revoke is not throttled: it already needs a 32-character delete token, and
  // older clients delete a whole bundle at once and drop the tokens whatever
  // the answer, so a 429 here would strand live files.
  if (file && method === 'DELETE') return revoke(request, env, ctx, file[1]);

  const direct = path.match(/^\/d\/([^/]+)$/);
  if (direct && (method === 'GET' || method === 'HEAD')) {
    if (await throttled(request, env, 'DOWNLOAD_LIMIT')) return fail('too many requests', 429);
    return download(request, env, ctx, direct[1]);
  }

  return fail('not found', 404);
}

/* ---------------------------------------------------------------- sweeper */

/** Every key under a KV prefix, one page (up to 1000 keys) at a time. */
async function* kvPages(env, prefix) {
  let cursor;
  do {
    const page = await env.META.list({ prefix, cursor });
    yield page.keys;
    cursor = !page.list_complete && page.cursor ? page.cursor : undefined;
  } while (cursor);
}

/** R2 objects whose own customMetadata.expires has passed. */
async function sweepExpired(env, now) {
  let deleted = 0;
  let cursor;
  do {
    const listing = await env.BUCKET.list({ limit: 1000, cursor, include: ['customMetadata'] });
    const stale = listing.objects
      .filter((o) => {
        const expires = Number(o.customMetadata?.expires);
        return Number.isFinite(expires) && expires <= now;
      })
      .map((o) => o.key);
    if (stale.length) {
      await env.BUCKET.delete(stale);
      deleted += stale.length;
    }
    cursor = listing.truncated ? listing.cursor : undefined;
  } while (cursor);
  return { deleted };
}

/** Objects of burned links. Tombstones without metadata predate the grace period and count as old. */
async function sweepTombstones(env, now) {
  let deleted = 0;
  let waiting = 0;
  for await (const keys of kvPages(env, 'x:')) {
    const due = [];
    for (const key of keys) {
      if (now - (Number(key.metadata?.at) || 0) < TOMBSTONE_GRACE) waiting += 1;
      else if (deleted + due.length < SWEEP_TOMBSTONES) due.push(key.name);
    }
    if (due.length) {
      await env.BUCKET.delete(due.map((name) => name.slice(2)));
      for (let i = 0; i < due.length; i += 50) {
        await Promise.all(due.slice(i, i + 50).map((name) => env.META.delete(name)));
      }
      deleted += due.length;
    }
    if (deleted >= SWEEP_TOMBSTONES) break;
  }
  return { deleted, waiting };
}

/** Multipart uploads nobody finished within PENDING_MAX_AGE of init. */
async function sweepPending(env, now) {
  let aborted = 0;
  pages: for await (const keys of kvPages(env, 'u:')) {
    for (const key of keys) {
      if (now - (key.metadata?.created ?? 0) < PENDING_MAX_AGE) continue;
      if (aborted >= SWEEP_PENDING) break pages;
      const record = await env.META.get(key.name, 'json');
      if (record?.uploadId) {
        await env.BUCKET.resumeMultipartUpload(record.id, record.uploadId).abort().catch(() => {});
      }
      await env.META.delete(key.name);
      aborted += 1;
    }
  }
  return { aborted };
}

/**
 * Hourly: delete objects past their expiry, collect tombstones left by
 * burn-after-read downloads, and abort multipart uploads nobody finished.
 * Each phase runs even if an earlier one failed; any failure still rejects so
 * the cron run is recorded as failed.
 */
async function sweep(env) {
  const now = Date.now();
  const failed = [];
  const phases = [['expired', sweepExpired], ['tombstones', sweepTombstones], ['pending', sweepPending]];
  for (const [phase, run] of phases) {
    try {
      console.log(JSON.stringify({ ev: 'sweep', phase, ...(await run(env, now)) }));
    } catch (err) {
      failed.push(phase);
      console.error(JSON.stringify({ ev: 'sweep', phase, error: errorText(err) }));
    }
  }
  if (failed.length) throw new Error(`sweep failed in: ${failed.join(', ')}`);
}

/* ------------------------------------------------------------------ entry */

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/api/')) {
      try {
        return await handleApi(request, env, ctx, url);
      } catch (err) {
        logError(request, err); // details never reach the client; the ray id lets the owner find them
        const ray = request.headers.get('cf-ray');
        return json(ray ? { error: 'internal error', ray } : { error: 'internal error' }, 500);
      }
    }

    // Existing static assets are served before the Worker runs, so this only
    // handles /f/<id> share pages, /r/<id> guest file request pages, /requests,
    // and /keys (receiving keys): same single-page app, no server rendering,
    // and keys/secrets in the fragment are never part of the request. Nothing else
    // gets the app - an unknown path is a 404, not a soft landing.
    const isAppRoute = /^\/f\/[A-Za-z0-9]{16,32}\/?$/.test(url.pathname)
      || /^\/r\/[A-Za-z0-9]{16,32}\/?$/.test(url.pathname)
      || /^\/requests\/?$/.test(url.pathname)
      || /^\/keys\/?$/.test(url.pathname);
    if (!isAppRoute) {
      return new Response('not found', { status: 404, headers: { ...SECURITY_HEADERS, 'content-type': 'text/plain' } });
    }

    const broken = misconfigured(env, ['ASSETS']);
    if (broken) return broken;

    // Ask for "/" rather than "/index.html": the asset server redirects the
    // latter to the former, which would strip the share id from the URL.
    const page = await env.ASSETS.fetch(new Request(new URL('/', url), request));
    const headers = new Headers(page.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
    headers.set('content-security-policy', PAGE_CSP);
    headers.set('cache-control', 'no-store');
    return new Response(page.body, { status: page.status, headers });
  },

  // Awaited, not waitUntil: the sweep gets the cron invocation's own time
  // budget, and a failure marks the run as failed in the dashboard.
  async scheduled(_event, env) {
    await sweep(env);
  },
};
