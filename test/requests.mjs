/**
 * Tests the FileRequest Durable Object and guest/owner file-request routes
 * against in-memory transactional fakes of KV, R2, and Durable Object storage.
 * Run with: node test/requests.mjs
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import worker, { FileRequest } from '../src/index.js';
import { generateRecipient, openSealedLinkKey, openHeader, decryptStream, b64urlEncode, randomBytes } from '../public/crypto.js';
import { uploadFile } from '../public/upload.js';

const TOKEN = 'test-token-requests-only';
const ORIGIN = 'https://files.example.test';
let passed = 0;
let failed = 0;

function check(name, cond, detail = '') {
  if (cond) {
    process.stdout.write(`ok   ${name}\n`);
    passed += 1;
  } else {
    process.stdout.write(`FAIL ${name}${detail ? `: ${detail}` : ''}\n`);
    failed += 1;
  }
}

const logs = [];
for (const level of ['log', 'warn', 'error']) console[level] = (...a) => logs.push({ level, text: a.join(' ') });

class FakeKV {
  constructor() { this.data = new Map(); }
  async get(k, t) {
    const e = this.data.get(k);
    if (!e) return null;
    return t === 'json' ? JSON.parse(e.value) : e.value;
  }
  async put(k, v, opts = {}) { this.data.set(k, { value: String(v), opts }); }
  async delete(k) { this.data.delete(k); }
}

class FakeR2 {
  constructor() { this.objects = new Map(); this.uploads = new Map(); this.next = 0; this.aborted = 0; }
  async createMultipartUpload(key, opts = {}) {
    const uploadId = `mp-${++this.next}`;
    this.uploads.set(uploadId, { key, parts: new Map(), customMetadata: opts.customMetadata || {}, state: 'open' });
    return this.resumeMultipartUpload(key, uploadId);
  }
  resumeMultipartUpload(key, uploadId) {
    const r2 = this;
    const get = () => {
      const u = r2.uploads.get(uploadId);
      if (!u || u.key !== key || u.state !== 'open') throw new Error('no such upload');
      return u;
    };
    return {
      key,
      uploadId,
      async uploadPart(num, val) {
        const bytes = new Uint8Array(val instanceof ArrayBuffer ? val : await new Response(val).arrayBuffer());
        const etag = `etag-${num}-${bytes.length}`;
        get().parts.set(num, { bytes, etag });
        return { partNumber: num, etag };
      },
      async complete(parts) {
        if (r2.failNextComplete) {
          r2.failNextComplete = false;
          throw new Error('simulated R2 completion failure');
        }
        const u = get();
        const chunks = parts.map(({ partNumber, etag }) => {
          const p = u.parts.get(partNumber);
          if (!p || p.etag !== etag) throw new Error('bad part');
          return p.bytes;
        });
        const total = chunks.reduce((n, c) => n + c.length, 0);
        const out = new Uint8Array(total);
        let at = 0;
        for (const c of chunks) { out.set(c, at); at += c.length; }
        u.state = 'completed';
        r2.objects.set(key, { bytes: out, size: total, customMetadata: u.customMetadata });
        return { key, size: total };
      },
      async abort() {
        const u = r2.uploads.get(uploadId);
        if (u && u.state === 'open') { u.state = 'aborted'; r2.aborted += 1; }
      },
    };
  }
  async head(key) {
    const o = this.objects.get(key);
    return o ? { key, size: o.size } : null;
  }
  async get(key) {
    const o = this.objects.get(key);
    if (!o) return null;
    return {
      size: o.size,
      body: new ReadableStream({ start(c) { c.enqueue(o.bytes); c.close(); } }),
    };
  }
  async delete(key) { this.objects.delete(key); }
}

class FakeDOStorage {
  constructor() { this.map = new Map(); this.alarmAt = null; }
  async get(k) { const v = this.map.get(k); return v === undefined ? undefined : structuredClone(v); }
  async put(k, v) { this.map.set(k, structuredClone(v)); }
  async deleteAll() { this.map.clear(); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(t) { this.alarmAt = t; }
  async deleteAlarm() { this.alarmAt = null; }
}

class FakeDONamespace {
  constructor(Cls, envRef) {
    this.Cls = Cls;
    this.envRef = envRef;
    this.objects = new Map();
  }
  idFromName(name) { return { name }; }
  get(id) {
    if (!this.objects.has(id.name)) {
      const storage = new FakeDOStorage();
      let queue = Promise.resolve();
      const state = {
        storage,
        blockConcurrencyWhile(fn) {
          const next = queue.then(fn);
          queue = next.catch(() => {});
          return next;
        },
      };
      this.objects.set(id.name, new this.Cls(state, this.envRef));
    }
    return this.objects.get(id.name);
  }
}

function makeEnv(withRequests = true) {
  const env = {
    UPLOAD_TOKEN: TOKEN,
    MAX_SIZE_MB: '64',
    META: new FakeKV(),
    BUCKET: new FakeR2(),
    ASSETS: { fetch: async () => new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } }) },
  };
  if (withRequests) env.REQUESTS = new FakeDONamespace(FileRequest, env);
  return env;
}

const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
const call = (env, path, opts = {}) => worker.fetch(new Request(`${ORIGIN}${path}`, opts), env, ctx);
const sha256hex = (s) => createHash('sha256').update(s).digest('hex');

// 1. Binding absent: disabled gracefully, regular /api/config still works
{
  const env = makeEnv(false);
  const cfg = await (await call(env, '/api/config')).json();
  check('binding absent: requestsEnabled is false', cfg.requestsEnabled === false);
  const res = await call(env, '/api/requests', {
    method: 'POST',
    headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
    body: JSON.stringify({ secretHash: sha256hex('a'.repeat(43)), kid: 'abcdefghijk' }),
  });
  check('binding absent: POST /api/requests returns 503', res.status === 503);
}

// Full test suite with REQUESTS binding enabled
const env = makeEnv(true);
const ownerKey = await generateRecipient({ extractable: false });
const otherKey = await generateRecipient({ extractable: false });
const secret = b64urlEncode(randomBytes(32));
const secretHash = sha256hex(secret);

// Route shell check
{
  const rPage = await call(env, '/r/ABCDEFGHIJKLMNOP');
  const reqPage = await call(env, '/requests');
  const badPage = await call(env, '/unknown-path');
  check('SPA serves /r/<id> with 200 and no-store', rPage.status === 200 && rPage.headers.get('cache-control') === 'no-store');
  check('SPA serves /requests with 200', reqPage.status === 200);
  check('unknown path still returns 404', badPage.status === 404);
}

// 2. Owner create auth check
{
  const unauth = await call(env, '/api/requests', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ secretHash, kid: ownerKey.kid }),
  });
  check('unauthenticated create rejected (401)', unauth.status === 401);
}

const createRes = await call(env, '/api/requests', {
  method: 'POST',
  headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
  body: JSON.stringify({
    secretHash,
    kid: ownerKey.kid,
    label: 'Tax receipts',
    ttl: 3600,
    fileTtl: 3600,
    maxFiles: 2,
    maxTotalBytes: 20 * 1024 * 1024,
  }),
});
check('owner creates request (201)', createRes.status === 201);
const req = await createRes.json();

// 3. Wrong secret & privilege separation
{
  const wrongSecret = b64urlEncode(randomBytes(32));
  const badInfo = await call(env, `/api/requests/${req.id}/info`, { headers: { 'x-request-secret': wrongSecret } });
  check('wrong guest secret rejected on /info (403)', badInfo.status === 403);

  const guestOnOwner = await call(env, `/api/requests/${req.id}`, { headers: { 'x-request-secret': secret } });
  check('guest secret rejected on owner GET (401)', guestOnOwner.status === 401);

  const guestOnUpload = await call(env, '/api/upload/init', {
    method: 'POST',
    headers: { 'x-request-secret': secret, 'content-type': 'application/json' },
    body: JSON.stringify({ size: 100, chunkSize: 8 << 20 }),
  });
  check('guest secret rejected on ordinary /api/upload/init (401)', guestOnUpload.status === 401);
}

// 4. Info check & key mismatch check
{
  const infoRes = await call(env, `/api/requests/${req.id}/info`, { headers: { 'x-request-secret': secret } });
  const info = await infoRes.json();
  check('guest /info returns constraints without receipts', infoRes.status === 200 && info.kid === ownerKey.kid && !('receipts' in info));

  const badKid = await call(env, `/api/requests/${req.id}/init`, {
    method: 'POST',
    headers: { 'x-request-secret': secret, 'content-type': 'application/json' },
    body: JSON.stringify({ size: 120, chunkSize: 8 << 20, kid: otherKey.kid }),
  });
  check('mismatched kid rejected on /init (400)', badKid.status === 400);
}

// 5. Real encrypted upload via uploadFile() with requestAuth + recipient sealing
const origFetch = globalThis.fetch;
let loseInitResponse = true;
globalThis.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : input.url;
  const response = await worker.fetch(new Request(url, init), env, ctx);
  if (loseInitResponse && response.ok && url.endsWith('/init')) {
    loseInitResponse = false;
    throw new TypeError('simulated lost init response');
  }
  return response;
};

const sampleText = 'CONFIDENTIAL_PAYLOAD_' + 'x'.repeat(2048);
const sampleBytes = new TextEncoder().encode(sampleText);
const sampleFile = {
  name: 'invoice-2026.txt',
  type: 'text/plain',
  size: sampleBytes.length,
  slice: (a, b) => new Blob([sampleBytes.subarray(a, b)]),
};

const putMetadata = env.META.put.bind(env.META);
let failPublication = true;
env.META.put = async (key, ...args) => {
  if (failPublication && key.startsWith('f:')) {
    failPublication = false;
    throw new Error('simulated KV publication failure');
  }
  return putMetadata(key, ...args);
};
env.BUCKET.failNextComplete = true;
const uploaded = await uploadFile(sampleFile, {
  baseUrl: ORIGIN,
  requestAuth: { requestId: req.id, secret, kid: ownerKey.kid },
  recipient: ownerKey.text,
});
check('guest encrypted upload returns receipt only', Boolean(uploaded.receipt?.id) && !('sealed' in uploaded.receipt));

check('transient R2 completion failure is retryable on the same upload', !env.BUCKET.failNextComplete && Boolean(uploaded.receipt?.id));
check('lost init response reuses the same multipart upload', !loseInitResponse && env.BUCKET.next === 1);
check('retry recovers a committed upload after KV publication fails', !failPublication && Boolean(await env.META.get(`f:${uploaded.receipt.id}`)));

// Verify /info still hides receipts
const infoAfter = await (await call(env, `/api/requests/${req.id}/info`, { headers: { 'x-request-secret': secret } })).json();
check('/info increments usedFiles and hides receipts', infoAfter.usedFiles === 1 && !('receipts' in infoAfter));

// Owner reads inbox and decrypts end-to-end
const ownerData = await (await call(env, `/api/requests/${req.id}`, { headers: { authorization: `Bearer ${TOKEN}` } })).json();
check('owner sees 1 sealed receipt', ownerData.receipts.length === 1);
const receipt = ownerData.receipts[0];
const linkKey = await openSealedLinkKey(receipt.sealed, ownerKey);
const meta = await (await call(env, `/api/f/${receipt.fileId}`)).json();
const opened = await openHeader(meta.header, linkKey, null);
check('decrypted filename matches', opened.name === 'invoice-2026.txt');
const dlRes = await call(env, `/api/d/${receipt.fileId}`);
const parts = [];
await decryptStream(dlRes.body, opened, (c) => parts.push(c));
const gotText = new TextDecoder().decode(Buffer.concat(parts));
check('decrypted payload matches byte-for-byte', gotText === sampleText);

// Third party with another key cannot open sealed link
let thirdFailed = false;
try { await openSealedLinkKey(receipt.sealed, otherKey); } catch { thirdFailed = true; }
check('unrelated receiving key cannot unseal delivery', thirdFailed);

// 6. Competing for the LAST slot (maxFiles is 2, 1 already used)
const [raceA, raceB] = await Promise.all([
  call(env, `/api/requests/${req.id}/init`, {
    method: 'POST',
    headers: { 'x-request-secret': secret, 'content-type': 'application/json' },
    body: JSON.stringify({ size: 200, chunkSize: 8 << 20 }),
  }),
  call(env, `/api/requests/${req.id}/init`, {
    method: 'POST',
    headers: { 'x-request-secret': secret, 'content-type': 'application/json' },
    body: JSON.stringify({ size: 200, chunkSize: 8 << 20 }),
  }),
]);
const statuses = [raceA.status, raceB.status].sort();
check('last-slot race lets exactly one init win (200 vs 409)', statuses[0] === 200 && statuses[1] === 409, JSON.stringify(statuses));
const winner = raceA.status === 200 ? await raceA.json() : await raceB.json();

const wrongSizePart = await call(env, `/api/requests/${req.id}/part?id=${winner.id}&uploadId=${winner.uploadId}&part=1`, {
  method: 'PUT',
  headers: { 'x-request-secret': secret, 'x-request-session': winner.session },
  body: new Uint8Array(201),
});
check('part larger than its reservation is rejected', wrongSizePart.status === 413);

// 7. Cross-request session rejected
const req2 = await (await call(env, '/api/requests', {
  method: 'POST',
  headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
  body: JSON.stringify({ secretHash, kid: ownerKey.kid, maxFiles: 3 }),
})).json();
const crossPart = await call(env, `/api/requests/${req2.id}/part?id=${winner.id}&uploadId=${winner.uploadId}&part=1`, {
  method: 'PUT',
  headers: { 'x-request-secret': secret, 'x-request-session': winner.session },
  body: new Uint8Array(100),
});
check('cross-request session rejected (403)', crossPart.status === 403);

// 8. Close invalidates active session & preserves completed receipt
const closeRes = await call(env, `/api/requests/${req.id}/close`, {
  method: 'POST',
  headers: { authorization: `Bearer ${TOKEN}` },
});
check('owner closes request (200)', closeRes.status === 200);
const partAfterClose = await call(env, `/api/requests/${req.id}/part?id=${winner.id}&uploadId=${winner.uploadId}&part=1`, {
  method: 'PUT',
  headers: { 'x-request-secret': secret, 'x-request-session': winner.session },
  body: new Uint8Array(100),
});
check('closed request blocks active upload session (410)', partAfterClose.status === 410);
const ownerAfterClose = await (await call(env, `/api/requests/${req.id}`, { headers: { authorization: `Bearer ${TOKEN}` } })).json();
check('closed request preserves completed receipt', ownerAfterClose.status === 'closed' && ownerAfterClose.receipts.length === 1);

// 9. Delete non-member refused, delete member removes KV + R2
const badDel = await call(env, `/api/requests/${req2.id}/files/${receipt.fileId}`, {
  method: 'DELETE',
  headers: { authorization: `Bearer ${TOKEN}` },
});
check('deleting file from wrong request refused (404)', badDel.status === 404);
const deleteMetadata = env.META.delete.bind(env.META);
env.META.delete = async (key) => {
  if (key === `f:${receipt.fileId}`) throw new Error('simulated KV deletion failure');
  return deleteMetadata(key);
};
const deleteDelivery = () => call(env, `/api/requests/${req.id}/files/${receipt.fileId}`, {
  method: 'DELETE',
  headers: { authorization: `Bearer ${TOKEN}` },
});
const failedDelete = await deleteDelivery();
const deleting = await (await call(env, `/api/requests/${req.id}`, { headers: { authorization: `Bearer ${TOKEN}` } })).json();
check('failed revocation keeps the receipt available for retry', failedDelete.status >= 500 && deleting.receipts[0]?.deleteState === 'deleting');
env.META.delete = deleteMetadata;
const delRes = await deleteDelivery();
check('owner deletes delivered file (200)', delRes.status === 200);
check('deleted file removed from KV and R2', !(await env.META.get(`f:${receipt.fileId}`)) && !(await env.BUCKET.head(receipt.fileId)));

// 10. Oversized file rejected before creating multipart upload
const uploadsBefore = env.BUCKET.next;
const tooBig = await call(env, `/api/requests/${req2.id}/init`, {
  method: 'POST',
  headers: { 'x-request-secret': secret, 'content-type': 'application/json' },
  body: JSON.stringify({ size: 600 * 1024 * 1024, chunkSize: 8 << 20 }),
});
check('oversized file rejected before R2 multipart creation', tooBig.status === 413 && env.BUCKET.next === uploadsBefore);

// A failure writing pending metadata must release the unattached reservation.
const retryHeaders = { 'x-request-secret': secret, 'content-type': 'application/json' };
const retryBody = JSON.stringify({
  size: 200,
  chunkSize: 8 << 20,
  initKey: b64urlEncode(randomBytes(16)),
  session: b64urlEncode(randomBytes(32)),
});
const retryInit = () => call(env, `/api/requests/${req2.id}/init`, {
  method: 'POST',
  headers: retryHeaders,
  body: retryBody,
});
env.META.put = async (key, ...args) => {
  if (key.startsWith('u:')) throw new Error('simulated pending metadata failure');
  return putMetadata(key, ...args);
};
const failedInit = await retryInit();
env.META.put = putMetadata;
const recoveredInit = await retryInit();
check('failed pre-attachment KV write releases reservation for init retry', failedInit.status >= 500 && recoveredInit.ok);

const coordinator = env.REQUESTS.get(env.REQUESTS.idFromName(req2.id));
const storage = coordinator.state.storage;
const active = await recoveredInit.json();
const doCall = (path, body) => coordinator.fetch(new Request(`https://request${path}`, {
  method: 'POST',
  body: JSON.stringify(body),
}));
const completion = {
  fileId: active.id, uploadId: active.uploadId, secretHash,
  sessionHash: sha256hex(active.session), completionHash: 'test-completion',
};
const claim = await doCall('/begin-finalize', completion);
const duplicate = await doCall('/begin-finalize', completion);
const conflicting = await doCall('/begin-finalize', { ...completion, completionHash: 'other-completion' });
check('overlapping completion retries a matching payload and rejects a conflict', claim.ok && duplicate.status === 429 && conflicting.status === 409);

const sessions = await storage.get('sessions');
delete sessions[active.id].leaseUntil;
await storage.put('sessions', sessions);
const legacyClaim = await doCall('/begin-finalize', completion);
check('legacy finalization still holds its expected lease', legacyClaim.status === 429);
const legacyReceipt = { fileId: 'legacyDeletedFile', deleted: true, size: 10, expires: Date.now() + 60000 };
await storage.put('receipts', { [legacyReceipt.fileId]: legacyReceipt });
const legacyInbox = await (await doCall('/owner', {})).json();
check('legacy deleted receipts remain hidden', legacyInbox.receipts.length === 0);

await storage.put('cleanup', [{ kind: 'object', fileId: 'orphanedFile' }]);
await storage.deleteAlarm();
const originalNow = Date.now;
let now = originalNow();
Date.now = () => now;
try {
  await doCall('/info', { secretHash });
  const firstAlarm = await storage.getAlarm();
  now += 20000;
  await doCall('/info', { secretHash });
  check('traffic preserves an earlier pending cleanup alarm', firstAlarm !== null && await storage.getAlarm() === firstAlarm);
} finally {
  Date.now = originalNow;
}

globalThis.fetch = origFetch;
assert.equal(failed, 0, `${failed} request check(s) failed`);
process.stdout.write(`\nall ${passed} file-request checks passed\n`);
