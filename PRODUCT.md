# Product

## What it is
**ephemeral** is a self-hosted, zero-build, end-to-end encrypted file, text, and file-request service on Cloudflare Workers (R2 ciphertext, KV metadata, optional Durable Objects for exact download counts and atomic file-request quotas).

## Audience
1. **Instance owners** (engineers, small teams, consultants, self-hosters) sending sensitive files, `.env` snippets, credentials, or multi-file archives, and requesting confidential files back from external senders.
2. **External senders (guests)** opening a one-time `/r/<id>#<secret>.<pubkey>` request link with zero login or upload token to deliver files safely.
3. **Recipients** opening `/f/<id>#<key>` (plain) or `/f/<id>#r1.…` (sealed to a browser-held ECDH P-256 receiving key).
4. **AI agents and scripts** using `ef send --to <recipient>` to hand off secrets without leaking plaintext into logs or transcripts.

## Core jobs
- Encrypt and share one or more files or a text note with expiry, download limits, and an optional second-factor password.
- Generate a scoped, expiring **file request link** pinned to a browser-held receiving key so an unauthenticated guest can upload files only that browser can decrypt.
- Manage incoming deliveries in a **Requests** inbox: inspect remaining allowance and deadlines, open each encrypted delivery in the existing sealed-link viewer, delete individual files, or close the request.
- Manage local **Receiving keys** (non-extractable ECDH P-256 keys stored in IndexedDB) without requiring an upload token.
- Decrypt and save files (including multi-file bundles and streamed OPFS/save-picker downloads with resume tickets) without ever sending keys or filenames to the server.

## Anti-goals
- No accounts, email notifications, OAuth, or server-side key custody.
- No runtime npm dependencies, bundler, frontend framework, or external font/CDN requests (strict CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:`).
- No marketing fluff, invented usage metrics, or SaaS pricing/hero templates.
- No loss of runtime `BRAND_NAME`, `BRAND_TAGLINE`, `BRAND_FOOTER`, `BRAND_LOGO`, `BRAND_ACCENT`, or `BRAND_ACCENT_DARK` customization.
- Guest request credentials must never access ordinary upload endpoints, owner inbox routes, or other requests' files.
