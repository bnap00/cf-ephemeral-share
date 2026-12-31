---
version: "DESIGN.md 1.0"
name: ephemeral — Sealed Dispatch
brand_profile: open (with runtime BRAND_* overrides preserved)
stack_profile: static-html-vanilla-esm-cloudflare-worker
register: R1 Utility (composed craft)
interaction_depth: I3 (client-side encryption, live quota & envelope status, request inbox)
anchor_type: diagram (live inline cryptographic envelope + quota/expiry meter)
primary_language: en
colors:
  light:
    canvas: "#f4f5f3"
    panel: "#ffffff"
    well: "#ecede9"
    ink: "#141817"
    muted: "#4e5552"
    line: "#d6dad7"
    border_control: "#7a837f"
    accent: "#0b6b5f"
    accent_ink: "#ffffff"
    accent_soft: "#e2f0ed"
    ok: "#136a42"
    ok_soft: "#e3f2ea"
    warn: "#8f5600"
    warn_soft: "#f7efe0"
    error: "#b32e24"
    error_soft: "#f8e6e4"
  dark:
    canvas: "#0e1110"
    panel: "#151a18"
    well: "#1c2220"
    ink: "#ecefed"
    muted: "#9aa4a0"
    line: "#28302d"
    border_control: "#5f6c67"
    accent: "#3bb5a5"
    accent_ink: "#0e1110"
    accent_soft: "#152b28"
    ok: "#55c98e"
    ok_soft: "#12281e"
    warn: "#e8a845"
    warn_soft: "#2b2213"
    error: "#f47c6d"
    error_soft: "#2e1815"
typography:
  sans: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
  mono: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
radius:
  control: "6px"
  sheet: "10px"
  well: "8px"
  badge: "4px"
layout:
  desktop_grid: "17rem minmax(0, 1fr)"
  max_width: "62rem"
  gap: "3rem"
motion:
  fast: "120ms cubic-bezier(0.2, 0, 0, 1)"
  base: "180ms cubic-bezier(0.2, 0, 0, 1)"
---

# DESIGN.md — ephemeral

## Overview & Design Idea ("The Sealed Dispatch")
A cryptographic utility should feel like a precision instrument on a calm courier desk, not a SaaS landing page or an unstyled form floating in whitespace. The workspace splits cleanly on desktop: a quiet left rail holds the brand identity, task navigation (`Send`, `Requests`, `Keys`), and concise context about what never leaves the browser; the right column is a crisp, high-contrast sheet dedicated to the single active task.

**One memorable thing:** The **live cryptographic envelope strip** above/within every active workspace — showing real-time lock state (receiving key, password factor, remaining request allowance, and expiry deadline) with a restrained inline SVG lock/slot meter instead of marketing prose.

## Market & Convergence
- **Market:** `light;achromatic;grotesk;medium;square;none;asymmetric;none;solid` (measured with `shoot.py --profile` on `wormhole.app`, `send.vis.ee`, `toffeeshare.com`, `cryptgeon.org`).
- **Market opening:** `h-right;panel-none;img-none`.
- **Our language:** `light;low;grotesk;medium;square;none;asymmetric;functional;solid` (first-class dark mode follows `prefers-color-scheme: dark`).
- **Departs on:**
  - `chroma` (`achromatic → low`): deep pine-teal `#0b6b5f` (light) / `#3bb5a5` (dark), derived directly from the committed `public/brand-mark.svg` teal (`#0d9488`) tuned for WCAG AA/AAA button and link contrast. Runtime `BRAND_ACCENT` / `BRAND_ACCENT_DARK` still override both.
  - `motion` (`none → functional`): crisp CSS-only transitions on state changes, copy confirmation, progress bars, and `prefers-reduced-motion` safety.
- **Cross-project divergence** (vs `nsd-history.json`: `traveller-alarm` R1/illustration/heading+panel, `stlmint` R2/product/plate): uses **asymmetric split-rail desk** composition with **diagram** anchor (envelope/allowance meter), mineral slate-paper neutrals (not cream), and deep pine-teal accent.

## Annotated References (6 total, 2+ outside UI)
1. **Swiss postal customs dispatch slip** *(non-UI)* — Taken: crisp hairline-separated fields, tabular numerals for weight/expiry, and unmistakable primary stamp zone.
2. **Braun / Dieter Rams T3 radio & pocket instruments** *(non-UI)* — Taken: restrained matte canvas, one functional accent for active controls, zero ornament, honest hardware status indicators.
3. **Send (`send.vis.ee`)** *(market peer)* — Taken: calm light surface and immediate dropzone task entry; departed from its bare unframed center column and lack of request/key workflow structure.
4. **Wormhole (`wormhole.app`)** *(market peer)* — Taken: clear progressive status feedback during transfer; departed from its dark 3D wormhole scene and zero-dependency cost.
5. **Cryptgeon (`cryptgeon.org`)** *(market peer)* — Taken: zero-nonsense copy and honest expiry framing; departed from sparse unguided error states.
6. **Basecamp & Linear DESIGN.md craft study** *(UI craft)* — Taken: high-contrast neutral surface hierarchy (`canvas` vs `panel` vs `well`) and disciplined radius scale (`6px` controls, `10px` sheet), copying neither palette nor brand voice.

## Colors & Verified Contrast
Every text/surface pair passes WCAG 2.2 AA (≥ 4.5:1); primary ink passes AAA (> 15:1). Control borders (`#7a837f` light = `3.90:1`, `#5f6c67` dark = `3.21:1`) clear WCAG 1.4.11 non-text 3:1.
- **Light:** canvas `#f4f5f3` · panel `#ffffff` · well `#ecede9` · ink `#141817` (`17.91:1`) · muted `#4e5552` (`7.65:1`) · accent `#0b6b5f` with `#ffffff` ink (`6.40:1`) · ok `#136a42` (`6.63:1`) · warn `#8f5600` (`6.00:1`) · error `#b32e24` (`6.30:1`).
- **Dark:** canvas `#0e1110` · panel `#151a18` · well `#1c2220` · ink `#ecefed` (`15.20:1`) · muted `#9aa4a0` (`6.87:1`) · accent `#3bb5a5` with `#0e1110` ink (`7.54:1`) · ok `#55c98e` (`8.49:1`) · warn `#e8a845` (`8.48:1`) · error `#f47c6d` (`6.67:1`).

Note: `src/index.js` `BRAND_DEFAULTS` is updated to `#0b6b5f` / `#3bb5a5` to match the committed `brand-mark.svg` family and ensure AA contrast out of the box. Any custom `BRAND_ACCENT` / `BRAND_ACCENT_DARK` in `wrangler.toml` overrides these variables dynamically, with `contrastInk()` picking `#ffffff` or `#0d1117` automatically.

## Typography
- Single sans family (`system-ui` stack) — **0 kB webfont download**, instant LCP, 100% CSP compliant.
- Monospace **only** for cryptographic values, share URLs, filenames, pasted secrets, and CLI commands — never for decorative eyebrows or ordinary UI labels.
- `font-variant-numeric: tabular-nums` on every file size, countdown, slot allowance, and progress percentage.
- Scale: Brand H1 `1.35rem` (700, `-0.025em`) · View title `1.25rem` (650, `-0.02em`) · Section heading `0.95rem` (650) · Body `0.9375rem` (400, `1.5`) · Secondary `0.8125rem` (400, `1.45`) · Mobile inputs `16px` (`<= 480px`) to prevent iOS auto-zoom.

## Layout & Wireframes
Desktop (`>= 860px`): two-column asymmetric desk (`17rem` rail + `minmax(0, 1fr)` sheet, `gap: 3rem`, `max-width: 62rem`).
Mobile (`< 860px`): single column with compact top header, full-width horizontal segmented navigation (no wrap, 44px touch targets), safe-area padding, zero horizontal overflow down to `320px`.

```text
Desktop — Owner Workspace (Send / Requests / Keys)
+-------------------------+---------------------------------------------+
| [mark] ephemeral        |  Send files or text      [ Files | Text ]   |
| Encrypted in browser.   |  +---------------------------------------+  |
|                         |  |   Drop one or more files, or click    |  |
| [ Send     ]            |  +---------------------------------------+  |
| [ Requests ]  (badge)   |  Expires [ 1 day v ]  Downloads [ 1 v ]     |
| [ Keys     ]            |  Password [ optional           ][generate]  |
| ----------------------- |  [ Encrypt & upload ]   up to 5.0 GB/file   |
| AES-256-GCM client-side |  -----------------------------------------  |
| Zero server key access  |  Recent links                               |
| [ Forget token ]        |  report.pdf          23h 40m      [Delete]  |
+-------------------------+---------------------------------------------+

Desktop — Guest File Request (/r/<id>#<secret>.<pubkey>)
+-------------------------+---------------------------------------------+
| [mark] ephemeral        |  Upload requested files                     |
| File request            |  Sealed to recipient key a8f2…1d9c          |
|                         |  [====-------]  2 of 5 files · 42/500 MB    |
| Sender needs no login.  |  Closes in 23h 18m · files expire 24h after |
| Encrypted before upload |  +---------------------------------------+  |
| with recipient's key.   |  |   Drop files to send securely         |  |
|                         |  +---------------------------------------+  |
|                         |  [ Encrypt & send ]                         |
|                         |  Sent receipts (only this session)          |
+-------------------------+---------------------------------------------+
```

## Elevation & Separation
- **Canvas → Sheet:** subtle tonal shift (`#f4f5f3 → #ffffff` light, `#0e1110 → #151a18` dark) plus a crisp `1px solid var(--line)` border and a bare tactile hairline shadow (`0 1px 2px rgba(20,24,23,0.04)`). No dramatic floating shadows, no blur glassmorphism.
- **No nested cards:** inside the sheet, sections separate with spacing and `1px` horizontal rules, not boxes inside boxes.

## Components & Anti-slop Rules
- **Navigation:** clean vertical rail on desktop, crisp bottom-bordered segmented row on mobile; active item uses tonal `--accent-soft` fill + strong text + left/bottom accent bar (`2px`).
- **Mode tabs (`Files` / `Text`):** sharp recessed segmented control (`6px` radius), NOT full pills.
- **Dropzone:** solid surface with crisp dashed control border (`--border-control`, ≥ 3:1), clear inline upload icon (SVG, presentation attributes), instant `.over` tint and `.has-file` state with removable file rows. Never `outline: none` without a strong `focus-visible` ring.
- **Buttons:** `6px` radius, `min-height: 44px`, solid `--accent` primary, crisp bordered `--panel` secondary, quiet text danger actions with two-step inline confirmation (`Delete` → `Confirm delete`). Active press scales slightly (`scale(0.99)`) on pointer devices only.
- **Status & banners:** semantic tinted wells (`--ok-soft`, `--warn-soft`, `--error-soft`) with clear next action in plain active voice. Zero apologetic fluff, zero invented metrics.
- **Envelope & quota meter:** compact inline bar + numeric fraction (`2 of 5 files`, `12.4 / 500 MB`) with `role="progressbar"` and `tabular-nums`.
- **Brand logo:** explicit `width="36" height="36"` (or `aspect-ratio: 1`) to guarantee zero CLS.

## Motion
- CSS only, zero JS animation libraries.
- Properties: `background-color`, `border-color`, `color`, `opacity`, `width` (progress bars only), `transform: scale(0.99)` on button press.
- `@media (prefers-reduced-motion: reduce)`: collapses durations to `0.01ms` and removes transform movement while keeping opacity/state clarity.

## Deliberate Design Review Notes
- *First pass vs revised:* Draft considered a top navbar + centered card (`38rem`), which would have looked too similar to the baseline and generic SaaS upload forms. Revised to the asymmetric split-rail desk (`17rem` + `1fr`) so navigation between `Send`, `Requests`, and `Keys` is immediately visible without cluttering the work surface, and guest `/r/` and recipient `/f/` pages feel unmistakably purposeful and calm.
