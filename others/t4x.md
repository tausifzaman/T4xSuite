# T4xSuite Hub — Complete `.t4x` Module Authoring & Store Guide (`t4x-module-v1`)

Welcome to the **T4xSuite Hub** module ecosystem! A `.t4x` file is a self-contained, human-readable **UTF-8 JSON** module that extends **T4xSuite** (`dev.t4xsuite`) without requiring Gradle, APKs, native libraries, or third-party dependencies.

Whether you want to publish a **Tool** (interactive HTML/CSS/JS mini-app, automated HTTP path prober, or regex secret/endpoint scanner), a **Payload Pack** (one-tap Repeater & Intruder Lite wordlists), or a **Wiki Guide** (offline pentest playbooks with copyable code blocks), this guide covers everything you need to build, test, and contribute modules to the GitHub Store.

> **Authorized Testing Notice:** Build and use `.t4x` modules **only** against systems you own or have explicit written authorization to assess. Never hardcode private API keys, credentials, or target-specific customer data in public modules.

---

## Table of Contents
1. [How `.t4x` Modules Work](#1-how-t4x-modules-work)
2. [Core Schema & Strict Validation Rules](#2-core-schema--strict-validation-rules)
3. [Designing Square Icons (`icon_svg` & `icon_base64`)](#3-designing-square-icons-icon_svg--icon_base64)
4. [Building Type 1: `tool` Modules](#4-building-type-1-tool-modules)
   - [Engine A: `html_app` (Custom UI + `window.T4x` Native Bridge)](#engine-a-html_app-custom-ui--windowt4x-native-bridge)
   - [Engine B: `http_probe` (Sequential Path & Status Scanner)](#engine-b-http_probe-sequential-path--status-scanner)
   - [Engine C: `regex_extract` (Website, JS List & History Scanner)](#engine-c-regex_extract-website-js-list--history-scanner)
5. [Building Type 2: `payload` Modules](#5-building-type-2-payload-modules)
6. [Building Type 3: `wiki` Modules](#6-building-type-3-wiki-modules)
7. [Testing & Importing Your `.t4x` Module](#7-testing--importing-your-t4x-module)
8. [Publishing to the GitHub Store (`store/`)](#8-publishing-to-the-github-store-store)

---

## 1. How `.t4x` Modules Work

- **Auto-Section Routing:** When a user imports a `.t4x` file via **Hub → Import `.t4x`** (or installs it from **Hub → Store**), T4xSuite reads the `"type"` field (`"tool"`, `"payload"`, or `"wiki"`) and automatically places the module into the matching Hub tab.
- **Zero-Execution on Import:** Importing or updating a `.t4x` file only validates and stores it in app-private storage (`filesDir/t4x_hub/modules/<id>.t4x`). Nothing runs until the user explicitly taps the module card.
- **Safe Upgrade Path:** Modules are identified by `"id"` and `"version"`. Re-importing or updating a module with the **same `"id"` and `"type"`** and a **strictly newer `"version"`** seamlessly upgrades the module in place.

---

## 2. Core Schema & Strict Validation Rules

T4xSuite uses a strict streaming JSON parser (`HubEngine`). Every `.t4x` file **must** obey these rules or it will be rejected on import:

- **Format:** Pure UTF-8 JSON (max **1 MiB** total file size).
- **Strict Syntax:** No comments (`//` or `/* */`), no trailing commas, no duplicate keys, no unknown keys, no `null` values for optional fields, and no JSON nesting deeper than **24 levels**.
- **Top-Level Metadata Fields:**

| Field | Required | Rules & Constraints |
| :--- | :---: | :--- |
| `schema` | **Yes** | Must be the exact string `"t4x-module-v1"`. |
| `id` | **Yes** | Unique lowercase slug matching `^[a-z0-9._-]{2,64}$` (no `..`). Filename must match `<id>.t4x`. Never change an existing ID's `type`. |
| `type` | **Yes** | Must be `"tool"`, `"payload"`, or `"wiki"`. |
| `name` | **Yes** | Display title (non-blank string, max **80** characters). |
| `version` | **Yes** | Dotted numeric (`"1.0.0"`, `"2.1"`) or SemVer (`"1.2.0-rc.1"`), max **64** characters. No leading zeroes in numeric segments (`1.10.0 > 1.2.0`). |
| `author` | No | Developer or contributor name (non-blank, max **64** characters). Defaults to `"Community"` if omitted. |
| `description` | **Yes** | Concise summary shown on the 2-column Hub card (up to 5 lines, max **180** characters). |
| `icon_svg` | No | Square inline SVG string (max **16 KiB**). Takes priority over `icon_base64`. |
| `icon_base64` | No | Canonical padded Base64 square PNG/JPEG/WebP (max **32 KiB**, no `data:` prefix). |

> **Important:** Do **not** include `"builtIn"` in your JSON—that key is reserved for internal APK assets and will cause user imports to fail validation.

---

## 3. Designing Square Icons (`icon_svg` & `icon_base64`)

Every module displays a `44dp × 44dp` icon badge on its Hub card. If both `icon_svg` and `icon_base64` are omitted, T4xSuite displays its default champagne-gold crown emblem.

### Option A: Clean Vector Icon (`icon_svg`) — Recommended
T4xSuite renders `icon_svg` natively onto an ARGB bitmap tinted in **Champagne Gold (`#D6B56D`)** without using a WebView. For security, the SVG parser enforces strict rules:
- Must be a root `<svg viewBox="0 0 24 24" ...>` with a square `viewBox` (`1` to `4096` units).
- **Do NOT include `xmlns="http://www.w3.org/2000/svg"` or `<?xml ...?>`:** The parser rejects **all** `http://` and `https://` strings inside SVG attributes to prevent external entity/link injection.
- Supported child elements (max **256**): `<path>`, `<circle>`, `<rect>`.
- Supported `<path>` commands: `M`, `L`, `H`, `V`, `C`, `Q`, `Z` (and lowercase relative variants `m`, `l`, `h`, `v`, `c`, `q`, `z`). Arcs (`A`), smooth curves (`S`/`T`), `<g>`, `<style>`, transforms, and `<script>` tags are rejected.
- Supported attributes: `fill`, `stroke` (`none`, `currentColor`, or hex `#D6B56D`), `stroke-width`, `stroke-linecap`, `stroke-linejoin`, `fill-rule`.

**Example `icon_svg`:**
```json
"icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"11\" cy=\"11\" r=\"7\"/><path d=\"M20 20l-4.2-4.2\"/></svg>"
```

### Option B: Square Raster Icon (`icon_base64`)
- Provide raw padded Base64 bytes of a **1:1 square** PNG, JPEG, or WebP image (do **not** prefix with `data:image/png;base64,`).
- Encoded length must be **≤ 32 KiB** (`≤ 16,384 px` per side; automatically downsampled to `≤ 128 × 128`).

---

## 4. Building Type 1: `tool` Modules

When `"type": "tool"`, you must specify `"engine"` as one of **`"html_app"`**, **`"http_probe"`**, or **`"regex_extract"`**, along with only that engine's configuration keys.

---

### Engine A: `html_app` (Custom UI + `window.T4x` Native Bridge)

`html_app` lets you build a full custom pentesting tool using **HTML, CSS, and JavaScript** inside an isolated, sandboxed modal (`82%` screen height, `94%` screen width) with access to T4xSuite's native **`window.T4x`** bridge.

#### JSON Structure
```json
{
  "schema": "t4x-module-v1",
  "id": "jwt-header-inspector",
  "type": "tool",
  "name": "JWT Security Auditor",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "Decode JWT headers/claims, inspect expiration, and craft unsigned alg:none test tokens for Repeater.",
  "icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\"><rect x=\"3\" y=\"5\" width=\"18\" height=\"14\" rx=\"3\"/><path d=\"M7 12h10\"/></svg>",
  "engine": "html_app",
  "html_content": "<!doctype html><html lang=\"en\">...</html>"
}
```

#### Sandbox & Design Rules for `html_content`
- **Size Limit:** `html_content` must be non-blank UTF-8, max **512 KiB**.
- **Self-Contained Only:** All CSS (`<style>`) and JS (`<script>`) must be inline. T4xSuite injects a strict Content-Security-Policy blocking remote scripts, remote stylesheets, external images, `fetch()`/`XMLHttpRequest` directly from WebView, `localStorage`, and top-level navigation. All network calls **must** go through `window.T4x`.
- **T4x Obsidian Palette:** Match the app's dark-gold theme for a native look:
  - Canvas background: `#080A0E` | Card surface: `#0F141D` | Input fill: `#080A0E`
  - Border stroke: `#232B38` / `#2D3542` | Champagne Gold accent: `#D6B56D`
  - Primary text: `#F2F4F7` | Muted text: `#8E9BAE` | Green: `#76C182` | Red: `#CC5652`

#### Complete `window.T4x` Native Bridge API Reference

Every method on `window.T4x` executes safely on T4xSuite's background worker with verified platform TLS and strict resource caps:

##### 1. `window.T4x.httpRequest(method, url, headersJson, body)`
Executes a direct HTTP/HTTPS request (`Proxy.NO_PROXY`, verified TLS, no automatic redirects, `8s` connect / `12s` read timeout). Bypasses browser CORS restrictions completely.
- **Quota:** Max **25** HTTP calls per tool session.
- **Limits:** Request headers `≤ 16 KiB`, request body `≤ 128 KiB`, response headers `≤ 32 KiB`, response body `≤ 512 KiB`.
- **Parameters:**
  - `method`: `"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, `"HEAD"`, `"OPTIONS"`, or `"PATCH"`
  - `url`: Full `http://` or `https://` URL (no embedded credentials)
  - `headersJson`: JSON object string, e.g. `'{"Accept":"application/json","X-Api-Key":"test"}'`
  - `body`: Request payload string (`""` for GET/HEAD)
- **Returns (JSON String):**
  ```json
  {
    "status": 200,
    "headers": "content-type: application/json\nserver: nginx",
    "body": "{\"ok\":true}",
    "error": ""
  }
  ```

##### 2. `window.T4x.fetchCrtSubdomains(apexDomain)`
Queries Certificate Transparency logs (`crt.name` primary with automatic `crt.sh` fallback) using T4xSuite's streaming deduplicating parser.
- **Quota:** Max **5** lookups per tool session; retains up to **50,000** sorted, deduplicated hostnames (`64 MiB` streaming cap).
- **Parameters:** `apexDomain` — e.g. `"example.com"` (no scheme, port, or path).
- **Returns (JSON String):**
  ```json
  {
    "ok": true,
    "count": 4,
    "truncated": false,
    "subdomains": ["api.example.com", "dashboard.example.com", "example.com", "www.example.com"]
  }
  ```

##### 3. `window.T4x.listHistoryJs()`
Returns a read-only offline snapshot of captured JavaScript files from Proxy History (newest **250** captures; `CONNECT` tunnels and sensitive headers are excluded).
- **Returns (JSON String):**
  ```json
  {
    "ok": true,
    "items": [
      {
        "id": 42,
        "domain": "example.com",
        "method": "GET",
        "status": 200,
        "url": "https://example.com/assets/app.js",
        "mime": "application/javascript",
        "sizeBytes": 18420
      }
    ]
  }
  ```

##### 4. `window.T4x.readHistoryJsBody(exchangeId)`
Reads and automatically decompresses (`gzip` / `deflate`) the response body of a captured JavaScript exchange from History's disk spool off the main thread.
- **Limits:** Refuses raw spooled bodies `> 8 MiB` before reading; decoded text is capped at **1 MiB** (`1,048,576` characters) to prevent WebView OOM crashes.
- **Returns (JSON String):**
  ```json
  {
    "ok": true,
    "id": 42,
    "domain": "example.com",
    "url": "https://example.com/assets/app.js",
    "body": "const API_BASE = '/api/v1'; ..."
  }
  ```

##### 5. `window.T4x.toRepeater(rawHttpRequest)`
Sends a raw HTTP/1.1 request draft into an empty or newly created **Repeater** tab (max 8 tabs). Never auto-sends—the user retains full control.
- **Example:**
  ```javascript
  const raw = "GET /api/v1/users HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\n\r\n";
  window.T4x.toRepeater(raw);
  ```

##### 6. `window.T4x.copy(text)` & `window.T4x.saveTextFile(suggestedFilename, content)`
- `copy(text)`: Copies up to `256 KiB` UTF-8 text to the Android clipboard (marked sensitive) and shows a confirmation toast.
- `saveTextFile(filename, content)`: Launches Android's native **Save As** (SAF `ACTION_CREATE_DOCUMENT`) picker to export up to `16 MiB` of UTF-8 text (e.g. `.txt` or `.json` reports) without needing storage permissions.

---

### Engine B: `http_probe` (Sequential Path & Status Scanner)

Use `http_probe` when you want a zero-UI wordlist/endpoint checker. T4xSuite automatically renders a target URL input bar, progress counter, status badges, and one-tap **Send to Repeater** buttons for every match.

```json
{
  "schema": "t4x-module-v1",
  "id": "graphql-endpoint-finder",
  "type": "tool",
  "name": "GraphQL Endpoint Finder",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "Probe common GraphQL, playground, and introspection endpoints on an authorized target.",
  "icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\"><polygon points=\"12 2 21 7 21 17 12 22 3 17 3 7 12 2\"/></svg>",
  "engine": "http_probe",
  "method": "GET",
  "paths": [
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphiql",
    "/playground",
    "/altair"
  ],
  "match_statuses": [200, 400, 401, 403, 405]
}
```

- **`method`:** `"GET"` (default) or `"HEAD"`.
- **`paths`:** `1` to `500` relative paths (each must start with `/`, max `2,048` chars, no spaces or fragments).
- **`match_statuses`:** Optional array of HTTP status integers `100..599` (defaults to `[200, 204, 301, 302, 401, 403]`).
- **Execution Behavior:** Runs sequentially with `120ms` polite pacing, `6s` connect / `8s` read timeouts, no redirects, verified TLS, and a `4 KiB` response snippet preview per hit.

---

### Engine C: `regex_extract` (Website, JS List & History Scanner)

Use `regex_extract` to build custom pattern scanners. T4xSuite automatically gives your tool **3 built-in source modes** (`Website URL` auto-crawler, `JS URL List`, and `From History` offline analyzer) plus grouped findings with **Copy** and **To Repeater** buttons.

```json
{
  "schema": "t4x-module-v1",
  "id": "cloud-bucket-finder",
  "type": "tool",
  "name": "Cloud Storage & Bucket Finder",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "Extract AWS S3, GCS, Azure Blob, and DigitalOcean Spaces URLs from web pages, JS files, or Proxy History.",
  "icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\"><path d=\"M6 19h11a4 4 0 0 0 .5-7.97A5.5 5.5 0 0 0 6.8 9.5 3.5 3.5 0 0 0 6 19z\"/></svg>",
  "engine": "regex_extract",
  "regex_rules": [
    {
      "label": "AWS S3 Bucket",
      "pattern": "https?://[a-z0-9.-]+\\.s3(?:[.-][a-z0-9-]+)?\\.amazonaws\\.com(?:/[^\"'\\s<>]*)?",
      "group": 0
    },
    {
      "label": "Google Cloud Storage",
      "pattern": "https?://storage\\.googleapis\\.com/[a-z0-9._-]+(?:/[^\"'\\s<>]*)?",
      "group": 0
    },
    {
      "label": "Azure Blob Storage",
      "pattern": "https?://[a-z0-9-]+\\.blob\\.core\\.windows\\.net/[a-z0-9-]+(?:/[^\"'\\s<>]*)?",
      "group": 0
    }
  ]
}
```

- **`regex_rules`:** `1` to `64` rule objects (`label` max `64` chars, `pattern` max `2,048` chars, `group` `0..32` default `0`).
- **Escaping Tip:** Remember to double-escape backslashes inside JSON strings (e.g., `\\b`, `\\s`, `\\.`). Avoid catastrophic backtracking patterns like `(a+)+`—the engine enforces a `4,000,000` character-access / `2-second` budget per run.

---

## 5. Building Type 2: `payload` Modules

`payload` modules populate the **Payloads** tab. When opened, users can copy individual payloads, insert a payload at the cursor in **Repeater**, copy the whole pack, or load all items directly into **Intruder Lite** as a fuzzing wordlist.

```json
{
  "schema": "t4x-module-v1",
  "id": "ssrf-cloud-metadata",
  "type": "payload",
  "name": "SSRF & Cloud Metadata Payloads",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "Curated SSRF loopback, IPv6, decimal IP, and cloud metadata endpoint test strings.",
  "icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\"><path d=\"M4 7h16M4 12h10M4 17h13\"/></svg>",
  "category": "SSRF / Server-Side Request Forgery",
  "payloads": [
    "http://127.0.0.1:80/",
    "http://localhost:8080/admin",
    "http://[::1]:80/",
    "http://2130706433/",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
  ]
}
```

- **`category`:** Non-blank string, max **80** characters.
- **`payloads`:** `1` to `2,000` non-blank strings (max **4,096** characters each). Trailing spaces (such as `"admin' -- "`) are preserved verbatim.

---

## 6. Building Type 3: `wiki` Modules

`wiki` modules appear in the **Wiki** tab and render using T4xSuite's native Spannable Markdown reader. Any fenced code block (` ``` `) automatically receives a dark `#080A0E` card and a one-tap **Copy** button.

```json
{
  "schema": "t4x-module-v1",
  "id": "idor-testing-playbook",
  "type": "wiki",
  "name": "IDOR & Access Control Playbook",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "Practical methodology for testing horizontal and vertical Broken Object Level Authorization using History & Repeater.",
  "icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\"><path d=\"M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 0-3 3V4z\"/></svg>",
  "content_md": "# IDOR & Access Control Testing\n\n## 1. Capture Two Sessions\n1. Enable **Proxy** and browse sensitive endpoints as **User A**.\n2. Open **History**, select an API request, and tap **Send to Repeater**.\n\n## 2. Swap Authorization Headers\nReplace User A's token with **User B's** token and compare responses:\n\n```http\nGET /api/v1/orders/10492 HTTP/1.1\nHost: target.example.com\nAuthorization: Bearer <USER_B_TOKEN>\n```\n\n## 3. Bypass Tips\n- Test numeric IDs (`10491`, `10493`), UUID leakage in `/api/users`, and HTTP method overrides (`X-HTTP-Method-Override: PUT`).\n"
}
```

- **`content_md`:** Non-blank Markdown string, max **256 KiB** UTF-8.
- **Supported Markdown Syntax:** `#` / `##` / `###` headings, `**bold**`, `*italic*`, `- ` / `* ` bullet lists, `` `inline code` ``, and ` ``` ` fenced code blocks with one-tap Copy. Raw HTML tags are not rendered.

---

## 7. Testing & Importing Your `.t4x` Module

1. **Validate JSON Syntax:** Ensure your file has valid UTF-8 JSON with no trailing commas and properly escaped quotes/backslashes (`jq . my-tool.t4x` or `python3 -m json.tool my-tool.t4x`).
2. **Save as `<id>.t4x`:** Copy the file to your Android device's **`Download`** folder (e.g., `Download/my-tool.t4x`).
3. **Import into T4xSuite:**
   - Open **T4xSuite → Hub** (6th dock tab).
   - Tap **Import `.t4x`** in the top-right header (the picker opens directly in `Download`).
   - Select your `.t4x` file. If valid, T4xSuite will toast `"Installed '<Name>' into <Tools|Payloads|Wiki>"` and switch straight to that tab.
   - If a field violates a rule (e.g., an `http://` string inside `icon_svg` or an invalid regex), T4xSuite will show the exact validation error message so you can fix it immediately.

---

## 8. Publishing to the GitHub Store (`store/`)

Want to share your module with all T4xSuite users via **Hub → Store**? Submit a Pull Request to `tausifzaman/T4xSuite` with two changes:

### Step 1: Place Your `.t4x` File in the Matching Folder
- Tools → `store/tools/<id>.t4x`
- Payloads → `store/payloads/<id>.t4x`
- Wiki → `store/wiki/<id>.t4x`

### Step 2: Register Metadata in `store/index.json`
Add an entry to `store/index.json` whose `id`, `type`, `name`, `version`, `author`, and `description` match your `.t4x` file **identically**, and set `"path"` relative to `store/`:

```json
[
  {
    "id": "graphql-endpoint-finder",
    "type": "tool",
    "name": "GraphQL Endpoint Finder",
    "version": "1.0.0",
    "author": "Your Name",
    "description": "Probe common GraphQL, playground, and introspection endpoints on an authorized target.",
    "path": "tools/graphql-endpoint-finder.t4x",
    "icon_svg": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#D6B56D\" stroke-width=\"1.6\"><polygon points=\"12 2 21 7 21 17 12 22 3 17 3 7 12 2\"/></svg>"
  }
]
```

### Pre-PR Checklist
- [ ] Filename matches `<id>.t4x` and `schema` is `"t4x-module-v1"`.
- [ ] `icon_svg` contains no `xmlns` or `http(s)://` URLs.
- [ ] Tested on an Android device via **Import `.t4x`** with no validation errors.
- [ ] No private API keys, real target domains, or unauthorized data included.
