<div align="center">

<h3>
  <img src="assets/logo.png" alt="" width="10%" align="middle" />&nbsp;&nbsp;<img src="assets/t4xsuite.svg" alt="T4xSuite - Open-Source Non-Root Android HTTP/HTTPS Intercepting Proxy & Burp Suite Mobile Alternative" title="T4xSuite Android Web Security Testing Workbench" width="68%" align="middle" />
</h3>


**Open-Source Android Pentesting Suite — HTTP/HTTPS Intercepting Proxy, Repeater & AI Security Assistant**

[![Download Latest APK](https://img.shields.io/badge/Download-Latest%20APK-D6B56D?style=flat&logo=android&logoColor=D6B56D&labelColor=080A0E)](https://github.com/tausifzaman/T4xSuite/releases/latest)
[![VirusTotal Clean](https://img.shields.io/badge/VirusTotal-0%2F65%20Clean-55C99A?style=flat&logo=virustotal&logoColor=55C99A&labelColor=080A0E)](https://www.virustotal.com/gui/file/d571c0f2c8630962e986ba88c2ed11005531e6e934c237df722163b96fabe038?nocache=1)
[![Open Source](https://img.shields.io/badge/Open%20Source-GitHub-080A0E?style=flat&logo=github&logoColor=D6B56D&labelColor=555555)](https://github.com/tausifzaman/T4xSuite)
[![Android 10+](https://img.shields.io/badge/Android-10--15%20-080A0E?style=flat&logo=android&logoColor=D6B56D&labelColor=555555)](https://github.com/tausifzaman/T4xSuite/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/tausifzaman/T4xSuite/total?style=flat&logo=github&logoColor=D6B56D&label=Downloads&labelColor=0F141D&color=D6B56D)](https://github.com/tausifzaman/T4xSuite/releases)


</div>

---

## Introduction

**T4xSuite** is a free, **open-source**, **non-root** native Android web security testing workbench built as a lightweight **Burp Suite mobile alternative** for bug bounty hunters, penetration testers, security researchers, and Android developers.

It combines an isolated testing browser, a **Dual-Mode** loopback HTTP/HTTPS MITM proxy with **HTTP/2, WebSocket, SSE & gRPC** support (working both **without VPN** for the built-in browser and **with an optional per-app local VPN** for third-party browsers like Brave/Chrome and external APKs), inline request/response interception, disk-spooled high-capacity traffic history, a multi-tab raw HTTP/1.1 Repeater with Decoder/Comparer/Intruder tools, and a **Native AI Security Assistant** directly on your Android device—with **zero root required**, **zero trackers**, and **no desktop PC**.

---

## Download, Installation & Verification

1. Visit the **[GitHub Releases](https://github.com/tausifzaman/T4xSuite/releases/latest)** page.
2. Download the latest `T4xSuite.apk` file under **Assets**.

> You can also check for new releases anytime directly inside the app via **About > Check update**. T4xSuite also checks for the latest GitHub release once every 7 days when you open the app (not in the background) and shows the update dialog if a newer version is available.


## Screenshots

<div align="center">
  <img src="assets/1.jpg" alt="T4xSuite Isolated Testing Browser, Selected-App VPN Proxy, and Live HTTP/HTTPS Traffic History" width="100%" />
  <img src="assets/2.jpg" alt="T4xSuite Multi-Tab Raw HTTP Repeater, Native AI Security Assistant, and About Screen" width="100%" />

</div>


---

### Security, Privacy & VirusTotal Audit

T4xSuite is engineered with strict local-only boundaries, zero telemetry, and a minimal `AndroidManifest.xml`:

| Audit Check | Status / Details |
| :--- | :--- |
| **VirusTotal Scan** | **[0 Detections — 100% Clean](https://www.virustotal.com/gui/file/d571c0f2c8630962e986ba88c2ed11005531e6e934c237df722163b96fabe038?nocache=1)** |
| **APK SHA-256** | `d571c0f2c8630962e986ba88c2ed11005531e6e934c237df722163b96fabe038` |
| **Root Requirement** | **Non-Root** (works out of the box on stock, locked-bootloader Android devices) |
| **Trackers & Analytics** | **0 Trackers** (no Firebase, Google Analytics, Crashlytics, AdMob, or telemetry SDKs) |
| **AI & API Key Privacy** | **BYOK (Bring Your Own Key):** Connects directly to your configured OpenAI, OpenAI-Compatible, or Anthropic endpoint; API keys are encrypted locally via Android Keystore (`AES-GCM`), `Mask Auth` redacts sensitive headers by default, and AI outputs never auto-send requests |
| **Granted Permissions** | `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE` (`specialUse`), `POST_NOTIFICATIONS`, and `BIND_VPN_SERVICE` (strictly local, opt-in per-app routing only) |
| **Not Requested / Never Used** | No Storage (`READ/WRITE_EXTERNAL_STORAGE`), No `QUERY_ALL_PACKAGES`, No Accessibility Service, No Device Admin, No Location, Camera, Contacts, or Remote VPN Servers |
| **Cloud Backup** | Disabled (`android:allowBackup="false"`) so sensitive session keys, API keys, and CA material never upload to cloud backups |

---


## Key Features

### 1. Native AI Security Assistant
- **In-App OBSIDIAN AI Modal (`@history`, `@repeater`, `@proxy`):** Launch an AI assistant modal directly from **History** or **Repeater**, tag live traffic or active drafts with `@mentions`, and trigger context-aware analysis with quick-action cards.
- **Multi-Provider & Multi-Model Profiles:** Configure multiple profiles across **OpenAI** (native `/v1/responses` with `/chat/completions` fallback), **OpenAI-Compatible** gateways (auto-detecting Responses-only endpoints), and **Anthropic** (`/v1/messages` with prompt caching), plus 1-click **Fetch Models** from `/models`.
- **Zero-Junk Lazy Context & Privacy Guardrails:** Automatically strips `CONNECT` tunnels, static assets, and 38 tracker domains, collapses duplicate polling entries, masks `Authorization`/`Cookie` headers by default (**Mask Auth**), encrypts stored API keys in Android Keystore, and drafts generated HTTP requests into Repeater without auto-sending.
- **Native Markdown & Table Rendering:** Renders headings, bold/italic text, inline code, fenced code blocks with **Copy** and **Send to Repeater** actions, and horizontally scrollable native tables.

### 2. Isolated Testing Browser
- **Obsidian Start Page, Search Engine Switcher & Live DOM Source:** Minimal dark-glass start page with a compact **Google / DuckDuckGo / Brave** search engine switcher, unified URL vs. keyword routing, and a **Live DOM Source** viewer (pretty-print, syntax highlight, search, copy, or send to Repeater).
- **Mobile & Desktop Viewport Switch:** Toggle between standard Mobile mode and a framed Desktop (`Linux x86_64`) viewport in one tap during an active session.
- **In-App Downloads, File Uploads & Smart Cookie/Cache Control:** Supports native `HTTP(S)`, `data:`, and `blob:` downloads into `Download/T4X-SUITE`, `<input type="file">` uploads, icon-only `LOAD_NO_CACHE` **Refresh**, automatic cleanup of non-Google cookies on launch while preserving Google trust/CAPTCHA cookies, and a confirmed **Clear Data** button that wipes 100% of cookies, cache, `WebStorage`, form autocomplete, and history.

### 3. Dual-Mode Non-Root HTTP/HTTPS Intercepting Proxy (In-App & External Apps)
- **No-VPN Mode (Built-In Browser):** Binds strictly to `127.0.0.1` on an ephemeral port (handling up to **128 concurrent connections and 128 I/O workers** with `>1 MiB` streaming uploads up to `256 MiB`, staggered IPv4-first connection racing, deadline-bounded verified TLS failover, and HTTP/2 (`h2`) / HTTP/1.1 ALPN negotiation) to intercept T4xSuite's built-in browser with **zero VPN service** and zero root privileges.
- **Per-App Local VPN Mode (Third-Party Browsers & APKs):** Route traffic from external browsers (**Brave**, **Chrome**, **Firefox**, etc.) and user-selected third-party APKs (via a searchable app picker) into the same MITM proxy without root—powered by a native Rust & Kotlin local `VpnService` engine, in-process Fake-IP DNS, IPv6 fast-fallback (`::/0`) with dual-stack upstream dialing, and automatic QUIC-to-TCP fallback.
- **Opt-In HTTPS Inspection & Keystore CA Vault:** Generates an RSA-2048 local Certificate Authority encrypted at rest via Android Keystore AES-GCM, exports the public `.crt` certificate to `Download/T4X-SUITE` via MediaStore (requiring zero storage permissions), and keeps HTTPS interception strictly opt-in via an explicit toggle in the **Proxy** tab.
- **Inline Request & Response Interception:** Pause HTTP and inspected HTTPS traffic inline, modify raw headers or payloads with automatic `Content-Length` recalculation, or forward original bytes untouched.
- **Burp-Style Match & Replace Rules:** Automatically rewrite HTTP and inspected HTTPS requests/responses on the fly across 7 rule types (`Request header`, `Request body`, `Response header`, `Response body`, `Request param name`, `Request param value`, `Request first line`) with literal or regex matching, blank-match header injection, and automatic `Content-Length` repair.

### 4. Multi-Tab HTTP/1.1 Repeater & Security Toolkit
- **Multi-Session Tabs & Landscape Split Workspace (`Rotate`):** Run up to 8 independent Repeater sessions (`1`, `2`, `3`, `+`) with safe tab-close triggers, switch cleanly between Request and Response in Portrait mode, or toggle **Rotate** for a full-screen 50/50 side-by-side split view with a draggable/resizable floating HTTP keypad and physical OTG keyboard shortcuts (`Ctrl+Enter` / `F5` to send).
- **Auto cURL-to-Raw-HTTP, IPv6 URLs & Instant 4-Mode Response Viewer (`Pretty | Raw | Hex | Render`):** Paste any `curl` command, send requests to bracketed IPv6 targets (e.g. `http://[::1]/`), and inspect syntax-highlighted Pretty/Raw text (with native Rust **Brotli (`br`)**, **Zstd**, Gzip, and Deflate decompression plus streaming prefix previews for large payloads), Hex dumps, or safe native Image renders with zero lag.
- **Built-in Decoder, Comparer & Intruder Lite:** Encode/decode Base64, URL, HTML, Hex, Unicode, and Gzip or inspect/tamper JWT tokens in **Decoder**; diff requests/responses line-by-line in **Comparer**; run `§marker§` Number Range or Wordlist fuzzing in **Intruder**; and copy any request as `cURL` or `Python requests` in one tap.

### 5. Disk-Spooled Traffic History, Split Filtering & Session Save/Load
- **Zero-ANR Disk-Spooled Inspector & Session Persistence:** Offloads heavy request/response bodies up to `16 MiB` into a bounded `64 MiB` A/B rotating cache spool (`cacheDir`) with `64 KiB` scroll-on-demand chunk loading (`256 KiB` sliding window), retaining up to 10,000 newest-first metadata records (48 MiB budget) with async 30-card batch rendering, split **`Request | Response`** detail tabs with full unmasked headers (`Set-Cookie`, `Cookie`, `Authorization`), post-stop body inspection, one-tap **Send to Repeater**, and zero-permission Storage Access Framework **Save / Load Session** support.
- **Split Include & Exclude Filter Modal:** Filter traffic live with dedicated **Include** and **Exclude** tabs featuring instant-preview chips (quick asset/noise toggles, **Hide CONNECT**, tracker exclusions, status classes `1xx`–`5xx`, MIME filters `JS`/`JSON`/`GRAPHQL`, and wildcard domain/URL rules) plus full-body keyword search and an offline `.har` review viewer.
- **Protocol Filter Pills & Swipe-to-Delete:** Switch between **`All | HTTP | WebSocket | SSE | gRPC`** live streams in one tap, and swipe History rows right to delete individual entries quickly.

### 6. Modular HUB Workbench & GitHub `.t4x` Store
- **Tools, Payloads & Wiki in One Native Tab:** Extend T4xSuite without APKs or heavy runtimes using lightweight `.t4x` JSON modules—featuring built-in **Certificate Subdomain Finder**, **JavaScript Endpoint & Secret Review** (with offline History JS inspection), curated **OWASP SQLi Payload Packs** (1-tap Repeater & Intruder handoffs), offline pentest **Wiki** playbooks, and a **Native `ffuf`-Style Web Fuzzer** (via the GitHub Store) with parallel fuzzing, wildcard calibration, smart directory recursion, and WAF diagnostics.

- **GitHub Store & Local `.t4x` Import:** Browse, install, and update community or custom `.t4x` tools directly from the integrated GitHub Store (with ETag caching) or import local `.t4x` modules via Android's document picker.

> [!NOTE]
> **Explore Full Documentation:** Want a complete walkthrough of every module, workflow, and `.t4x` authoring guide? Visit the **[T4xSuite Official Wiki](https://github.com/tausifzaman/T4xSuite/wiki)**.

---

## HTTPS Interception Setup Guide

1. Open **T4xSuite** and go to the **Proxy** tab.
2. Tap **Generate CA** (or **Export CA certificate**) to save `T4X-SUITE-CA.crt` into `Download/T4X-SUITE`.
3. Open your Android **Settings > Security & privacy > More security settings > Encryption & credentials > Install a certificate > CA certificate** (menu wording varies by device) and select `T4X-SUITE-CA.crt`.
4. Return to **T4xSuite**, open the **Proxy** tab, and toggle **HTTPS Inspection** ON.
5. Choose **In-App Browser** (no VPN) and tap **Start proxy** to test inside T4xSuite—or switch to **External Apps (VPN)**, select **Brave**, **Chrome**, or any target APK, and tap **Start VPN & proxy** to intercept, inspect, and analyze external app traffic with AI.

---

## Technical Specifications

| Specification | Details |
| :--- | :--- |
| **Application Name** | T4xSuite (`dev.t4xsuite`) |
| **Latest Release** | [v1.5.0](https://github.com/tausifzaman/T4xSuite/releases/latest) (`versionCode 15`) |
| **Supported OS** | Android 10 (API 29) to Android 15 (API 35) |
| **Root / Trackers** | **Non-Root** · **0 Trackers** · Native Kotlin, Android Views & Rust (libt4x_core.so) Core  |
| **AI Assistant Engine** | BYOK Multi-Provider (`OpenAI` Responses/Chat, `OpenAI-Compatible`, `Anthropic` Messages) · Keystore-Encrypted Keys |
| **Storage & Spooling** | Bounded `64 MiB` A/B rotating disk body spool (`16 MiB` per-body streaming cap, `64 KiB` windowed reader) + 10,000-exchange / 48 MiB metadata ring buffer |
| **Manifest Permissions** | `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `POST_NOTIFICATIONS`, `BIND_VPN_SERVICE` (`allowBackup="false"`) |
| **Cryptographic Storage** | Local CA private key and AI API keys encrypted at rest using Android Keystore AES-GCM |

---

## Legal Disclaimer

**T4xSuite** is an open-source security testing tool intended strictly for authorized penetration testing, educational research, and debugging applications or infrastructure that you own or have explicit permission to assess. Unauthorized interception or testing of third-party systems is prohibited. The developer assumes no liability for misuse.

---


## Developer

<div align="center">

<img src="https://github.com/tausifzaman.png" width="90" alt="Tausif Zaman"/>

## Tausif Zaman

*Developer · Security Researcher · Tool Builder*

[![Website](https://img.shields.io/badge/🌐_Website-tausifzaman.online-00C853?style=for-the-badge&logoColor=white)](https://tausifzaman.online)
&nbsp;
[![GitHub](https://img.shields.io/badge/GitHub-@tausifzaman-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/tausifzaman)



![Kotlin](https://img.shields.io/badge/Kotlin-7F52FF?style=flat-square&logo=kotlin&logoColor=white)
![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![PHP](https://img.shields.io/badge/PHP-777BB4?style=flat-square&logo=php&logoColor=white)
![Android](https://img.shields.io/badge/Android-3DDC84?style=flat-square&logo=android&logoColor=white)
![Web%20Security](https://img.shields.io/badge/Web_Security-FF4444?style=flat-square&logo=hackerone&logoColor=white)

</div>
