<div align="center">

<img src="assets/logo.png" alt="T4xSuite Logo" width="84" />

# T4xSuite

**Open-Source, Non-Root Android HTTP/HTTPS Intercepting Proxy, AI Security Assistant & HTTP Repeater**

[![Download Latest APK](https://img.shields.io/badge/Download-Latest%20APK-080A0E?style=for-the-badge&logo=android&logoColor=D6B56D&color=D6B56D&labelColor=080A0E)](https://github.com/tausifzaman/T4xSuite/releases/latest)
[![VirusTotal Clean](https://img.shields.io/badge/VirusTotal-0%2F65%20Clean-080A0E?style=for-the-badge&logo=virustotal&logoColor=55C99A&color=55C99A&labelColor=080A0E)](https://www.virustotal.com/gui/file/a45a7d8f99d3d790da06518fb5218c65add116c99027364753cc56b3eb5342aa?nocache=1)
[![Open Source](https://img.shields.io/badge/Open%20Source-GitHub-080A0E?style=for-the-badge&logo=github&logoColor=D6B56D)](https://github.com/tausifzaman/T4xSuite)
[![Android 10+](https://img.shields.io/badge/Android-10%2B%20(API%2029--35)-080A0E?style=for-the-badge&logo=android&logoColor=D6B56D)](https://github.com/tausifzaman/T4xSuite/releases/latest)

</div>

---

## Overview

**T4xSuite** (in-app header: **T4X SUITE**) is a free, **open-source**, **non-root** native Android web security testing workbench built as a lightweight **Burp Suite mobile alternative** for bug bounty hunters, penetration testers, security researchers, and Android developers.

It combines an isolated testing browser, a **Dual-Mode** loopback HTTP/HTTPS MITM proxy (working both **without VPN** for the built-in browser and **with an optional per-app local VPN** for third-party browsers like Brave/Chrome and external APKs), inline request/response interception, disk-spooled high-capacity traffic history, a multi-tab raw HTTP/1.1 Repeater with Decoder/Comparer/Intruder tools, and a **Native AI Security Assistant** (`@history`, `@repeater`, `@proxy`) directly on your Android device—with **zero root required**, **zero trackers**, and **no desktop PC**.

---

## Download, Installation & Verification

1. Visit the **[GitHub Releases](https://github.com/tausifzaman/T4xSuite/releases/latest)** page.
2. Download the latest `T4xSuite.apk` file under **Assets**.
3. Open the APK on your Android device (Android 10 / API 29 or newer) and tap **Install** (enable *Install from unknown sources* if prompted).

You can also check for new releases anytime directly inside the app via **About > Check update**, which opens an OBSIDIAN release dialog with Markdown changelogs and direct in-app APK download.


## Screenshots

<div align="center">

| Browser & Smart Search | Proxy & User CA Lab |
| :---: | :---: |
| <img src="assets/browser.jpg" alt="T4xSuite Testing Browser and Smart Address Bar" width="270" /> | <img src="assets/proxy2.jpg" alt="T4xSuite Loopback HTTP/HTTPS Proxy and CA Detection" width="270" /> |

| Traffic History | About & Update Checker |
| :---: | :---: |
| <img src="assets/history.jpg" alt="T4xSuite Live HTTP/HTTPS Traffic History" width="270" /> | <img src="assets/about.jpg" alt="T4xSuite About, Setup Tutorial and GitHub Release Checker" width="270" /> |

| Raw HTTP Repeater |
| :---: |
| <img src="assets/repeater.jpg" alt="T4xSuite Standalone Raw HTTP/1.1 Repeater" width="580" /> |

</div>

---

### Security, Privacy & VirusTotal Audit

T4xSuite is engineered with strict local-only boundaries, zero telemetry, and a minimal `AndroidManifest.xml`:

| Audit Check | Status / Details |
| :--- | :--- |
| **VirusTotal Scan** | **[0 Detections — 100% Clean](https://www.virustotal.com/gui/file/a45a7d8f99d3d790da06518fb5218c65add116c99027364753cc56b3eb5342aa?nocache=1)** |
| **APK SHA-256** | `a45a7d8f99d3d790da06518fb5218c65add116c99027364753cc56b3eb5342aa` |
| **Root Requirement** | **Non-Root** (works out of the box on stock, locked-bootloader Android devices) |
| **Trackers & Analytics** | **0 Trackers** (no Firebase, Google Analytics, Crashlytics, AdMob, or telemetry SDKs) |
| **AI & API Key Privacy** | **BYOK (Bring Your Own Key):** Connects directly to your configured OpenAI, OpenAI-Compatible, or Anthropic endpoint; API keys are encrypted locally via Android Keystore (`AES-GCM`), `Mask Auth` redacts sensitive headers by default, and AI outputs never auto-send requests |
| **Granted Permissions** | `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE` (`specialUse`), `POST_NOTIFICATIONS`, and `BIND_VPN_SERVICE` (strictly local, opt-in per-app routing only) |
| **Not Requested / Never Used** | No Storage (`READ/WRITE_EXTERNAL_STORAGE`), No `QUERY_ALL_PACKAGES`, No Accessibility Service, No Device Admin, No Location, Camera, Contacts, or Remote VPN Servers |
| **Cloud Backup** | Disabled (`android:allowBackup="false"`) so sensitive session keys, API keys, and CA material never upload to cloud backups |

---


## Key Features

### 1. Native AI Security Assistant
- **Floating OBSIDIAN AI Modal (`@history`, `@repeater`, `@proxy`):** Launch a centered 85% floating AI assistant directly from **History** or **Repeater**, tag live traffic or active drafts with gold-highlighted `@mentions`, and trigger context-aware analysis with quick-action cards.
- **Multi-Provider & Multi-Model Profiles:** Configure multiple profiles across **OpenAI** (native `/v1/responses` with `/chat/completions` fallback), **OpenAI-Compatible** gateways (auto-detecting Responses-only endpoints), and **Anthropic** (`/v1/messages` with prompt caching), plus 1-click **Fetch Models** from `/models`.
- **Zero-Junk Lazy Context & Privacy Guardrails:** Automatically strips `CONNECT` tunnels, static assets, and 38 tracker domains, collapses duplicate polling entries, masks `Authorization`/`Cookie` headers by default (**Mask Auth**), encrypts stored API keys in Android Keystore, and drafts generated HTTP requests into Repeater without auto-sending.
- **Native Markdown & Table Rendering:** Renders headings, bold/italic text, inline code, fenced code blocks with **Copy** and **Send to Repeater** actions, and horizontally scrollable native tables.

### 2. Isolated Testing Browser
- **Modern Obsidian Start Page & Smart Address Bar:** Minimal dark-glass start page featuring a `42×42` champagne-gold globe emblem, tap-to-focus search capsule, live JS readiness indicator, and smart URL/Google Search bar (distinguishing full `http://`/`https://` URLs, bare domains/`localhost`/IPv4 hosts, and keyword searches).
- **Mobile & Desktop Viewport Switch:** Toggle between standard Mobile mode and a framed Desktop (`Linux x86_64`) viewport in one tap during an active session.
- **Zero-Bloat Cache & Data Control:** Uses `LOAD_NO_CACHE` to prevent unnecessary disk cache accumulation and provides a confirmed **Clear Data** button to wipe WebView cache, cookies, `WebStorage`, form autocomplete, and navigation history.

### 3. Dual-Mode Non-Root HTTP/HTTPS Intercepting Proxy (In-App & External Apps)
- **No-VPN Mode (Built-In Browser):** Binds strictly to `127.0.0.1` on an ephemeral port (handling up to 64 concurrent connections and 32 I/O workers with explicit HTTP/1.1 ALPN negotiation) to intercept T4xSuite's built-in browser with **zero VPN service** and zero root privileges.
- **Per-App Local VPN Mode (Third-Party Browsers & APKs):** Route traffic from external browsers (**Brave**, **Chrome**, **Firefox**, etc.) and user-selected third-party APKs (via a searchable app picker with loading spinner) into the same MITM proxy without root—powered by an isolated IPv4 local `VpnService`, single-thread NIO `Selector` bridge, in-process Fake-IP DNS, and automatic QUIC-to-TCP fallback.
- **Opt-In HTTPS Inspection & Live CA Trust Check:** Generates an RSA-2048 local Certificate Authority encrypted at rest via Android Keystore AES-GCM, exports the public `.crt` certificate to `Download/T4X-SUITE` via MediaStore (requiring zero storage permissions), automatically checks Android's User CA trust store, and auto-enables HTTPS inspection on proxy start when installed.
- **Inline Request & Response Interception:** Pause HTTP and inspected HTTPS traffic inline, modify raw headers or payloads with automatic `Content-Length` recalculation, or forward original bytes untouched.

### 4. Multi-Tab HTTP/1.1 Repeater & Security Toolkit
- **Multi-Session Tabs & Landscape Split Workspace (`Rotate`):** Run up to 8 independent Repeater sessions (`1`, `2`, `3`, `+`) with safe tab-close triggers, switch cleanly between Request and Response in Portrait mode, or toggle **Rotate** for a full-screen 50/50 side-by-side split view with a draggable/resizable floating HTTP keypad and physical OTG keyboard shortcuts (`Ctrl+Enter` / `F5` to send).
- **Auto cURL-to-Raw-HTTP & Instant 4-Mode Response Viewer (`Pretty | Raw | Hex | Render`):** Paste any `curl` command or type header-only requests directly without manual blank-line formatting, and inspect syntax-highlighted Pretty/Raw text, Hex dumps, or safe native Image renders with zero lag.
- **Built-in Decoder, Comparer & Intruder Lite:** Encode/decode Base64, URL, HTML, Hex, Unicode, and Gzip or inspect/tamper JWT tokens in **Decoder**; diff requests/responses line-by-line in **Comparer**; run `§marker§` Number Range or Wordlist fuzzing in **Intruder**; and copy any request as `cURL` or `Python requests` in one tap.

### 5. Disk-Spooled Traffic History, Split Filtering & Session Save/Load
- **Zero-ANR Disk-Spooled Inspector & Session Persistence:** Offloads heavy request/response bodies to an app-private background cache spool (`cacheDir/t4x_history_spool`) while retaining up to 10,000 newest-first metadata records (48 MiB budget) with async 30-card batch rendering, split **`Request | Response`** detail tabs, sensitive header masking (`Set-Cookie`, `WWW-Authenticate`), one-tap **Send to Repeater**, and zero-permission Storage Access Framework **Save / Load Session** support.
- **Split Include & Exclude Filter Modal:** Filter traffic live with dedicated **Include** (emerald) and **Exclude** (coral) tabs featuring slim auto-apply toggle chips (`2×2` quick asset/noise toggles, `CONNECT` tunnels hidden by default with context-aware notes, tracker exclusions, status codes `1xx`–`5xx`, MIME chips `JS`/`JSON`/`GRAPHQL`, and wildcard domain/URL rules) plus full-body keyword search and an offline `.har` review viewer.

---

## HTTPS Interception Setup Guide

1. Open **T4xSuite** and go to the **Proxy** tab.
2. Tap **Generate CA** (or **Export CA certificate**) to save `T4X-SUITE-CA.crt` into `Download/T4X-SUITE`.
3. Open your Android **Settings > Security & privacy > More security settings > Encryption & credentials > Install a certificate > CA certificate** (menu wording varies by device) and select `T4X-SUITE-CA.crt`.
4. Return to **T4xSuite**—the status will automatically update to **CA stored & installed in Android**.
5. Choose **In-App Browser** (no VPN) and tap **Start proxy** to test inside T4xSuite—or switch to **External Apps (VPN)**, select **Brave**, **Chrome**, or any target APK, and tap **Start VPN & proxy** to intercept, inspect, and analyze external app traffic with AI.

---

## Technical Specifications

| Specification | Details |
| :--- | :--- |
| **Application Name** | T4xSuite (`dev.t4xsuite`) |
| **Latest Release** | [v1.0.0](https://github.com/tausifzaman/T4xSuite/releases/latest) (`versionCode 10`) |
| **Supported OS** | Android 10 (API 29) to Android 15 (API 35) |
| **Root / Trackers** | **Non-Root** · **0 Trackers** · 100% Native Kotlin & Android Views |
| **AI Assistant Engine** | BYOK Multi-Provider (`OpenAI` Responses/Chat, `OpenAI-Compatible`, `Anthropic` Messages) · Keystore-Encrypted Keys |
| **Storage & Spooling** | App-private disk body spool (`cacheDir`) + 10,000-exchange / 48 MiB metadata ring buffer |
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
