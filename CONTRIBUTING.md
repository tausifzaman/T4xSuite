# Contributing to T4xSuite

Thank you for your interest in contributing to **T4xSuite**! Whether you are reporting a bug, requesting a new feature, fixing issues in the Kotlin source code, or publishing a new `.t4x` module to the Hub Store, we welcome your contributions.

> **Responsible & Authorized Use:** T4xSuite is built exclusively for authorized security testing, research, and education. All contributions, modules, payloads, and documentation must adhere to ethical security standards.

---

## Table of Contents
1. [Reporting Bugs](#1-reporting-bugs)
2. [Requesting New Features (`enhancement`)](#2-requesting-new-features-enhancement)
3. [Publishing `.t4x` Modules to the GitHub Store](#3-publishing-t4x-modules-to-the-github-store)
4. [Contributing Code Fixes & Pull Requests](#4-contributing-code-fixes--pull-requests)
5. [Security & Quality Guidelines](#5-security--quality-guidelines)

---

## 1. Reporting Bugs

Before opening a new bug report, please search the [existing issues](https://github.com/tausifzaman/T4xSuite/issues) to see if the problem has already been reported.

When submitting a bug report, please include:
- **App Version:** (e.g., `v1.1.0`)
- **Android Version & Device:** (e.g., Android 14 / 15, device model)
- **Mode:** In-App Browser or External Apps (VPN)
- **Steps to Reproduce:** Clear, step-by-step instructions
- **Expected vs. Actual Behavior:** What should happen vs. what happened (include screenshots or non-sensitive error messages if helpful)

---

## 2. Requesting New Features (`enhancement`)

Have an idea for a new pentesting feature, UI improvement, or workflow enhancement?

1. Open a new **GitHub Issue** describing your use case and how the feature would work.
2. Apply the **`enhancement`** label to your issue so it can be tracked and prioritized properly.
3. Keep feature proposals aligned with T4xSuite's core design principles: **lightweight, native Kotlin/JS/HTML, offline-capable, and privacy-respecting**.

---

## 3. Publishing `.t4x` Modules to the GitHub Store

Anyone can build and contribute custom **Tools** (`html_app`, `http_probe`, `regex_extract`), **Payload Packs** (`payload`), or **Wiki Guides** (`wiki`) to the official **T4xSuite Hub Store**.

### Mandatory Rules Before Submitting
1. **Read the `.t4x` Authoring Specification First:**
   Before creating or uploading any module, carefully read the full schema, security sandbox rules, icon constraints, and `window.T4x` bridge documentation here:
   👉 **[T4xSuite `.t4x` Module Guide (`others/t4x.md`)](https://github.com/tausifzaman/T4xSuite/blob/main/others/t4x.md)**

2. **Ensure Your Module `id` Is 100% Unique (No ID Collisions):**
   - Check `store/index.json` and the existing folders (`store/tools/`, `store/payloads/`, `store/wiki/`) before choosing your `"id"`.
   - Your `"id"` **must not match or collide** with any existing module ID in the store or built-in starter modules (e.g., `crt-subdomain-finder`, `js-analyzer`, `owasp-sqli`, `t4x-module-guide`, `bug-bounty-authz-logic-playbook`).
   - Use a descriptive, lowercase slug matching `^[a-z0-9._-]{2,64}$` (for example: `graphql-introspection-auditor` or `cors-misconfig-checker`), and name your file `<id>.t4x`.

3. **Place Files in the Correct Store Structure:**
   - Save your module under the matching directory:
     - `store/tools/<id>.t4x`
     - `store/payloads/<id>.t4x`
     - `store/wiki/<id>.t4x`
   - Register your module's metadata (`id`, `type`, `name`, `version`, `author`, `description`, `path`, and optional `icon_svg` / `icon_base64`) inside **`store/index.json`**, ensuring every field matches your `.t4x` file identically.

4. **Test Locally on Device First:**
   - Import your `.t4x` file via **Hub → Import `.t4x`** in T4xSuite to verify zero JSON/schema/SVG validation errors, proper OBSIDIAN dark/gold UI rendering, and smooth execution.

---

## 4. Contributing Code Fixes & Pull Requests

This public repository hosts the core Kotlin source files (`.kt`) for transparency, community code review, and bug fixes (build scripts and signing toolchains are not included in this repository).

If you spot a bug, edge case, or logic issue in the Kotlin source code:

1. **Inspect the Kotlin Source:** Review the relevant `.kt` files in the repository to pinpoint the root cause.
2. **Keep Changes Clean & Focused:** Write idiomatic, self-contained Kotlin fixes without introducing external library dependencies or weakening existing TLS, VPN, or WebView sandbox checks.
3. **Open a Pull Request:** Submit a clear PR describing the bug you found in the code, how your fix resolves it, and any edge cases considered. (If you prefer not to write code, you can also open an Issue pointing to the exact `.kt` file and problem.)

---

## 5. Security & Quality Guidelines

- **No Secrets or Private Data:** Never commit signing keys (`*.jks`, `*.keystore`, `signing.env`), live API tokens, private target URLs, or captured customer data.
- **No Remote Subresources in `html_app`:** HTML mini-apps must be 100% self-contained (`<style>` and `<script>` inline) and route all network calls exclusively through the bounded `window.T4x` bridge.
- **Clean SVG Icons:** Omit `xmlns` and any `http://` or `https://` strings inside `icon_svg` (use `<svg viewBox="0 0 24 24" ...>` with basic `path`, `circle`, and `rect` elements).
