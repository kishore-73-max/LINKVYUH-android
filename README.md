# LINKVYUH Android

**LINKVYUH** is an Android phishing-link protection application built with **Kotlin**, **Jetpack Compose**, and **Material 3**. It intercepts `http://` and `https://` links before they open in an external browser, scans them through the LINKVYUH FastAPI backend, and enforces a **fail-closed browser launch gate** so suspicious or unverified links are never opened silently.

---

## Table of Contents

- [Overview](#overview)
- [Problem Statement](#problem-statement)
- [Key Features](#key-features)
- [Architecture & App Workflow](#architecture--app-workflow)
- [Technology Stack](#technology-stack)
- [Backend Integration](#backend-integration)
- [Fail-Closed Browser Launch Mechanism](#fail-closed-browser-launch-mechanism)
- [Debug vs. Release Configuration](#debug-vs-release-configuration)
- [Installation & Build Instructions](#installation--build-instructions)
- [Release Signing Requirements](#release-signing-requirements)
- [Screenshots](#screenshots)
- [Running Tests](#running-tests)
- [Current Limitations](#current-limitations)
- [Roadmap](#roadmap)

---

## Overview

When a user taps a link in another app, LINKVYUH acts as an inspection shield:

1. Intercepts the `http://` or `https://` intent.
2. Submits the URL to the configured LINKVYUH backend (`POST /api/v1/scan`).
3. Displays the authoritative risk decision (`CONFIRMED_MALICIOUS`, `SUSPICIOUS`, `NO_KNOWN_THREAT_DETECTED`, `UNKNOWN`, `PROVIDER_UNAVAILABLE`, or `INCOMPLETE_SCAN`), risk score/band, confidence, verification gaps, and individual local URL heuristic signals.
4. Blocks confirmed malicious links outright and requires explicit confirmation for suspicious, unknown, incomplete, or unavailable scans.

---

## Problem Statement

On mobile devices, phishing URLs often hide behind shortened links, deceptive subdomains, or small address bars. Opening tapped links directly in a browser exposes users immediately — and apps that default to "allow on error" or treat "no heuristic match" as "safe" give users a false sense of security.

LINKVYUH fails closed: if a scan fails, times out, returns malformed data, or lacks authoritative reputation verification, the app clearly informs the user and blocks one-tap launching.

---

## Key Features

- **HTTP/HTTPS Link Interception:** Registers `ACTION_VIEW` (`DEFAULT`, `BROWSABLE`) intent filters for `http` and `https` links (`singleTask` launch mode).
- **Automatic Scanning & Session Safety:** `ScanSessionGuard` cancels superseded scan jobs and prevents stale responses from updating the UI when a new link arrives.
- **Authoritative 6-Decision Risk UI:** Distinct Material 3 status cards for `CONFIRMED_MALICIOUS`, `SUSPICIOUS`, `NO_KNOWN_THREAT_DETECTED`, `UNKNOWN`, `PROVIDER_UNAVAILABLE`, and `INCOMPLETE_SCAN`.
- **Clear Local Heuristic Breakdown:** Separates the overall risk decision/band from the **`LOCAL URL HEURISTICS — INDIVIDUAL SIGNAL SEVERITY`** section, showing each signal's name, `+X pts` contribution badge, severity pill, and description.
- **Fail-Closed Clean Verification:** `hasVerifiedCleanReputation()` checks non-empty provider lists, consistent `enabled`/`answered` counts, legacy reputation consistency, and a 1-hour cache freshness limit on cached clean results.
- **Safe External Browser Handoff:** Queries installed browsers via `<queries>` and forwards approved links externally without creating redirect loops back into LINKVYUH.
- **Hardened Release Networking:** Cleartext HTTP blocked in release builds, system CAs only, R8 keep rules for Retrofit, `allowBackup="false"`, and zero developer override controls in release.

---

## Architecture & App Workflow

```mermaid
flowchart TD
    Tap["User taps HTTP/HTTPS link"] --> Main["MainActivity (singleTask)"]
    Main --> Validate["LinkValidator"]
    Validate -->|Valid http/https| Session["ScanSessionGuard (new session ID)"]
    Session --> Repo["ScanRepository (Retrofit / OkHttp)"]
    Repo -->|POST /api/v1/scan| Backend["LINKVYUH FastAPI Backend"]
    Backend --> Parse["ScanResponse + effectiveDecision"]
    Parse --> UI["LinkShieldScreen (Compose / Material 3)"]
    UI -->|User taps Open| Gate["BrowserLaunchGate"]
    Gate -->|CONFIRMED_MALICIOUS| Block["Blocked (never launched)"]
    Gate -->|SUSPICIOUS / UNKNOWN / INCOMPLETE / UNAVAILABLE| Confirm["Bound Confirmation Dialog"]
    Confirm -->|Explicit accept| Launch["BrowserLauncher (external browser)"]
    Gate -->|NO_KNOWN_THREAT_DETECTED| Launch
```

### Project Structure

```text
app/src/
├── main/
│   ├── AndroidManifest.xml          # Permissions, browser <queries>, HTTP/HTTPS intent filters
│   ├── keepRules/rules.keep         # R8/Retrofit release keep rules
│   ├── res/xml/
│   │   └── network_security_config.xml  # Release policy: cleartext disabled, system CAs only
│   └── java/com/linkvyuh/app/
│       ├── MainActivity.kt          # Intent handling, scan lifecycle & browser picker dialog
│       ├── config/BackendConfig.kt  # Debug override vs. release HTTPS-only validation
│       ├── domain/
│       │   ├── BrowserLaunchGate.kt # Fail-closed launch gate & PendingOverrideConfirmation
│       │   └── LinkValidator.kt     # Input URL validation
│       ├── launcher/BrowserLauncher.kt # Safe external browser forwarding
│       ├── model/
│       │   ├── LinkInspectionState.kt
│       │   └── ScanUiState.kt
│       ├── network/
│       │   ├── ApiClient.kt         # OkHttp/Retrofit factory & timeouts
│       │   ├── LinkvyuhApiService.kt # Retrofit interface (GET health, POST api/v1/scan)
│       │   ├── NetworkResult.kt
│       │   ├── ScanRepository.kt    # Payload validation & safe error mapping
│       │   └── models/              # HealthResponse, ScanRequest, ScanResponse
│       └── ui/
│           ├── screens/LinkShieldScreen.kt # Shield UI, decision cards & heuristic rows
│           └── theme/               # Material 3 colors, typography & theme
├── debug/                           # Debug-only manifest & network security config override
└── test/java/com/linkvyuh/app/
    ├── M021HardeningTest.kt         # Release config & hardening tests
    ├── NetworkEndpointTest.kt       # ScanResponse, clean verification & gate tests
    └── ExampleUnitTest.kt
```

---

## Technology Stack

- **Language:** Kotlin (`2.2.10`)
- **UI:** Jetpack Compose + Material 3
- **Networking:** Retrofit + OkHttp + Gson
- **Build:** Gradle (Kotlin DSL), `minSdk 26`, `targetSdk 37`, `compileSdk 37`
- **Testing:** JUnit JVM unit tests (`testDebugUnitTest`)

---

## Backend Integration

The app communicates with the companion **LINKVYUH Backend** (FastAPI):

- `GET health` — backend connectivity check
- `POST api/v1/scan` — request body `{"url": "<target_url>"}`

**Timeouts (`ApiClient.kt`):**
- Connect: `10s`
- Read: `25s` (accommodates optional backend deep inspection)
- Write: `10s`
- Total call: `30s`

**Privacy & Logging:**
- HTTP logging is strictly disabled in release builds.
- Debug logging uses `HttpLoggingInterceptor.Level.BASIC` and masks query/userinfo values so tokens and raw payloads are not printed to Logcat.

---

## Fail-Closed Browser Launch Mechanism

Every browser launch path passes through `BrowserLaunchGate.authorize()`:

| State / Classification | Launch Behavior |
|---|---|
| `Idle`, `Loading`, `Error` | **Blocked** (no trustworthy scan decision) |
| URL mismatch (`expectedUrl != requestedUrl`) | **Blocked** |
| Explicit `known_malicious` threat intel | **Always blocked** (cannot be overridden even if `confirmationGranted = true`) |
| `CONFIRMED_MALICIOUS` | **Always blocked** |
| `SUSPICIOUS`, `UNKNOWN`, `PROVIDER_UNAVAILABLE`, `INCOMPLETE_SCAN` | **Blocked until explicit confirmation** via `PendingOverrideConfirmation` bound to the exact URL, classification, and `scanSessionId` |
| `NO_KNOWN_THREAT_DETECTED` | Allowed after verified scan completion |

If a new link arrives while a confirmation dialog is open, the stale dialog is invalidated automatically and cannot authorize the new link.

---

## Debug vs. Release Configuration

| Setting | Debug Build | Release Build |
|---|---|---|
| Cleartext HTTP | Permitted for local development via `src/debug/res/xml/network_security_config.xml` | **Disabled** (`cleartextTrafficPermitted="false"`, system CAs only) |
| Backend URL | Configurable via developer dialog (`ALLOW_BACKEND_OVERRIDE=true`) | Build-time `LINKVYUH_RELEASE_BACKEND_URL` only; **fails closed (`""`)** if unset or invalid |
| Public-host check | Emulator / local LAN allowed | Rejects `http://`, `localhost`, loopback, emulator, link-local, RFC 1918 private IPs, and embedded userinfo |
| HTTP logging | `BASIC` (sanitized) | **Disabled** |
| Developer UI controls | Visible | **Hidden & ignored** |

---

## Installation & Build Instructions

### Prerequisites
- Android Studio (with bundled JBR / JDK 17+)
- Android SDK matching `compileSdk 37`
- Running instance of `LINKVYUH-backend`

### Clone & Open

```bash
git clone https://github.com/kishore-73-max/LINKVYUH-android.git
cd LINKVYUH-android
```

Open the folder in Android Studio or build from the command line.

### Build Debug APK

```bash
# Linux / macOS:
./gradlew assembleDebug --no-daemon --console=plain
# Windows (PowerShell):
.\gradlew.bat assembleDebug --no-daemon --console=plain
```

### Build Signed Release APK

Supply the release HTTPS backend URL and all four signing properties via environment variables, Gradle properties, or an untracked `keystore.properties` file:

```bash
LINKVYUH_RELEASE_BACKEND_URL="https://<YOUR_API_DOMAIN>" \
LINKVYUH_KEYSTORE_PATH="<PATH_TO_KEYSTORE>" \
LINKVYUH_KEYSTORE_PASSWORD="<KEYSTORE_PASSWORD>" \
LINKVYUH_KEY_ALIAS="<KEY_ALIAS>" \
LINKVYUH_KEY_PASSWORD="<KEY_PASSWORD>" \
./gradlew assembleRelease --no-daemon --console=plain
```

---

## Release Signing Requirements

Create an untracked `keystore.properties` file in the repository root (already excluded by `.gitignore`):

```properties
LINKVYUH_KEYSTORE_PATH=<PATH_TO_YOUR_RELEASE_KEYSTORE>
LINKVYUH_KEYSTORE_PASSWORD=<YOUR_KEYSTORE_PASSWORD>
LINKVYUH_KEY_ALIAS=<YOUR_KEY_ALIAS>
LINKVYUH_KEY_PASSWORD=<YOUR_KEY_PASSWORD>
```

- **Never commit** keystores (`*.jks`, `*.keystore`, `*.p12`, `*.pfx`) or `keystore.properties`.
- Providing **1–3** of the 4 signing properties causes Gradle to fail fast intentionally.
- Providing **0** properties leaves the release build unsigned.

---

## Screenshots

| Standby | Suspicious / Spoof Detected | Unknown (No Provider) | Confirmed Malicious (Blocked) |
| :---: | :---: | :---: | :---: |
| *Screenshot placeholder* | *Screenshot placeholder* | *Screenshot placeholder* | *Screenshot placeholder* |

---

## Running Tests

```bash
# Linux / macOS:
./gradlew testDebugUnitTest --offline --no-daemon --console=plain
# Windows (PowerShell):
.\gradlew.bat testDebugUnitTest --offline --no-daemon --console=plain
```

---

## Current Limitations

- **No Compose UI or end-to-end instrumented tests yet** (current automated coverage is JVM unit tests plus template `ExampleInstrumentedTest.kt`).
- **Single large screen file:** `LinkShieldScreen.kt` contains the majority of the Compose UI and can be modularized into smaller components.
- **No `scan_mode` selector yet:** `ScanRequest.kt` sends `{"url": "..."}` only; user-triggered `DEEP` mode is not yet exposed in the UI.
- **No local scan history** or dedicated settings/about screen.
- **Hosted backend required for release:** Production release builds require a deployed HTTPS backend URL supplied via `LINKVYUH_RELEASE_BACKEND_URL`.

---

## Roadmap

1. Rebuild and verify the updated heuristic-severity UI on a physical Android device.
2. Add Jetpack Compose UI tests and instrumented intent-to-gate tests.
3. Split `LinkShieldScreen.kt` into focused UI component files.
4. Expose optional user-triggered `DEEP` scan mode (`scan_mode` field in `ScanRequest.kt`).
5. Add privacy-safe local scan history (host, verdict, timestamp only).
6. Add `SECURITY.md` and open-source `LICENSE`.
