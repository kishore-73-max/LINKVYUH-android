<p align="center">
  <img src="assets/linkvyuh-banner.webp" width="100%" alt="LINKVYUH - Intelligent Link Protection for Android">
</p>

# LINKVYUH

**LINKVYUH** is an Android phishing and malicious-link detection app that stands between a tapped URL and your browser. Before handing an `http://` or `https://` link off to Chrome, Firefox, or another external browser, it checks the link against the companion [LINKVYUH FastAPI backend](https://github.com/kishore-73-max/LINKVYUH) and enforces a fail-closed launch gate.

The design premise is straightforward: **absence of proof is not proof of safety**. If a scan fails, times out, returns malformed data, or lacks verified external threat-intelligence evidence, the app refuses to treat the link as safe or open it automatically.

---

## Why It Exists

Most phishing attacks on mobile arrive through SMS, chat apps, and email — places where link previews are cramped or missing and a single tap opens the page immediately. Simple blocklists fail silently when offline or unconfigured, and regex-only scanners give users a false green light on clean-looking phishing domains.

LINKVYUH separates three distinct things clearly:
- **Overall risk decision** from the backend hybrid risk engine (`CONFIRMED_MALICIOUS`, `SUSPICIOUS`, `NO_KNOWN_THREAT_DETECTED`, `UNKNOWN`, `PROVIDER_UNAVAILABLE`, `INCOMPLETE_SCAN`).
- **Verification coverage and gaps** (for example, `NO_REPUTATION_PROVIDER` when external feeds are turned off).
- **Individual local URL heuristic signals** (such as obfuscated IPv4 hosts, Punycode/IDN homographs, embedded credentials, or brand subdomain spoofing), displayed with their own severity and point contribution so users understand *why* a link was flagged.

---

## Key Features

- **System-wide HTTP/HTTPS link interception** — Registers `ACTION_VIEW` (`DEFAULT`, `BROWSABLE`) intent filters for `http` and `https` links in `singleTask` launch mode.
- **Session-safe automatic scanning** — `ScanSessionGuard` assigns monotonic request IDs and cancels in-flight jobs so stale network responses cannot overwrite a newer link's result.
- **Fail-closed browser launch gate** — Every launch path runs through `BrowserLaunchGate.authorize()`:
  - `CONFIRMED_MALICIOUS` and any response carrying explicit `known_malicious` threat intelligence are **always blocked**, even if a caller passes `confirmationGranted = true`.
  - `SUSPICIOUS`, `UNKNOWN`, `PROVIDER_UNAVAILABLE`, and `INCOMPLETE_SCAN` require an explicit confirmation dialog bound to the exact URL, classification, and `scanSessionId`.
  - `Idle`, `Loading`, `Error`, and URL mismatches are always blocked.
  - Only a verified `NO_KNOWN_THREAT_DETECTED` result enables direct user-initiated opening.
- **Defensive clean-reputation validation** — `hasVerifiedCleanReputation()` requires non-empty provider lists, consistent `enabled`/`answered` counts, agreement with the legacy reputation field, and fresh cache timestamps (within 1 hour for cached clean verdicts).
- **Safe external browser handoff** — Declares explicit `<queries>` entries for installed Android browsers and forwards approved links externally without looping back into LINKVYUH.
- **Hardened release networking & build hygiene** — Release builds disable cleartext traffic, trust system CAs only, enforce HTTPS public host URLs at build time, enable R8 shrinking/minification (`isMinifyEnabled = true`, `isShrinkResources = true`) with explicit Retrofit keep rules, disable backups (`allowBackup="false"`), disable HTTP logging, and hide all developer override controls.

---

## Technology Stack

| Layer | Technology / Version |
| :--- | :--- |
| Language | Kotlin `2.2.10` (Java 11 bytecode target) |
| UI | Jetpack Compose (BOM `2026.02.01`), Material 3 |
| Android SDK | `minSdk 26` · `targetSdk 37` · `compileSdk 37` |
| Build System | Gradle (Kotlin DSL), Android Gradle Plugin `9.5.3` |
| Networking | Retrofit `2.11.0`, OkHttp `4.12.0`, Gson `2.10.1` |
| AndroidX | `core-ktx 1.10.1`, `lifecycle-runtime-ktx 2.6.1`, `activity-compose 1.8.0` |
| Testing | JUnit `4.13.2` (JVM unit tests); Compose UI test deps configured |

---

## Architecture & Flow

```mermaid
flowchart TD
    Tap["User taps HTTP/HTTPS link"] --> Main["MainActivity (singleTask)"]
    Main --> Validator["LinkValidator"]
    Validator -->|Valid http/https| Guard["ScanSessionGuard (new session ID)"]
    Guard --> Repo["ScanRepository (Dispatchers.IO)"]
    Repo -->|POST /api/v1/scan| Backend["LINKVYUH FastAPI Backend"]
    Backend --> Parse["ScanResponse & effectiveDecision"]
    Parse --> Screen["LinkShieldScreen (Compose / Material 3)"]
    Screen -->|User taps Open| Gate["BrowserLaunchGate.authorize()"]
    Gate -->|CONFIRMED_MALICIOUS| Block["Blocked (no override)"]
    Gate -->|SUSPICIOUS / UNKNOWN / INCOMPLETE / UNAVAILABLE| Dialog["Bound Confirmation Dialog"]
    Dialog -->|Explicit accept| Launcher["BrowserLauncher"]
    Gate -->|NO_KNOWN_THREAT_DETECTED| Launcher
```

### Core Backend Integration

The app talks to the companion backend over two endpoints defined in `LinkvyuhApiService.kt`:

- `GET health` — connectivity check
- `POST api/v1/scan` — request body:

```json
{
  "url": "https://example.com/"
}
```

Responses are deserialized defensively into `ScanResponse` (nullable Gson-backed fields prevent explicit JSON `null` values from crashing Kotlin accessors). The UI displays:
- Authoritative `risk_decision` (`decision`, `risk_score`, `risk_band`, `confidence`, `scan_mode`, `coverage`, `gaps`, `factors`, `headline`, `reasons`)
- Optional `deep_inspection` and `threat_intel` summaries when returned by the backend
- Local URL heuristic breakdown under **`LOCAL URL HEURISTICS — INDIVIDUAL SIGNAL SEVERITY`**, including each signal's `+X pts` contribution badge and severity pill

**OkHttp timeouts (`ApiClient.kt`):** `10s` connect · `25s` read (leaves headroom for optional backend deep inspection) · `10s` write · `30s` total call.

---

## Debug vs. Release Behavior

| Aspect | Debug | Release |
| :--- | :--- | :--- |
| Cleartext HTTP | Allowed for local dev (`src/debug/res/xml/network_security_config.xml`) | Blocked (`cleartextTrafficPermitted="false"`, system CAs only) |
| Backend URL | Developer dialog + SharedPreferences (`ALLOW_BACKEND_OVERRIDE=true`) | Build-time `LINKVYUH_RELEASE_BACKEND_URL` only; blank fails closed |
| Host validation | Permits emulator and LAN development targets | Rejects `http://`, `localhost`, loopback, emulator, link-local, RFC 1918 IPs, and embedded userinfo |
| HTTP logging | `Level.BASIC` with query/userinfo masked | Disabled |
| Code shrinking | Off | R8 enabled (`isMinifyEnabled = true`, `isShrinkResources = true`) |

---

## Project Structure

```text
app/src/
├── main/
│   ├── AndroidManifest.xml          # Permissions, browser <queries>, HTTP/HTTPS intent filters
│   ├── keepRules/rules.keep         # R8 keep rules for Retrofit service interfaces
│   ├── res/xml/
│   │   └── network_security_config.xml # Release policy: HTTPS only, system CAs
│   └── java/com/linkvyuh/app/
│       ├── MainActivity.kt          # Intent interception, scan lifecycle & browser picker
│       ├── config/
│       │   └── BackendConfig.kt     # Debug overrides vs. release HTTPS-only validation
│       ├── domain/
│       │   ├── BrowserLaunchGate.kt # Fail-closed gate, ScanSessionGuard, confirmation binding
│       │   └── LinkValidator.kt     # Input URL validation
│       ├── launcher/
│       │   └── BrowserLauncher.kt   # Safe external browser dispatch
│       ├── model/
│       │   ├── LinkInspectionState.kt
│       │   └── ScanUiState.kt
│       ├── network/
│       │   ├── ApiClient.kt         # OkHttp/Retrofit singleton & timeout settings
│       │   ├── LinkvyuhApiService.kt
│       │   ├── NetworkResult.kt
│       │   ├── ScanRepository.kt    # Payload checks & safe error mapping
│       │   └── models/              # HealthResponse, ScanRequest, ScanResponse
│       └── ui/
│           ├── screens/LinkShieldScreen.kt # Status cards, evidence & heuristic signal views
│           └── theme/               # Material 3 color, type & theme tokens
├── debug/                           # Debug-only manifest & network security config override
├── test/java/com/linkvyuh/app/
│   ├── M021HardeningTest.kt         # Release config, URL validation & logging tests
│   ├── NetworkEndpointTest.kt       # ScanResponse, clean verification & launch-gate tests
│   └── ExampleUnitTest.kt
└── androidTest/java/com/linkvyuh/app/
    └── ExampleInstrumentedTest.kt
```

---

## Getting Started

### Prerequisites

- Android Studio (bundled JBR / JDK 17+)
- Android SDK with API `37` installed
- A running instance of the companion **LINKVYUH Backend** (FastAPI)

### Clone & Build (Debug)

```bash
git clone https://github.com/kishore-73-max/LINKVYUH-android.git
cd LINKVYUH-android

# Linux / macOS
./gradlew assembleDebug --no-daemon --console=plain

# Windows (PowerShell)
.\gradlew.bat assembleDebug --no-daemon --console=plain
```

To point a debug build at your local backend, open the developer server dialog inside the app (available only in debug builds). For an Android emulator, use `http://10.0.2.2:8000`.

### Build Signed Release

Release builds require a public HTTPS backend URL (`LINKVYUH_RELEASE_BACKEND_URL`) and all four signing properties via environment variables, Gradle properties, or an untracked `keystore.properties` file:

```properties
LINKVYUH_KEYSTORE_PATH=<PATH_TO_KEYSTORE>
LINKVYUH_KEYSTORE_PASSWORD=<KEYSTORE_PASSWORD>
LINKVYUH_KEY_ALIAS=<KEY_ALIAS>
LINKVYUH_KEY_PASSWORD=<KEY_PASSWORD>
```

```bash
LINKVYUH_RELEASE_BACKEND_URL="https://<YOUR_API_DOMAIN>" \
./gradlew assembleRelease --no-daemon --console=plain
```

- `keystore.properties` and keystore binaries (`*.jks`, `*.keystore`, `*.p12`, `*.pfx`) are ignored by `.gitignore`.
- Providing **1–3** of the four signing properties fails the Gradle build intentionally; providing **0** produces an unsigned release APK.

### Run Unit Tests

```bash
# Linux / macOS
./gradlew testDebugUnitTest --offline --no-daemon --console=plain

# Windows (PowerShell)
.\gradlew.bat testDebugUnitTest --offline --no-daemon --console=plain
```

---

## Current Status & Known Limitations

- **Active development (functional prototype):** Core link interception, backend scanning, fail-closed gating, and release hardening are implemented and covered by JVM unit tests.
- **No Compose UI or end-to-end instrumented tests yet:** Only JVM unit tests and the template `ExampleInstrumentedTest.kt` exist today.
- **Monolithic screen file:** Most Compose UI lives in `LinkShieldScreen.kt` and would benefit from splitting into smaller component files.
- **No `scan_mode` toggle in the UI:** `ScanRequest` sends `{"url": "..."}` only; user-triggered `DEEP` inspection is not exposed in the Android client yet.
- **No local scan history or dedicated settings screen.**
- **External threat intelligence depends on the backend:** By default, the companion backend runs with third-party providers disabled, so clean-looking unknown URLs return `UNKNOWN` rather than `NO_KNOWN_THREAT_DETECTED`.
- **Hosted backend required for release builds:** This repository ships the client only; production deployment requires setting `LINKVYUH_RELEASE_BACKEND_URL` to your own HTTPS backend.

---

## Responsible Use & Security Disclaimer

LINKVYUH is a defensive security tool intended to help users make informed decisions before opening untrusted links. **No URL scanner can guarantee a website is completely safe**, and a `NO_KNOWN_THREAT_DETECTED` result only means no threat indicators were found across the layers checked at scan time.

Use this project only on devices, networks, and links you are authorized to test. For vulnerability reporting, see [SECURITY.md](SECURITY.md). Do not open public issues with exploit details, bypass instructions, or credentials.
