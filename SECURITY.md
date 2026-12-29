# Security Policy

## Supported Versions

Security fixes are applied to the latest default branch of this repository:

| Version / Branch | Supported |
| :--- | :--- |
| `main` (latest commit) | Yes |
| Older commits / debug APKs | No (rebuild from latest `main`) |

## Reporting a Vulnerability

If you discover a security vulnerability in **LINKVYUH Android**, please report it responsibly:

- **Do not** open a public GitHub issue, pull request, or discussion containing exploit details, bypass steps, or credentials.
- **Preferred reporting channel:** Use **GitHub Private Vulnerability Reporting** on this repository's **Security** tab (*"Report a vulnerability"*).
- Include, where possible:
  - A clear description of the issue and affected component (e.g., `BrowserLaunchGate`, `ScanResponse`, `BackendConfig`).
  - Steps to reproduce on a debug or release build (without real secrets or signing keys).
  - Android version and device/emulator model if relevant.

### Response Target

We aim to acknowledge new private vulnerability reports within **7 days**. Because this project is maintained independently, fix timelines depend on severity and complexity — no specific fix date is guaranteed.

## Security Architecture & Scope Notes

- **Debug vs. release networking:**
  - **Debug builds** intentionally permit cleartext HTTP and developer backend overrides (`src/debug/res/xml/network_security_config.xml`, `ALLOW_BACKEND_OVERRIDE=true`) for local testing.
  - **Release builds** block cleartext HTTP, trust system CAs only, enforce HTTPS-only public backend URLs (`LINKVYUH_RELEASE_BACKEND_URL`), disable HTTP logging, and hide/ignore developer overrides.
- **Third-party reputation providers:** Handled solely by the companion backend (`LINKVYUH-backend`) and **disabled by default** — the Android app never embeds external threat-intelligence API keys.
- **Out of scope:** Issues requiring deliberate modification of debug-only overrides, or compromises resulting from leaked user-managed release keystores / `keystore.properties`.
