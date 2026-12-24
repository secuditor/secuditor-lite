# Privacy Policy

**Secuditor Lite** is an open-source, diagnostic security tool that runs locally on your device.
It does not intentionally collect or transmit locally analyzed system information to Secuditor servers. Certain application services and diagnostic features may communicate with external servers as described in this policy.
The application is designed to minimize external communication and keep security analysis within the local environment.

## Local Data Processing

During security audits, **Secuditor Lite** accesses locally available technical information needed to run the requested checks, including system configuration, running processes, installed applications, network settings, security controls, certificates, and event logs. All analysis is performed locally on your device.

- Real-time session logs (`logfmt`) and the local MAC-vendor (OUI) SQLite cache are stored under `%LOCALAPPDATA%\Secuditor Lite\`.
- Exported reports (HTML / TXT) and exported logs are written only to locations you explicitly choose.

## External Communications

The application may periodically communicate with our secure servers to:
- Verify the availability of software updates.
- Support application version and integrity checks.
- Retrieve updated security resources, including detection methods and application reputation databases.

These communications are limited to the technical information required for the relevant services. Depending on the request, this may include application version identifiers, checksum values, and request metadata. Secuditor's servers may also receive the public IP address associated with your connection.

## Third-Party Online Checks

Certain diagnostic features connect to third-party services during an audit or when explicitly initiated by you:

- **Windows Release Health (`learn.microsoft.com`):** Fetches public Windows 10, Windows 11, and Windows Server build tables during OS Version Status checks (read-only request; no device identifiers sent).
- **TLS/SSL Interception & Proxy Inspection:** Performs TLS handshakes with well-known public reference hosts (such as `www.google.com`, `www.microsoft.com`, and `www.cloudflare.com`) to inspect presented certificate chains.
- **Fallback Public IP Lookups (`api.ipify.org`, `ipinfo.io`):** Contacted only as a fallback if `test.secuditor.com/net-info` is unreachable.
- **VirusTotal Hash Lookup (`virustotal.com`, User-Initiated):** In the **File Integrity Scanner**, clicking **VirusTotal (Hash)** opens `https://www.virustotal.com/gui/file/<SHA-256>` in your browser. Only the file's SHA-256 hash is queried; Secuditor Lite never uploads files.

When contacting third-party services, those providers receive your public IP address and standard internet request metadata under their own privacy policies. Secuditor does not control the privacy practices of third-party service providers.
