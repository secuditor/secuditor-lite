# Secuditor Lite 2.5.0 – Technical Overview

This document describes the internal architecture, execution flow, caching/threading model, scoring engine, external network dependencies, and security controls of **Secuditor Lite** (`src/`).

---

## 1. Repository & Module Architecture

All runtime code lives in `src/`:

| File | Primary Responsibility |
| :--- | :--- |
| `src/secuditor_lite_main.py` | Tkinter GUI (`OpSecGUI`), Dark / Light theme engine, layout & search (`Ctrl+F`), welcome live telemetry timers, background worker orchestration, `_HybridSSLAdapter`, score calculation (`calculate_score_with_breakdown`), targeted bold-red alert highlighting, and HTML/TXT report & log export (with segmented `HTML (Colored)` / `TXT (Plain)` Report Building modal). |
| `src/secuditor_modules.py` | Core Windows diagnostic and audit classes: `SystemSettings`, `HardwareReport`, `InstalledApps`, `NetworkSettings`, `SharedFolders`, `GatewayDiscovery`, `SecuritySettings`, `RemoteAccessSettings`, `DomainSettings`, `PasswordPolicy`, `CredentialIntegrity`, `WindowsEnvironment`, `WindowsEvents`, `WindowsUpdates`, `check_ntlm_policy()`, and OS/Server/DC build lookups. |
| `src/secuditor_scanners.py` | Threat and interception scanners (`SSLInspection`, `SuspiciousProxy`, `SensitivePaths`, `SuspiciousProcesses`, `WebBrowserScanner`), driven by `src/data/security.json`. |
| `src/secuditor_utilities.py` | Standalone toolbar diagnostic modules (`TrafficFlow` with hybrid ETW `_EtwNetworkCapture` + `psutil`, expandable outbound/inbound flow tree, and `Select All`; `PingTool`; `LanScanner`; `WifiAuditor`; `FileChecker` with streaming hashes, `WinVerifyTrust`, MotW/ADS, spoofing checks, PE version/mitigations/overlay analysis — launched as detached processes via `--tool trafficflow` / `--tool ping` / `--tool lanscanner` / `--tool wifiaudit` / `--tool filecheck`, plus `NetStatus` with one-click copy-IP and `SpeedTest`), Dark/Light theme sync listener, native Win32 modal helper (`attach_native_modal()` using `EnableWindow` + `transient` instead of Tk `grab_set()`), shadow-admin detection (`is_shadow_admin_profile()`), safe subprocess wrappers (`_system_exe`, `_safe_subproc_env`, `_run_check_output`), OUI loader bridge, and resource/icon helpers. |
| `src/secuditor_loader.py` | Central configuration loader (`src/data/configuration.json`), canonical `User-Agent` provider (`get_client_user_agent()`), `_LoaderHybridSSLAdapter` (Windows OS store + `certifi`), and OUI MAC-vendor cache manager (`OuiCache.db` in SQLite with strictly read-only URI access + `%ProgramData%` fallback), remote metadata check, and SHA-256 verification for `oui.csv`. |
| `src/data/configuration.json` | Application metadata (`name`, `version`, `copyright`, `default_theme`), external links, and update/OUI resource endpoints. |
| `src/data/security.json` | JSON rule/config store containing `suspicious_cmd_patterns`, `suspicious_parents`, `suspicious_remote_ports`, `suspicious_executable_locations`, `system_path_prefixes`, `applications_path_prefixes`, `legit_network_applications`, `known_system_processes`, `special_system_pid`, `lolbins`, `user_writable_path_markers`, `benign_pe_renames`, `sideload_target_dlls`, `sensitive_path_templates`, `default_copy_search`, `sensitive_patterns`, `webroot_sensitive_patterns`, `known_benign_files`, `ignored_temp_dir_patterns`, `legit_issuers`, `browser_high_risk_permissions`, `browser_broad_host_patterns`, and `browser_insecure_flags`. |
| `src/icons/` | 32×32 RGBA toolbar PNGs (`run`, `filecheck`, `traf`, `ping`, `wifi`, `lan`, `network`, `speed`, `menu`, `home`, `about`, `txt`, `toggle`), 16×16 category tree icons, and `secuditor_logo.png`. |

---

## 2. Execution Flow & Threading Model

### Application Startup (`OpSecGUI.__init__`)
1. Hardens DLL search order on Windows via `ctypes.windll.kernel32.SetDllDirectoryW("")` without breaking PyInstaller `_MEIPASS`, and loads Win32 APIs via private System32-pinned `ctypes.WinDLL` instances with explicit 64-bit/ARM64-safe `argtypes`/`restype`.
2. Loads local `OuiCache.db` read-only immediately and launches a daemon thread (`OUI-Update`) to check for OUI CSV updates (`secuditor_loader.update_oui_cache()`).
3. Initializes real-time logging under `%LOCALAPPDATA%\Secuditor Lite\Logs` and launches non-blocking background daemon threads (`Startup-NetCheck` and `internet_thread`) to check `https://secuditor.com` reachability, internet status (`check_and_store_internet`), and `https://updates.secuditor.com/version.json` (using `secuditor_loader.get_client_user_agent()` against `CURRENT_VERSION` `"2.5.0"` from `src/data/configuration.json`) — eliminating offline launch pauses and refreshing the welcome banner when done.
4. Seeds `psutil.cpu_percent(interval=None)`, builds the GUI, selects the hostname node and renders the initial welcome banner **before** `self.deiconify()` (preventing Windows 11 startup layout races), and then triggers `_start_welcome_probe()`.

### Welcome Screen Live Telemetry
When the welcome view is active (`host_pulse` tag present):
- **2-second UI timer (`_tick_host_pulse`):** Calls `_format_host_pulse()` on the main thread using `psutil` to refresh `CPU Usage`, `Memory Usage`, and `Disk Usage`, applying `_apply_host_pulse_highlights()` (`Active` → pass, `Inactive` → fail, `>= 90.0%` → high, and Password Policy badge highlights). OS edition (`Operating System`) is resolved once via `SystemSettings()._get_windows_edition()` and cached in `self._welcome_os_version`.
- **15-second / 60-second background probe (`_on_welcome_probe_timer` → `Welcome-SecurityProbe` daemon thread):**
  - Pauses automatically whenever `run_all_clicked` or `single_check` is active, and prevents overlap via `_welcome_probe_busy`.
  - Runs `SecuritySettings().get_quick_endpoint_status()` every **15 seconds** (in-process WMI COM `winmgmts:\\.\root\SecurityCenter2` with PowerShell/registry fallback on client SKUs, or native Defender/EDR service checks on Windows Server, plus `winreg` Windows Firewall profile state).
  - Runs `PasswordPolicy().get_password_policy_nonadmin(use_cache=False)` every **60 seconds** (`_WELCOME_PWD_INTERVAL_SEC = 60.0`), rendering the compact sign-in flow diagram (`Strong`, `Moderate`, `Hello/PIN`, `Weak`, or `Unverified Policy`) without populating `_password_policy_cache`.
- During a full **Security Audit** run, `lock_main_widgets()` keeps the welcome banner + 2s resource bars visible read-only while the background AV/FW/Password Policy probe loop stays paused.

### Single Check vs. Full Audit (`MODULE_TIMEOUT = 180s`)
- **Single Check (`run_single_check`):** Dispatches the selected module in a daemon worker thread, increments `_current_single_run_id` / `stop_event` on cancellation or navigation away so stale callbacks are discarded, and caches output in `self.single_node_cache`.
- **Full Security Audit (`run_all_clicked`):**
  1. Sets `secuditor_modules.set_scan_mode(run_all=True, single=False)` and clears both GUI caches and all module-level caches (`_clear_all_audit_caches()`).
  2. Executes the 20 registered modules in `self.checks` sequentially on a worker thread, enforcing a **180-second** join timeout per module (`MODULE_TIMEOUT`) and tracking timed-out/failed keys in `failed_checks`.
  3. Runs `calculate_score_with_breakdown(assembled)` on a separate calculation thread (`CALCULATION_TIMEOUT`), excluding any failed/timed-out module via `_failed_checks` (`N/A` instead of stale/partial failure penalties).
  4. Resets `run_all_clicked`, clears module audit caches cleanly in `finally:`, expands the tree, and opens the hostname **Summary Report** with clickable jump links.

---

## 3. Caching & State Isolation

- `secuditor_modules.py` maintains module-level caches (`_security_settings_cache`, `_remote_access_cache`, `_domain_settings_cache`, `_password_policy_cache`, `_windows_version_cache`, `_credential_guard_cache`, `_lsass_protection_cache`, `_ntlm_policy_cache`, `_audit_winrm_cache`, `_gateway_ip_cache`, `_gateway_mac_cache`, `_mac_vendor_cache`, `_management_ports_cache`, `_nat_cache`, `_shared_folders_cache`, `_windows_env_cache`).
- `secuditor_scanners.py` maintains `_ssl_inspection_cache`, `_proxy_cache`, and `SuspiciousProcesses._cache`.
- **Bypass & Cleanup:**
  - Setting `run_all_clicked=True` or `single_check=True` forces fresh execution rather than reading module caches; after audit assembly finishes, `run_all_clicked` resets to `False` so `calculate_score_with_breakdown()` reuses data just collected during that run, and `_clear_all_audit_caches()` clears all caches once scoring finishes and at the start of the next audit.
  - Welcome-screen Password Policy probes pass `use_cache=False`, and `get_quick_endpoint_status()` reads live state without touching `_security_settings_cache`.

---

## 4. Security Score Engine (`calculate_score_with_breakdown`)

- Starts from a baseline of **`100`** and clamps the final score to **`0–100`** across **28 scored elements** (timed-out or failed source checks default to `N/A` / `0` points):
  - **Heavy-impact (`Hvy`) checks:** `Endpoint Protection` (`+10` / `-25`), `Password Policy` (`+10` / `0` / `-40`), `Windows Environment` (`0` Pass on `Default` / `-15` Fail on `Detected`, with clickable jump link to `Windows Environment`), `SMBv1 Protocol` (`0` / `-25`), `SMBv2 Protocol` (`0` / `-15`), `NTLM Configuration` (`+10` / `0` / `-20`).
  - **Medium-impact (`Med`) checks:** `Host-based Firewall` (`+10` / `0` / `-10`, including `-10` `Exposed` on `On (Weak Rules)` / `Partially (Weak Rules)`), `Network Gateway` (`+5` / `-15`), `Auto Screen Lock` (`+10` / `+5` / `-10`), `Elevation Prompt` (UAC, `+5` / `-15`; `N/A` on `Access Denied` / `Not Found`), `Credential Security` (LSA Protection / `RunAsPPL` & `RunAsPPLBoot`, `+5` / `-10`, with clickable jump link to `Credential Integrity`), `Disk Encryption` (BitLocker, `+5` / `-5`), `LAPS Protection` (`+5` / `-15`), `Domain Settings` (`0` Pass on managed/Workgroup/Local; `N/A` on Unknown), `PowerShell Remoting` (`0` / `-15`), `Network Shares` (`0` Pass on `Default`/`Hardened`/`Disabled` / `-10` Fail on `Exposed`, with clickable jump link to `Shares Mapping`), `FTP Service` (`-10` on `Running, Potentially Exposed*` / `0` Pass on `Running, No Active Listener`, `Stopped`, `Not Detected` / `N/A` on `Running, Unknown Port`), `DCOM Service` (`0` / `-10`), `WinRM Service` (`0` / `-10`), `Remote Desktop` (`0` / `-10`), `Proxy Configuration` (`0` Pass on `Not Detected`/`Likely Legitimate` / `-15` Fail on `Suspicious` / `-5` Fail on `Unknown`), `SSL/TLS Interception` (`0` Pass on `Not Detected`/`Likely Legitimate` / `-15` Fail on `Suspicious` / `-5` Fail on `Unknown`), `Suspicious Activity` (`+5` / `-15`).
  - **Low-impact (`Low`) checks:** `Memory Integrity` (HVCI, `+5` / `-5`; `N/A` on unsupported hardware/VMs), `Boot Security Layer` (Secure Boot, `+5` / `-5`; `N/A` on Legacy BIOS), `System Restore` (`+5` / `-5`; `N/A` on Windows Server), `Bluetooth Component` (`+5` / `0` / `-5`; `N/A` when `Not Detected` or `Unknown`), `RPC Print Spooler` (`0` / `-10`).
  - **Context-aware `N/A` scoring:** Controls that do not apply to the host's SKU, role, or hardware — including `System Restore` on Windows Server, `Auto Screen Lock` on Server Core (when no inactivity GPO is set), `Disk Encryption` on Windows Server without the BitLocker feature installed, `Memory Integrity` on non-virtualization VMs, `LAPS Protection` on Domain Controllers, and `Bluetooth Component` when no radio is present — score `N/A` (`0` points) rather than failing or falsely passing.
  - **Summary Report & MITRE ATT&CK (`_build_summary_report` & `_build_html_report`):** Renders the structured 5-column posture table (`Security Element`, `Status`, `Reference`, `Result`, `MITRE ATT&CK (Related Scenarios)`), displaying MITRE ATT&CK techniques **only on `Fail`** rows (`–` on `Pass` and `N/A`). Exports to either a self-contained, offline, XSS-safe, Dark/Light theme-matched **HTML Report** (with Results Distribution bar, Pass/Fail/N/A KPI cards, live filter/search, jump links, and print/PDF styling) or plain-text **TXT Report** via the Report Building modal.

---

## 5. Key Diagnostic Mechanisms

### SSL/TLS Interception (`SSLInspection.check_ssl_inspection`)
- **Stage 1 (OS Store):** Performs a verified TLS handshake (`CERT_REQUIRED`, `check_hostname=True`) against `www.google.com:443` using the Windows root trust store (`ssl.create_default_context()`). On `SSLCertVerificationError`, falls back to an unverified `CERT_NONE` socket solely to read the presented leaf certificate (`cryptography.x509`) for reporting.
- **Stage 2 (WebPKI / `certifi`):** If OS-trusted, performs a second handshake verified against `certifi.where()`. An OS-trusted cert that fails public WebPKI validation indicates local root injection (enterprise/AV SSL inspection).
- **Classification:** Validates SANs/CN with RFC 6125 label-safe wildcard matching, RDN token-boundary matching (`O`, `CN`, `OU`) against `legit_issuers`, signature hash (`md5`/`sha1`), key strength (`RSA`/`ECC`/`Ed25519`/`Ed448`), and lifetime (`<= 825` days) to classify into `Not Detected`, `Likely Legitimate`, `Suspicious`, or `Unknown`, rendered alongside a wrapped ASCII flow diagram.

### Scanners (`secuditor_scanners.py`)
- **`SuspiciousProxy`:** Inspects WinINet (`Internet Settings`), native locale-independent WinHTTP (`winhttp.dll!WinHttpGetDefaultProxyConfiguration` + `netsh winhttp show advproxy`), `Proxy*` environment variables, `netsh interface portproxy`, and maps local proxy ports back to owning PIDs/processes (with native `WinVerifyTrust` signature checks) to flag SOCKS/Tor ports (`9050`, `9150`) and local MITM/tunnel binaries (`chisel`, `ngrok`, `mitmdump`, `fiddler`, `burpsuite`, etc.).
- **`SuspiciousProcesses`:** Scores active processes (`RISK_THRESHOLD = 60`) using system-path vs impersonation verification, 7-layer verified Windows kernel minimal-process identification (`PID 0/4` or `ppid == 4`, non-absolute `exe`, empty cmdline, Session `0`, `SYSTEM` SID, zero mapped user-mode DLLs), native CLM-safe `WinVerifyTrust` signature validation (Embedded Authenticode, System `CatRoot`, and MSIX `CodeIntegrity.cat` via `FileChecker._verify_signature_native()`), PE `OriginalFilename` / `InternalName` masquerading detection (catching renamed LOLBins and system utilities), parent-child rules (including Office, IIS/SQL/web/WMI server parents, and core OS parent-tree rules with PID-reuse `create_time` validation), token & privilege anomaly inspection (`SeDebugPrivilege` enabled on non-system/unsigned processes and `NT AUTHORITY\SYSTEM` running from user-writable paths), token-boundary regex command-line matching plus PowerShell `-EncodedCommand` UTF-16LE/UTF-8 Base64 payload decoding and caret (`^`) / backtick (`` ` ``) escape obfuscation detection, least-privilege `VirtualQueryEx` private executable memory indicators (`PROCESS_QUERY_INFORMATION` only, without `PROCESS_VM_READ`), unverified DLL/module anomaly checks and signed-host DLL sideloading detection (unsigned/invalidly signed System32-named DLLs co-located with signed binaries), 1 MB byte entropy (`>= 7.5`), small unverified binaries (`< 50 KB`), deleted/ghost executables on disk, NTFS Alternate Data Stream (ADS) execution, UNC / SMB / WebDAV remote share execution, system process typosquatting / double extensions, Mark-of-the-Web (`Zone.Identifier` ZoneId 3/4), hidden/system-attributed binaries outside Windows, removable-drive execution, persistence detection (locale-independent XML `schtasks /query /xml ONE`, 64/32-bit `HKLM` / `HKCU` `Run` keys, Windows Win32 Services registry + recent System Event ID `7045` installs, IFEO `Debugger`, Startup folders including `.lnk` targets, `RunOnce`, `Winlogon` with Server Core `cmd.exe` exemption, and admin-gated WMI `root\subscription` consumers), Windows Defender exclusion correlation, network direction/multi-port/multi-peer/clipboard correlation, and LOLBin checks.
- **`SensitivePaths`:** Scans sensitive system, SYSVOL (including GPP XML files), database, webroot (`webroot_sensitive_patterns` across all fixed drives), and `.rdp` paths using mask-aware SID ACL inspection, Windows hidden-file attribute checks, bounded cycle-safe directory/junction guards, benign-file filtering, and category/severity tagging.
- **`WebBrowserScanner`:** Read-only audit across 7 installed Windows browsers (Brave, Chrome, Edge, Firefox, Opera, Opera GX, Vivaldi) inspecting `HKLM`/`HKCU` security policies & flags, 64/32-bit registry sideloads, installed extensions, update endpoints, and site/privacy permissions without reading saved passwords, cookies, history, or bookmarks (with informational notice when running under an isolated Windows 11 26H Administrator Protection profile).

### Windows OS & Compatibility Details (`secuditor_modules.py`)
- **Windows 10 / 11 / Server detection:** Reads `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`Build`, `UBR`, `EditionID`, `DisplayVersion`), uses `build >= 22000` for Windows 11 identification (covering upgraded systems whose registry `ProductName` remains `"Windows 10"`), maps Windows Server & LTSC `EditionID`s, supports **Windows 11 24H2 / 25H2 / 26H1 (`28000`) / 26H2 (`26300`)** and **Windows Server 2025** (separating Hotpatch UBRs from standard LCU builds and isolating per-URL release-health fetches by OS family), and selects latest builds within the host's release branch ordered by `RELEASE_DATES`.
- **Win11 26H & Server 2025 Hardening Support:** Detects Windows 11 26H **Administrator Protection** shadow-admin isolation (`is_shadow_admin_profile()`), skips absent `root\SecurityCenter2` on Server SKUs in favor of Defender + enterprise EDR service checks, uses `netapi32.dll!DsGetDcNameW` (and local query on Domain Controllers) for `PasswordPolicy`, caps high-volume `wevtutil` Security queries (`/rd:true /c:2000`), adds `manage-bde -status` + Server Feature-Not-Installed `N/A` and Server Core guards for BitLocker, returns `N/A` cleanly where OS features do not apply (System Restore on Server, Auto Screen Lock on Server Core, Core Isolation on non-virtualization VMs, LAPS on Domain Controllers, Windows Hello/PIN on Server, Office Macro Policy when Office is not installed, and AD `CachedLogonsCount` on DCs/Workgroup hosts), honors RDP Group Policy overrides, checks SMB2/v3 server & client signing, reads `RestrictSendingNTLMTraffic` / `RestrictReceivingNTLMTraffic` / `BlockNtlmv1SSO`, uses `RPSessionInterval`/`DisableSR` for client System Restore, and isolates `netsh wlan show interfaces` from `Get-NetAdapter` so Location Privacy blocks (`Error 5`) do not erase Wi-Fi adapter inventory.
- **Hardening & Tampering Checks (v2.5.0):** Inspects **Windows Defender Protection & Broad Exclusions** (Real-Time Protection, Tamper Protection, Cloud/MAPS, PUA, high-risk exclusion paths/extensions, and `Alternative Provider` vs `No Active Protection` classification), **Windows Firewall Weak Rules** (`DefaultInboundAction=Allow`, unscoped Any-Any/All-Port/Wide-Range inbound allow rules, LOLBin inbound rules, and high-risk admin/DB ports exposed on the Public profile across `LPort`/`LPort2_*` and `RA4`/`RA6`/`RA42`/`RA62` when managed by Windows Firewall), **Windows Environment Integrity** (`WindowsEnvironment` auditing System/User/Volatile registry hives & System Environment key DACL, PATH writable/relative/network/unresolved entries, Critical Windows Variables, CMD & UTF-8/UTF-16 PowerShell AutoRun profiles, .NET/CoreCLR/Python/Node/Java runtime injection variables, and suspicious environment overrides), **PowerShell Hardening & Application Control** (PowerShell v2 downgrade presence, Script Block / Module Logging / Transcription policies, WDAC & AppLocker policies), **Disk Share Exposure** (`Win32_Share` disk-share filtering with `STYPE_SPECIAL` admin-share separation and bitmask-accurate DACL allow/deny evaluation), and **`hosts` File Tampering** (read-only parsing of `%SystemRoot%\System32\drivers\etc\hosts` flagging suspicious redirects while ignoring benign loopback/Docker entries).
- **Subprocess Safety & Diagnostic Utilities:** Helper commands resolve system binaries and Win32 DLLs from `%SystemRoot%\System32` (`_system_exe`), set `NoDefaultCurrentDirectoryInExePath=1` (`_safe_subproc_env`), and run with `shell=False` + `CREATE_NO_WINDOW` / `SW_HIDE`. `PingTool` validates targets (strict IPv6-only `%zone`, upfront DNS checks) before invoking System32 `PING.EXE` or TCP connect probes. `FileChecker` performs read-only streaming hashes, `WinVerifyTrust` signature checks, Mark-of-the-Web (`:Zone.Identifier`) and NTFS Alternate Data Streams enumeration (`FindFirstStreamW`), BiDi/RLO & double-extension/magic-byte spoofing checks, PE `VS_VERSIONINFO` (`OriginalFilename` masquerading), PE exploit mitigations (`DllCharacteristics`), and PE section/overlay entropy analysis.

---

## 6. External Network Calls & Local Storage

### External Endpoints Contacted
- `https://secuditor.com` — startup reachability check (`HEAD`/`GET`) and download links (validated by `_is_safe_download_url` allowlist: `secuditor.com`, `www.secuditor.com`, `updates.secuditor.com`, and `github.com/secuditor/...`).
- `https://updates.secuditor.com/version.json` — application version check.
- `https://updates.secuditor.com/oui-version.json` & `https://updates.secuditor.com/oui.csv` — OUI CSV metadata and SHA-256-verified database download.
- `https://test.secuditor.com/speedtest.png` — 4-thread HTTP Range download throughput test (`SpeedTest`).
- `https://api.ipify.org` — public IP discovery (`NetStatus`, `GatewayDiscovery`).
- `https://ipinfo.io/{ip}/json` — ISP and region lookup for public IPs (`NetStatus`).
- `https://www.google.com` / `www.google.com:443` — HTTP connectivity test (`NetStatus`) and TLS handshake inspection (`SSLInspection`, with optional HTTP `CONNECT` proxy tunnel fallback).
- `https://learn.microsoft.com/en-us/windows/release-health/...` — latest OS build baselines (`WindowsUpdates`).
- `https://www.virustotal.com/gui/file/{sha256}` — optional **user-clicked** hash-only browser link inside `FileChecker` (never contacted automatically and never uploads file contents).
- **User-initiated targets** in `PingTool` — contacted solely when explicitly entered and started by the user.

*(HTTPS verification across `secuditor_lite_main.py` and `secuditor_loader.py` uses `_HybridSSLAdapter` / `_LoaderHybridSSLAdapter`, combining the Windows OS certificate store with `certifi`.)*

### Local File Storage
- **Logs & Exports:** `%LOCALAPPDATA%\Secuditor Lite\Logs\secuditor_<timestamp>.log` (auto-created per session; manual exports via **Export Report** save user-selected `.html` or `.txt` files, while **Export Logs** / **Export Node** save `.txt` files).
- **OUI Database Cache:** `%LOCALAPPDATA%\Secuditor Lite\Cache\OuiCache.db` (SQLite tables `oui_vendor` and `oui_metadata`, opened strictly read-only via SQLite file URI with `%ProgramData%\Secuditor Lite\Cache\OuiCache.db` read-only fallback).

---

## 7. Runtime Dependencies

- **Standard Library:** `tkinter`, `ttk`, `sqlite3`, `ssl`, `socket`, `winreg`, `ctypes`, `subprocess`, `ipaddress`, `hashlib`, `base64`, `concurrent.futures`, `threading`, `json`, `csv`, `re`, `xml.etree.ElementTree`, `html`, `textwrap`, `pathlib`, `struct`, `math`, `queue`.
- **Third-Party Packages:** `requests`, `urllib3`, `certifi`, `psutil`, `cryptography`, `pywin32` (`pythoncom`, `win32api`, `win32com.client`, `win32com.shell`, `win32net`, `win32security`, `win32gui` [optional], `win32process`, `ntsecuritycon`).
