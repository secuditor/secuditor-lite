# Changelog
All notable changes to **Secuditor Lite** are documented in this file.

---

## [2.5.1] – 2026-12-24 Latest
- Upgraded Speed Test with Cloudflare Worker edge endpoints alongside dual native Canvas arc gauges
- Consolidated public IP, ISP, and region lookups for NAT Status and Gateway Discovery through a single Cloudflare Worker
- Switched real-time session logs and TXT Export Logs output to machine-readable format
- Replaced psutil-only home screen hardware polling with a System32-pinned _KernelPulseSampler
- Improved SSL/TLS Interception and Proxy Configuration scanners
- Redesigned the About Secuditor, Check Updates, NAT Status, and Security Audit UI cards
- Hardened update and OUI URL validation and switched Windows Update build retrieval to Hybrid SSL
- Fixed DACL mask evaluation in SAM/SECURITY hives, Shared Folders, and Windows Environment
- Code cleanup, bug fixes, UI improvements, and performance optimizations

---

## [2.5.0] – 2026-12-14
- Added a Ping utility (ICMP and optional TCP port ping with IPv6 support) accessible from the toolbar
- Added Windows Defender protection status and broad exclusion checks to Endpoint Security
- Added PowerShell hardening and Application Control checks to Endpoint Security
- Added `hosts` file tampering detection to Network Configuration
- Added a system-level Windows Environment Integrity module
- Added a structured HTML report with a light/dark theme toggle
- Improved Traffic Flow with expandable outbound entries, nested `[HEADER]` details, and correlated `[IN]` traffic logs
- Optimized `_scan_ports()` with deduplicated dual-protocol ports, prioritized TCP checks, and faster set-based lookups
- Code cleanup, bug fixes, UI improvements, and performance optimizations

---

## [2.4.6] – 2026-12-07
- Added PE `OriginalFilename` masquerading detection to the Scan Suspicious Activity module
- Added token and privilege anomaly checks (`SeDebugPrivilege` and `SYSTEM` user-path execution)
- Added signed-host DLL sideloading detection for unsigned System32-named DLLs
- Added PowerShell Base64 payload decoding and command-line escape obfuscation detection
- Added UNC / SMB / WebDAV network share execution and Windows Defender exclusion checks
- Minor code cleanup, bug fixes, and security improvements

---

## [2.4.5] – 2026-12-04
- Added a Wi-Fi Security Analyzer module accessible from the toolbar
- Added a File Integrity Scanner module accessible from the toolbar
- Added a Dark / Light Mode toggle button to the toolbar
- Filtered unnecessary `.db` file noise in AppData and Temp folders
- Improved Traffic Flow detection with a hybrid kernel-based approach
- Implemented `configuration.json` for internal data management
- Expanded finding details in the Scan Suspicious Activity module
- Improved UI visuals and optimized performance
- Fixed bugs and included compatibility and security updates

---

## [2.4.1] – 2026-11-23
- Added a Cached Credentials check to the Credential Integrity module
- Added a Windows Hello check to the Password Policy module
- Added PKU2U Authentication detection to the Remote Access module
- Added new indicators to the Suspicious Activity scanning module
- Introduced a Web Browser Scanner as a new detection module
- Improved Bluetooth remote access security evaluation
- Increased the application window size to 1024 × 768 (XGA, 4:3)
- Code cleanup, bug fixes, UI improvements, and performance optimizations

---

## [2.4.0] – 2026-11-20
- Added live interception, security and system checks to the home screen
- Added management port detection to the network gateway analysis
- Added a proxy detection module to identify potentially suspicious proxies
- Added a GUI search bar to find specific content in output and reports
- Added compatibility updates for Windows 11, version 26H2
- Major code cleanup, bug fixes, improvements, and performance optimizations
- Security optimizations and application code hardening
- Fixed a false detection of the System Restore settings
- Fixed an issue causing unwanted CLI windows to appear

---

## [2.3.5] – 2026-10-28
- Added a Windows Anonymous Access service configuration check
- Added a Remote Registry service configuration check
- Added driver signature validation to the Bluetooth security check
- Extended FTP service detection in the Remote Access module
- Improved classification of signed Windows processes
- Removed the Server Features check module
- Minor bug fixes and security updates

---

## [2.3.1] – 2026-10-15
- Added executable memory detection to the Suspicious Activity module 
- Improved incoming connection detection in the Traffic Flow module
- Minor bug fixes and security updates

---

## [2.3.0] – 2026-10-07
- Added the Traffic Flow module as a new toolbar button
- Improved the Windows Events and Security Events summary modules
- Removed the TLS Security scanning module
- UI visual improvements and performance optimizations
- Minor bug fixes and security updates

---

## [2.2.9] – 2026-09-10
- Added the TLS Security module as a new toolbar button
- Added Credential Manager store count to the Credential Integrity node
- Improved the Suspicious Activity scanner with new DLL/Module anomaly detection capability
- UI improvements, bug fixes, and terminology updates

---

## [2.2.8] – 2026-09-01
- Added a vendor lookup feature to the LAN Scanner module
- Improved Windows 11 version and build detection
- Fixed Windows 11 compatibility issues and related bugs

---

## [2.2.7] – 2026-08-17
- Suspicious Activity scanning capabilities integrated into the detection engine
- UI improvements and terminology updates

---

## [2.2.6] – 2026-08-05
- Added a Windows events node to the Events category
- Major improvements to the Suspicious Processes detection engine
- Resolved minor bugs and errors

---

## [2.2.5] – 2026-07-21 
- Added a new LAN Scanner module with toolbar button integration
- Enhanced local network device detection and port auditing capabilities
- UI improvements and terminology updates

---

## [2.2.4] – 2026-06-22
- Resolved internal logging timestamp issues
- Fixed an IP discovery error in the Gateway Discovery module

---

## [2.2.3] – 2026-06-06
- Added a Data Execution Prevention (DEP) check to Endpoint Security
- Corrected DCOM status output in the summary report

---

## [2.2.2] – 2026-05-27
- Enhanced the WinRM remote access check and output
- Added DCOM service vulnerability evaluation to summary report

---

## [2.2.1] – 2026-05-17
- Improved SSL/TLS Interception module detection logic and formatting
- Added digitally signed process validation to the detection engine
- Added LOLBins (Living Off The Land Binaries) detection intelligence
- Resolved duplicate results issue in Suspicious Connections detection module
- Clipboard events evaluation logic fixed via improved timestamp correlation

---

## [2.2.0] – 2026-05-10
- Added a report building window (via Tk) with selectable views
- Added an Auto Screen Lock check to Endpoint Security
- UI text and terminology improvements
- Removed pillow dependency, reducing executable size from 28 MB to 21 MB

---

## [2.1.9] – 2026-05-05
- Added detection for Azure AD / Hybrid domain environments
- Improved Server Features scanning with multi-service evaluation per feature
- General UI and output text refinements

---

## [2.1.8] – 2026-04-30
- Added removable storage & USB Autorun checks
- Added Office macro policy system-based check
- Enhanced sensitive path scanning with support for additional data types
- Fixed issue where sensitive path scanning caused unexpected window jumps

---

## [2.1.7] – 2026-04-20
- Added local credential hive access check (Credential Integrity)
- Added Microsoft Defender attack surface reduction (ASR) rules check
- Removed remote assistance from summary
- Removed unused dependency: dns.resolver
- Removed unused import: packaging.version

---

## [2.1.6] – 2026-04-15
- Minor textual updates and UI tweaks 
- Enhanced security layer for the speed test feature 
- Enhanced the system process scanning module with behavior-based detection 
- Added incoming and outgoing traffic detection per-process (Suspicious Connections) 
- Added multi-port activity detection per-process (Suspicious Connections) 
- Added command shell activity detection (potential reverse shell indicators) 
- Added high-entropy binary indicators (packed or obfuscated executables) 

---

## [2.1.5] – 2026-03-14
- Added IAS (Internet Authentication Service) server check
- Added RRAS (Routing and Remote Access Service) server check
- Added VMMS virtualization service detection (Hyper-V / VMware / VirtualBox)
- Added UPnP remote access check
- Resolved caching issue affecting certain system checks

---

## [2.1.4] – 2026-03-07
- Right-click "Run Check" option to execute single security checks
- Controlled timestamps for console messages and exported logs
- Resolved network gateway detection issues on IPv6 networks
- Resolved MAC/Vendor lookup attempting to run on IPv6 gateways

---

## [2.1.3] – 2026-03-02
- Gateway discovery now supports dual-stack (IPv4 + IPv6)
- Network settings check now supports dual-stack (IPv4 + IPv6)

---

## [2.1.2] – 2026-02-05
- Minor improvement to the logging workflow
- Resolved WinRM feature cache issue
- Resolved default gateway cache issue

---

## [2.1.1] – 2026-02-01
- Cache based module performance optimization
- Enhanced the speed test module's performance and visuals
- Resolved a navigation issue when jumping from the report to individual categories

---

## [2.1.0] – 2026-01-28
- Added speed test feature to measure internet throughput
- Added navigation links to the summary report for quicker navigation
- Added NTP remote server detection feature
- Added WinRM remote access detection feature
- Optimized formatting across several categories
- UI improvements and updates

---

## [2.0.9] – 2026-01-24
- Minor UI and performance optimizations
- Restructured some report elements and output

---

## [2.0.8] – 2026-01-16
- Renamed the software from **Secuditor Free** to **Secuditor Lite**
- Extended the FTP server feature detection capabilities

---

## [2.0.7] – 2026-01-10
- Updated the main report and console window visuals
- Enhanced the sensitive path scan module

---

## [2.0.6] – 2026-01-07
- VPN connection detection module enhanced for better accuracy
- Resolved an issue with MSSQL Server feature output reporting

---

## [2.0.5] – 2026-01-01
- Added DHCP server feature check
- Added DNS server feature check
- Added WINS server feature check
- Added MSMQ server feature check
- Enhanced password policy history check
- Updated main window features description

---

## [2.0.4] – 2025-12-30
- Added an MS-SQL server feature check
- Updated UI buttons and descriptions for improved clarity

---

## [2.0.3] – 2025-12-27
- Added NetBIOS protocol check
- Added Certificate Authority (CA) server feature check
- Added DFS-R server feature check

---

## [2.0.2] – 2025-12-20
- Redesigned the UI main screen visuals
- Optimized threat intelligence processing
- Resolved an issue with event log display

---

## [2.0.1] – 2025-12-13
- Added SNMP server feature check
- Added Rsync server feature check
- Improved the suspicious process detection mechanism
- Resolved an issue with password expiration reporting

---

## [2.0.0] – 2025-12-03
- Added NTLM policy evaluation
- Added PATH environment variable integrity check
- Added PowerShell script policy analysis
- Resolved conflicts between Single Run and Run All actions
- Fixed multiple issues affecting the logging system

---

## [1.9.9] – 2025-11-21
- Resolved an issue with the network gateway report
- Fixed an SSL/TLS interception bug
- Secure Boot module now runs without requiring administrative privileges

---

## [1.9.8] – 2025-11-12
- Added descriptive text for the toolbar buttons
- Fixed an issue with the Windows Core Isolation check

---

## [1.9.7] – 2025-11-04
### Initial Public Release
