<a name="top"></a>

<div align="center" style="line-height: 0;">
  <a href="https://github.com/secuditor/secuditor-lite">
    <img src="img/Secuditor-logo-transparent2.png" alt="Secuditor Diagnostic Security Tool logo" width="200" height="200">
  </a>
</div>

<br>

<div align="center">
<a href="#introduction"><b>Introduction</b></a> &nbsp; ✦ &nbsp;
<a href="#presentation"><b>Presentation</b></a> &nbsp; ✦ &nbsp;
<a href="#getting-started"><b>Download</b></a> &nbsp; ✦ &nbsp;
<a href="#safety-ethics"><b>Safety & Ethics</b></a> &nbsp; ✦ &nbsp;
<a href="#open-source"><b>Open Source</b></a> &nbsp; ✦ &nbsp;
<a href="#more-info"><b>More Info</b></a>
</div>

---
<br>

<a name="introduction"></a>

# Secuditor Lite – Windows Security Tool

**Secuditor Lite** is a free, Python-based diagnostic security tool for Windows endpoints and networks, featuring a user friendly GUI. It provides a simple and transparent way to assess system security, helping users identify vulnerabilities, suspicious activity, and misconfigurations while improving device Operational Security (OPSEC).

The tool also detects network elements, runs internet speed tests, and generates structured audit reports, all in one place. Suitable for both personal and organizational environments. Built for ethical security auditing.

Our **[privacy](PRIVACY.md)** and **[security](SECURITY.md)** policies are detailed in these documents.

---
<br>

## Key Features

- Quick and comprehensive endpoint security evaluation
- Built-in Windows and network discovery auditing tools
- Practical SSL interception and traffic flow analysis modules
- Enhanced configuration checks and diagnostic summary
- Structured HTML and plain-text (TXT) report exports
- User-friendly GUI with a Dark / Light mode toggle
- More analytical capabilities with improved security insights

---
<br>

## Security Checks & Diagnostics

**Secuditor Lite** analyzes Windows systems across:

- System overview & hardware analysis
- Network configuration, Wi-Fi & LAN discovery
- Shared folders & permissions mapping
- Security controls (AV, EDR, Firewall, UAC, and more)
- Remote access & endpoint security analysis
- Credential integrity & password policies
- Domain settings & user access
- Sensitive data and path exposure
- Suspicious processes and connections
- SSL interception & traffic flow analysis
- Security event log inspection 

➡️ See the full Checklist: [Security Checklist](SECURITY_CHECKLIST.md)

---
<br>

## Standard Edition

### Compatible with:
- Windows 10 / 11
- Windows Server 2016 / 2019 / 2022 / 2025

---
<br>

<a name="presentation"></a>

## Presentation (Windows 11)

### Interface – Light & Dark Modes

Secuditor Lite supports both light and dark themes.
Switch between them directly from the toolbar.

| Light Mode | Dark Mode |
| :---: | :---: |
| ![Light Mode](img/secuditor-lite-light.png) | ![Dark Mode](img/secuditor-lite-dark.png) |

<br>

*Secuditor Lite – Security Audit workflow*
<p align="center">
  <a>
    <img src="img/secuditor-lite-animated-prod.gif" alt="Secuditor Lite Security Audit workflow" />
  </a>
</p>

<br>

*Secuditor Wi-Fi Security Analyzer module*
<p align="center">
  <a>
    <img src="img/secuditor-wifi-analyzer-prod.png" alt="Secuditor Wi-Fi Analyzer module" />
  </a>
</p>

<br>

*Secuditor LAN Discovery module*
<p align="center">
  <a>
    <img src="img/secuditor-lan-discovery-prod.png" alt="Secuditor LAN Discovery module" />
  </a>
</p>

---
<br>

<a name="getting-started"></a>

## Getting Started – Windows Release

### 1️⃣ Download
- #### [SecuditorLite_2.5.1.zip](https://github.com/secuditor/secuditor-lite/releases/download/2.5.1/SecuditorLite_2.5.1.zip) (21.7 MB)
- **SHA-256:** f599c6ae8ba781aaa402639189cba61d4ce5077185631de3a7c3f0f4ebca8c9a

### 2️⃣ Extract & Run
- Unzip the file
- Double-click **SecuditorLite.exe**
- For all features to work, it is recommended to "Run as administrator"

### 3️⃣ Navigation
- Standard mouse left and right clicks
- Keyboard arrow keys for navigating the categories table

### 4️⃣ Toolbar buttons (right to left):
- Internet Speed Test
- NAT Status (public IP & DNS)
- LAN Discovery module
- Wi-Fi Security Analyzer module
- Advanced Ping utility module
- Traffic Flow module
- File Integrity Scanner module (Filescan)
- Security Audit
- Dark / Light Mode toggle
- Export report
- About
- Home
- Menu

---
<br>

<a name="safety-ethics"></a>

## Safety Notice

Secuditor Lite is an open-source security diagnostic tool for Windows.

Official Windows releases are digitally signed by **Menahem Levinski**. This is the only authorized publisher signature for official Secuditor Lite releases.

Modified, rebuilt, repackaged, or otherwise unofficial versions are not official Secuditor Lite releases, even if they are based on the project's open-source code.

You can verify the integrity of a downloaded ZIP file by calculating its SHA-256 hash and comparing it with the checksum published on the official release page.

For your security, download Secuditor Lite only from the official distribution channels listed on our website or the project's official GitHub repository.

### Microsoft Defender SmartScreen

Microsoft Defender SmartScreen may display a warning when running Secuditor Lite because it is a relatively new application.

If you encounter a SmartScreen warning:

1. Click **More info**.
2. Verify that the publisher is **Menahem Levinski**.
3. If you trust the application, click **Run anyway** to proceed.

---
<br>

## Ethical Use

**Secuditor Lite** is intended solely for lawful and authorized use.
You must obtain explicit permission from the network owner before scanning, auditing, or testing any systems.
The author assumes no liability for misuse or for actions that violate applicable laws or organizational policies.
Use responsibly and in compliance with local laws and regulations.

---
<br>

<a name="open-source"></a>

## Open Source

Secuditor Lite is now open-source! You can explore, review, and contribute to the source code available in the **[src](./src/)** folder.

Contributions, suggestions, and bug reports are welcome (please see our **[Contributing](./CONTRIBUTING.md)** guidelines).

### Requirements

- `Windows 10` / `Windows 11` or `Windows Server 2016` / `2019` / `2022` / `2025`
- `Python 3.10` or later (tested with `Python 3.13.5`)


### Python Dependencies

The following third-party packages are required:

```text
requests>=2.32.0
urllib3>=2.0.0
certifi>=2024.0.0
psutil>=5.9.0
cryptography>=42.0.0
pywin32>=306; sys_platform == "win32"
```

### Running from Source

To run Secuditor Lite directly from Python:

1. Clone the repository:

```bash
git clone https://github.com/secuditor/secuditor-lite.git
```

2. Navigate to the project directory:

```bash
cd secuditor-lite
```

3. Install the required dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
python src/secuditor_lite_main.py
```

**Note:** Some security checks and system operations may require administrator privileges.

For more technical details about the application architecture, modules, and implementation, see **[TECHNICAL_OVERVIEW.md](./TECHNICAL_OVERVIEW.md)**.

Secuditor Lite's original source code is distributed under the MIT License.

The Secuditor name, logos, and original branding elements are not included in the MIT License.

Third-party packages and bundled assets remain subject to their respective licenses and attribution requirements.

See the following files for details:

- **[LICENSE.txt](./LICENSE.txt)** – MIT License and branding restrictions.
- **[THIRD_PARTY_LICENSES.txt](./THIRD_PARTY_LICENSES.txt)** – Third-party licenses and attributions.

---
<br>

<a name="more-info"></a>

## Info, Links and Licenses

- **[Changelog](CHANGELOG.md)**
- **[Contributing](CONTRIBUTING.md)**
- **[Privacy Policy](PRIVACY.md)**
- **[Security Policy](SECURITY.md)**

<br>

- **Website:** [secuditor.com](https://secuditor.com/)
- **Contact:** info@secuditor.com
- **GitHub:** [github.com/secuditor](https://github.com/secuditor)

---
<br>

## 📁 Project Structure

```text
secuditor-lite/                       # Main repository root
│
├── img/                              # Documentation screenshots & logo
│
├── src/                              # Application source code & assets
│   ├── data/
│   │   ├── configuration.json        # Application metadata, links & update endpoints
│   │   └── security.json             # Detection patterns, paths & CA/issuer lists
│   ├── icons/                        # GUI toolbar (32×32) & tree icons
│   ├── icon.ico                      # Application icon
│   ├── secuditor_lite_main.py        # Main Tkinter GUI & scoring engine
│   ├── secuditor_modules.py          # Windows system, security & update audits
│   ├── secuditor_scanners.py         # SSL/TLS, proxy, process & path scanners
│   ├── secuditor_utilities.py        # Traffic Flow, LAN, Wi-Fi, Filescan, NAT & Speed Test
│   └── secuditor_loader.py           # Configuration & local OUI SQLite cache loader
│
├── CHANGELOG.md                      # Project change log
├── CONTRIBUTING.md                   # Contribution guidelines
├── LICENSE.txt                       # MIT License + branding terms
├── PRIVACY.md                        # Privacy Policy
├── README.md                         # Project overview
├── requirements.txt                  # Python dependencies
├── SECURITY.md                       # Security policy
├── SECURITY_CHECKLIST.md             # Security Checks & Diagnostics
├── TECHNICAL_OVERVIEW.md             # Architecture documentation
└── THIRD_PARTY_LICENSES.txt          # Third-party licenses
```

---
<br>
<p align="center">
© 2026 Menahem Levinski. All rights reserved.
<a href="#top">🔝</a>
</p>
