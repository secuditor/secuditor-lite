# Secuditor Lite – Copyright (c) 2026 Menahem Levinski

# Harden Windows DLL search order before importing third-party / native extension modules
import os as _early_os
import sys as _early_sys
if _early_sys.platform == "win32":
    try:
        import ctypes as _early_ctypes
        from ctypes import wintypes as _early_wintypes
        _k32_path = _early_os.path.join(
            _early_os.environ.get("SystemRoot", r"C:\Windows"), "System32", "kernel32.dll"
        )
        if _early_os.path.isfile(_k32_path):
            _k32 = _early_ctypes.WinDLL(_k32_path)
            _k32.SetDllDirectoryW.argtypes = [_early_wintypes.LPCWSTR]
            _k32.SetDllDirectoryW.restype = _early_wintypes.BOOL
            _k32.SetDllDirectoryW("")
    except Exception:
        pass

# ===== THEME CONSTANTS & HELPERS (DARK / LIGHT) =====
DARK_BG_CHROME = "#1B2028"       # Toolbar, frames, panedwindow, dialogs
DARK_BG_SURFACE = "#11161D"      # Report, treeview, console, entries
DARK_BG_CONTROL = "#232A35"      # Buttons, checkbuttons
DARK_BG_HOVER = "#2C3544"        # Hover / active button background
DARK_BG_SELECT = "#24426B"       # Treeview / text selection background
DARK_BG_LOCKED = "#1D2430"       # Locked tree rows during scan
DARK_BG_STATUS = "#161B22"       # Status bar background
DARK_BORDER = "#2E3746"          # Subtle dividers & borders
DARK_FG_PRIMARY = "#E6EDF3"      # Main text
DARK_FG_MUTED = "#9AA5B4"        # Secondary / muted labels
DARK_FG_LINK = "#60A5FA"         # Hyperlinks
DARK_FG_JUMP = "#93C5FD"         # Summary clickable jump links
DARK_FG_PASS = "#4ADE80"         # Pass / Active / Strong Policy
DARK_FG_FAIL = "#F87171"         # Fail / Inactive / Weak Policy
DARK_FG_HIGH = "#FB7185"         # >= 90% CPU / RAM / Disk
DARK_FG_WARN = "#FBBF24"         # Moderate Policy / Hello / PIN
DARK_FG_DETECTED = "#C084FC"     # Detected highlight
DARK_FG_NA = "#94A3B8"           # N/A status

THEMES = {
    "dark": {
        "bg_chrome": DARK_BG_CHROME,
        "bg_surface": DARK_BG_SURFACE,
        "bg_control": DARK_BG_CONTROL,
        "bg_hover": DARK_BG_HOVER,
        "bg_select": DARK_BG_SELECT,
        "bg_locked": DARK_BG_LOCKED,
        "bg_status": DARK_BG_STATUS,
        "border": DARK_BORDER,
        "fg_primary": DARK_FG_PRIMARY,
        "fg_muted": DARK_FG_MUTED,
        "fg_select": "#FFFFFF",
        "fg_link": DARK_FG_LINK,
        "fg_jump": DARK_FG_JUMP,
        "fg_pass": DARK_FG_PASS,
        "fg_fail": DARK_FG_FAIL,
        "fg_high": DARK_FG_HIGH,
        "fg_warn": DARK_FG_WARN,
        "fg_detected": DARK_FG_DETECTED,
        "fg_na": DARK_FG_NA,
        "fg_host_pulse": DARK_FG_PRIMARY,
        "search_match_bg": "#FDE047",
        "search_match_fg": "#11161D",
        "search_curr_bg": "#FB923C",
        "search_curr_fg": "#11161D",
        "btn_relief": "flat",
        "btn_bd": 1,
        "dialog_btn_bg": DARK_BG_CONTROL,
        "dialog_btn_active_bg": DARK_BG_HOVER,
        "dialog_btn_relief": "flat",
        "dialog_btn_bd": 1,
        "status_relief": "flat",
        "status_bd": 0,
        "menu_bg": DARK_BG_CONTROL,
        "menu_active_bg": DARK_BG_SELECT,
        "menu_active_fg": "#FFFFFF",
    },
    "light": {
        "bg_chrome": "#F0F0F0",
        "bg_surface": "#FFFFFF",
        "bg_control": "#E2E2E2",
        "bg_hover": "#D3D3D3",
        "bg_select": "#0078D7",
        "bg_locked": "#E8E8E8",
        "bg_status": "#F0F0F0",
        "border": "#C8C8C8",
        "fg_primary": "#000000",
        "fg_muted": "#555555",
        "fg_select": "#FFFFFF",
        "fg_link": "blue",
        "fg_jump": "#000000",
        "fg_pass": "darkgreen",
        "fg_fail": "red",
        "fg_high": "darkred",
        "fg_warn": "#B45309",
        "fg_detected": "#A855F7",
        "fg_na": "#64748B",
        "fg_host_pulse": "#1E293B",
        "search_match_bg": "#FFF59D",
        "search_match_fg": "#000000",
        "search_curr_bg": "#FFA726",
        "search_curr_fg": "#000000",
        "btn_relief": "flat",
        "btn_bd": 1,
        "dialog_btn_bg": "#F0F0F0",
        "dialog_btn_active_bg": "#F0F0F0",
        "dialog_btn_relief": "raised",
        "dialog_btn_bd": 2,
        "status_relief": "sunken",
        "status_bd": 1,
        "menu_bg": "#F0F0F0",
        "menu_active_bg": "#D3D3D3",
        "menu_active_fg": "#000000",
    },
}


_WIN32_UI_DLLS = None


def _get_win32_ui_dlls():
    """Return private, explicitly-typed (user32, dwmapi) WinDLL instances safe on x64/ARM64."""
    global _WIN32_UI_DLLS
    if _WIN32_UI_DLLS is not None:
        return _WIN32_UI_DLLS
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    user32 = ctypes.WinDLL(os.path.join(sys32, "user32.dll"))
    dwmapi = ctypes.WinDLL(os.path.join(sys32, "dwmapi.dll"))

    user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetAncestor.restype = wintypes.HWND

    user32.GetParent.argtypes = [wintypes.HWND]
    user32.GetParent.restype = wintypes.HWND

    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
    user32.LoadIconW.restype = wintypes.HICON

    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.SendMessageW.restype = ctypes.c_ssize_t

    user32.SetWindowPos.argtypes = [
        wintypes.HWND, wintypes.HWND,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.UINT,
    ]
    user32.SetWindowPos.restype = wintypes.BOOL

    dwmapi.DwmSetWindowAttribute.argtypes = [
        wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
    ]
    dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long

    _WIN32_UI_DLLS = (user32, dwmapi)
    return _WIN32_UI_DLLS


def _apply_dark_titlebar(window, dark=True):
    """Apply Windows 10/11 dark or light title bar (with Win11 caption color & Win10 live repaint)."""
    if sys.platform != "win32":
        return
    try:
        window.update_idletasks()
        user32, dwmapi = _get_win32_ui_dlls()
        raw_hwnd = int(window.winfo_id())
        hwnd = user32.GetAncestor(wintypes.HWND(raw_hwnd), 2) or raw_hwnd
        val_dark = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):  # 20 = Win10 20H1+/Win11, 19 = Win10 1809-1909
            res = dwmapi.DwmSetWindowAttribute(
                wintypes.HWND(hwnd),
                wintypes.DWORD(attr),
                ctypes.byref(val_dark),
                ctypes.sizeof(val_dark),
            )
            if res == 0:
                break
        if dark:
            # Windows 11 exact caption (#1B2028) & text (#E6EDF3) colors (COLORREF = 0x00BBGGRR)
            caption_bgr = ctypes.c_uint(0x0028201B)
            text_bgr = ctypes.c_uint(0x00F3EDE6)
        else:
            # DWMWA_COLOR_DEFAULT (0xFFFFFFFF) restores native Windows 11 light caption & text
            caption_bgr = ctypes.c_uint(0xFFFFFFFF)
            text_bgr = ctypes.c_uint(0xFFFFFFFF)
        dwmapi.DwmSetWindowAttribute(wintypes.HWND(hwnd), wintypes.DWORD(35), ctypes.byref(caption_bgr), 4)
        dwmapi.DwmSetWindowAttribute(wintypes.HWND(hwnd), wintypes.DWORD(36), ctypes.byref(text_bgr), 4)
        # If already visible, force Windows 10/11 non-client frame repaint
        if window.winfo_ismapped():
            WM_NCACTIVATE = 0x0086
            SWP_FLAGS = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020  # NOSIZE|NOMOVE|NOZORDER|NOACTIVATE|FRAMECHANGED
            user32.SendMessageW(wintypes.HWND(hwnd), WM_NCACTIVATE, 0, 0)
            user32.SendMessageW(wintypes.HWND(hwnd), WM_NCACTIVATE, 1, 0)
            user32.SetWindowPos(wintypes.HWND(hwnd), None, 0, 0, 0, 0, SWP_FLAGS)
    except Exception:
        pass


def _load_dark_icon(file_path, tint_rgb=(226, 232, 240), alpha_scale=1.0, preserve_accent=True):
    """
    Load a 32-bit RGBA PNG and recolor dark/accent strokes while preserving the
    original 8-bit anti-aliased alpha channel (optionally scaled for dimmed states).
    Pure stdlib (no Pillow required); falls back to raw tk.PhotoImage if non-RGBA.
    """
    import base64
    import struct
    import zlib

    try:
        with open(file_path, "rb") as f:
            raw_png = f.read()

        if not raw_png.startswith(b"\x89PNG\r\n\x1a\n"):
            return tk.PhotoImage(file=file_path)

        # Parse PNG chunks (IHDR + IDAT)
        pos = 8
        width = height = bit_depth = color_type = 0
        idat_parts = []
        while pos + 8 <= len(raw_png):
            length, ctype = struct.unpack_from(">I4s", raw_png, pos)
            chunk_data = raw_png[pos + 8 : pos + 8 + length]
            pos += 12 + length
            if ctype == b"IHDR":
                width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk_data)
                if bit_depth != 8 or color_type != 6 or interlace != 0:
                    return tk.PhotoImage(file=file_path)
            elif ctype == b"IDAT":
                idat_parts.append(chunk_data)
            elif ctype == b"IEND":
                break

        raw = zlib.decompress(b"".join(idat_parts))
        bpp = 4
        stride = width * bpp
        prev = bytearray(stride)
        tr, tg, tb = tint_rgb
        out_rows = []
        idx = 0

        for _ in range(height):
            ftype = raw[idx]
            idx += 1
            line = bytearray(raw[idx : idx + stride])
            idx += stride

            if ftype == 1:  # Sub
                for i in range(bpp, stride):
                    line[i] = (line[i] + line[i - bpp]) & 0xFF
            elif ftype == 2:  # Up
                for i in range(stride):
                    line[i] = (line[i] + prev[i]) & 0xFF
            elif ftype == 3:  # Average
                for i in range(stride):
                    left = line[i - bpp] if i >= bpp else 0
                    line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
            elif ftype == 4:  # Paeth
                for i in range(stride):
                    a = line[i - bpp] if i >= bpp else 0
                    b = prev[i]
                    c = prev[i - bpp] if i >= bpp else 0
                    p = a + b - c
                    pa = abs(p - a)
                    pb = abs(p - b)
                    pc = abs(p - c)
                    pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    line[i] = (line[i] + pr) & 0xFF

            out = bytearray(stride)
            for i in range(0, stride, 4):
                r, g, b, a = line[i], line[i + 1], line[i + 2], line[i + 3]
                if a == 0:
                    continue
                if preserve_accent:
                    spread = max(r, g, b) - min(r, g, b)
                    # Continuous chroma blend (0.0 = neutral charcoal -> 1.0 = brand blue accent)
                    sat = min(1.0, spread / 55.0)
                    # Bright lifted accent keeps exact brand hue while popping cleanly on dark bg
                    ar = min(255, int(r * 1.45 + 22))
                    ag = min(255, int(g * 1.35 + 16))
                    ab = min(255, int(b * 1.25 + 26))
                    nr = int(tr * (1.0 - sat) + ar * sat)
                    ng = int(tg * (1.0 - sat) + ag * sat)
                    nb = int(tb * (1.0 - sat) + ab * sat)
                else:
                    nr, ng, nb = tr, tg, tb
                out[i] = nr
                out[i + 1] = ng
                out[i + 2] = nb
                out[i + 3] = max(0, min(255, int(a * alpha_scale)))

            out_rows.append(b"\x00" + bytes(out))
            prev = line

        def _make_chunk(tag, payload):
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        rebuilt = (
            b"\x89PNG\r\n\x1a\n"
            + _make_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + _make_chunk(b"IDAT", zlib.compress(b"".join(out_rows), level=6))
            + _make_chunk(b"IEND", b"")
        )
        return tk.PhotoImage(data=base64.b64encode(rebuilt))
    except Exception:
        return tk.PhotoImage(file=file_path)


def _create_dark_scrolled_text(parent, horiz_scroll=False, palette=None, **text_kwargs):
    """Create a themed Text widget paired with auto-hiding clam ttk.Scrollbar(s)."""
    p = palette or THEMES["light"]
    container = tk.Frame(
        parent,
        bg=p["border"],
        bd=0,
        highlightthickness=1,
        highlightbackground=p["border"],
        highlightcolor=p["border"],
    )
    inner = tk.Frame(container, bg=p["bg_surface"], bd=0)
    inner.pack(fill="both", expand=True)
    inner.grid_rowconfigure(0, weight=1)
    inner.grid_columnconfigure(0, weight=1)
    container._inner = inner

    text = tk.Text(
        inner,
        bg=p["bg_surface"],
        fg=p["fg_primary"],
        insertbackground=p["fg_primary"],
        selectbackground=p["bg_select"],
        selectforeground=p["fg_select"],
        bd=0,
        highlightthickness=0,
        **text_kwargs,
    )
    vbar = ttk.Scrollbar(inner, orient="vertical", command=text.yview, style="Dark.Vertical.TScrollbar")

    def _vbar_set(first, last):
        vbar.set(first, last)
        if float(first) <= 0.0 and float(last) >= 1.0:
            vbar.grid_remove()
        else:
            vbar.grid()

    text.configure(yscrollcommand=_vbar_set)
    text.grid(row=0, column=0, sticky="nsew")
    vbar.grid(row=0, column=1, sticky="ns")
    vbar.grid_remove()

    if horiz_scroll:
        hbar = ttk.Scrollbar(inner, orient="horizontal", command=text.xview, style="Dark.Horizontal.TScrollbar")

        def _hbar_set(first, last):
            hbar.set(first, last)
            if float(first) <= 0.0 and float(last) >= 1.0:
                hbar.grid_remove()
            else:
                hbar.grid()

        text.configure(xscrollcommand=_hbar_set)
        hbar.grid(row=1, column=0, sticky="ew")
        hbar.grid_remove()

    return container, text

import json, logging, time, psutil, html
import sys, io, re, os, posixpath, webbrowser, subprocess
from pathlib import Path
import socket, ipaddress, traceback
import ctypes, types
from ctypes import wintypes
import threading
import tkinter as tk

from tkinter import ttk, filedialog, messagebox
from urllib.parse import urlparse, unquote
from datetime import datetime

from secuditor_utilities import (
    TrafficFlow,
    PingTool,
    LanScanner,
    WifiAuditor,
    FileChecker,
    NetStatus,
    SpeedTest,
    resource_path,
    set_window_icon,
    attach_native_modal,
    load_oui_database,
    set_theme_mode,
    get_config_value,
    start_tool_theme_listener,
)
import secuditor_scanners
from secuditor_scanners import SSLInspection, SensitivePaths, SuspiciousProcesses, SuspiciousProxy, WebBrowserScanner
import secuditor_modules
from secuditor_modules import (
    get_domain_settings,
    check_ntlm_policy,
    HardwareReport,
    NetworkSettings,
    SharedFolders,
    GatewayDiscovery,
    SystemSettings,
    InstalledApps,
    SecuritySettings,
    RemoteAccessSettings,
    DomainSettings,
    PasswordPolicy,
    CredentialIntegrity,
    WindowsEvents,
    WindowsUpdates,
    WindowsEnvironment,
)

import secuditor_loader

# ===== CONFIGURATION =====

# --- Safe check for other functions ---
def safe_call(func):
    try:
        return func()
    except Exception as e:
        return f"Error: {e}"

# ==== DYNAMIC FUNCTIONS ====
_ALLOWED_DOWNLOAD_HOSTS = {"secuditor.com", "www.secuditor.com", "updates.secuditor.com"}
_DEFAULT_WEBSITE_URL = "https://secuditor.com"
_DEFAULT_VERSION_URL = "https://updates.secuditor.com/version.json"
_DEFAULT_PRIVACY_URL = "https://github.com/secuditor/secuditor-lite/blob/main/PRIVACY.md"
_DEFAULT_LICENSE_URL = "https://github.com/secuditor/secuditor-lite/blob/main/LICENSE.txt"
_DEFAULT_CONTACT_EMAIL = "info@secuditor.com"
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _get_safe_config_url(section, key, default_url):
    val = get_config_value(section, key, default_url)
    return val.strip() if _is_safe_download_url(val) else default_url


def _get_default_theme_mode():
    val = str(get_config_value("app", "default_theme", "light")).strip().lower()
    return "dark" if val == "dark" else "light"

def _is_safe_download_url(url: str) -> bool:
    if not isinstance(url, str):
        return False
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        return False
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    try:
        if parsed.port not in (None, 443):
            return False
    except ValueError:
        return False
    raw_path = parsed.path or ""
    decoded_path = unquote(raw_path)
    decoded_twice = unquote(decoded_path)
    for candidate in (raw_path, decoded_path, decoded_twice):
        if "\\" in candidate or ".." in candidate.split("/"):
            return False
    norm_path = posixpath.normpath(decoded_path) if decoded_path else "/"
    norm_lower = norm_path.lower()
    if host in _ALLOWED_DOWNLOAD_HOSTS:
        return True
    if host == "github.com" and (norm_lower == "/secuditor" or norm_lower.startswith("/secuditor/")):
        return True
    return False

def _parse_version_parts(version):
    """Parse leading numeric version tuple and whether a prerelease/debug suffix is present."""
    if not isinstance(version, str):
        return None, False
    m = re.match(r"^[vV]?(\d+(?:\.\d+)*)(?:([_\-+].*))?$", version.strip())
    if not m:
        return None, False
    nums = tuple(int(p) for p in m.group(1).split("."))
    has_suffix = bool(m.group(2))
    return nums, has_suffix

def _is_newer_version(latest, current) -> bool:
    latest_t, _ = _parse_version_parts(latest)
    current_t, _ = _parse_version_parts(current)
    if latest_t is None or current_t is None:
        return False
    max_len = max(len(latest_t), len(current_t))
    latest_t = latest_t + (0,) * (max_len - len(latest_t))
    current_t = current_t + (0,) * (max_len - len(current_t))
    return latest_t > current_t

def check_transmission_port(url: str, timeout: int = 2):
    target_url = url if "://" in url else f"http://{url}"
    parsed = urlparse(target_url)
    host = parsed.hostname
    protocol = (parsed.scheme or "http").lower()
    port = parsed.port or (443 if protocol == "https" else 80)

    start_time = time.perf_counter()
    try:
        headers = {"User-Agent": secuditor_loader.get_client_user_agent()}
        with secuditor_loader._new_hybrid_session() as session:
            with session.head(
                target_url,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
            ):
                pass
        latency = (time.perf_counter() - start_time) * 1000  # ms

        return {
            "host": host,
            "port": port,
            "reachable": True,
            "latency_ms": round(latency, 2),
            "protocol": protocol.upper(),
            "error": None,
        }

    except Exception as e:
        return {
            "host": host,
            "port": port,
            "reachable": False,
            "latency_ms": None,
            "protocol": protocol.upper(),
            "error": str(e),
        }

# ===== CACHE HELPERS =====
def _clear_all_audit_caches():
    secuditor_modules.clear_audit_caches()
    secuditor_scanners.clear_audit_caches()

# ===== Timeouts =====
CALCULATION_TIMEOUT = 60  # seconds
MODULE_TIMEOUT = 180  # seconds per module

# ===== SECURITY CHECKS =====
# --- OUI Vendor Database ---
def initialize_oui_database():
    """Load the local OUI cache at startup and check for updates."""
    logging.info("[*] Initializing OUI database...")

    # Load local SQLite cache immediately.
    load_oui_database(force_reload=True)

    # Check and download updates without blocking application startup.
    def update_worker():
        logging.info("[*] Checking for OUI database updates...")

        if secuditor_loader.update_oui_cache():
            # Refresh the cache after a successful update.
            oui_cache = load_oui_database(force_reload=True)

            logging.info(
                f"[+] OUI database updated successfully "
                f"({len(oui_cache):,} vendor mappings)."
            )
        else:
            logging.info(
                "[=] OUI database update not applied; "
                "continuing with the available local cache."
            )

    threading.Thread(
        target=update_worker,
        daemon=True,
        name="OUI-Update"
    ).start()

# ===== CALCULATE =====
# --- Calculate a security score based on collected data with explanations (breakdown) ---
def calculate_score_with_breakdown(data):
    score = 100
    result = {}
    severity = {}
    breakdown = {}
    config = {}
    gravity = {}

    def ensure_dict(val):
        if isinstance(val, str):
            try:
                parsed = json.loads(val)
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}
        return val if isinstance(val, dict) else {}

    def _as_str(val, default="Unknown"):
        return val if isinstance(val, str) else (str(val) if val is not None else default)

    def _set_score(name, points, res, cfg, grav, sev):
        nonlocal score
        breakdown[name] = points
        result[name] = res
        config[name] = cfg
        gravity[name] = grav
        severity[name] = sev
        score += points

    def _set_na(name):
        _set_score(name, 0, "N/A", "N/A", "N/A", "N/A")

    def _safe_section(name, fn):
        try:
            fn()
        except Exception as e:
            logging.warning("[Score Calculation] %s failed: %s", name, e)
            _set_na(name)

    def _score_interception_verdict(name, verdict_val):
        verdict_norm = _as_str(verdict_val).strip().title()
        if verdict_norm == "Not Detected":
            _set_score(name, 0, "Pass", "Network Security", "NoDetect", "Med")
        elif verdict_norm == "Likely Legitimate":
            _set_score(name, 0, "Pass", "Network Security", "Complies", "Med")
        elif verdict_norm == "Suspicious":
            _set_score(name, -15, "Fail", "Network Security", "Detected", "Med")
        else:
            _set_na(name)

    failed_checks = set(data.get("_failed_checks") or ()) if isinstance(data, dict) else set()

    infosec = {}
    infosec_ok = False
    if "Endpoint_Security_Settings" not in failed_checks:
        try:
            infosec = ensure_dict(SecuritySettings().get_security_settings())
            infosec_ok = True
        except Exception as e:
            logging.warning("[Score Calculation] SecuritySettings failed: %s", e)

    # --- Antivirus ---
    def _score_antivirus():
        if not infosec_ok:
            _set_na("Endpoint Protection")
            return

        defender = infosec.get("Windows Defender", [])
        endpoint = infosec.get("Endpoint Protection", [])

        if isinstance(defender, str):
            defender = [defender]
        elif not isinstance(defender, list):
            defender = []

        if isinstance(endpoint, str):
            endpoint = [endpoint]
        elif not isinstance(endpoint, list):
            endpoint = []

        all_av = [av for av in (endpoint + defender) if isinstance(av, str) and av.strip()]
        active_avs = [av for av in all_av if "(Active)" in av]
        inactive_avs = [av for av in all_av if "(Inactive)" in av]

        def _short_av_name(entry):
            clean = _as_str(entry).split("(")[0].strip() or _as_str(entry)
            words = clean.split()
            return " ".join(words[:2]) if len(words) >= 2 else clean

        if active_avs:
            _set_score("Endpoint Protection", 10, "Pass", _short_av_name(active_avs[0]), "Operates", "Hvy")
        elif inactive_avs:
            _set_score("Endpoint Protection", -25, "Fail", _short_av_name(inactive_avs[0]), "Inactive", "Hvy")
        else:
            # All entries are Unknown or empty (e.g., Windows Server without SecurityCenter2/Defender)
            _set_na("Endpoint Protection")

    _safe_section("Endpoint Protection", _score_antivirus)

    # --- Firewall ---
    def _score_firewall():
        if not infosec_ok:
            _set_na("Host-based Firewall")
            return

        fw = _as_str(infosec.get("Host-based Firewall", "Unknown")).strip()
        m_fw = re.match(
            r"^(.*?)\s*\((Off|On \(Weak Rules\)|Partially \(Weak Rules\)|Partially|On)\)\s*$",
            fw,
        )
        if m_fw:
            controller = m_fw.group(1).strip() or fw
            status = m_fw.group(2).strip()
        elif "(" in fw and ")" in fw:
            controller, rest = fw.rsplit("(", 1)
            controller = controller.strip()
            status = rest.rsplit(")", 1)[0].strip()
        else:
            controller = fw
            status = fw

        if status == "Off":
            _set_score("Host-based Firewall", -10, "Fail", controller, "Inactive", "Med")
        elif status in ("On (Weak Rules)", "Partially (Weak Rules)"):
            _set_score("Host-based Firewall", -10, "Fail", controller, "Exposed", "Med")
        elif status == "Partially":
            _set_score("Host-based Firewall", 0, "Pass", controller, "Operates", "Med")
        elif status == "On":
            _set_score("Host-based Firewall", 10, "Pass", controller, "Operates", "Med")
        else:
            _set_na("Host-based Firewall")

    _safe_section("Host-based Firewall", _score_firewall)

    # --- Gateway Discovery ---
    def _score_gateway():
        if "Gateway_Discovery" in failed_checks:
            _set_na("Network Gateway")
            return

        gw = GatewayDiscovery()
        gateways = gw.get_default_gateway()
        gw_ip = (gateways.get("IPv4") or gateways.get("IPv6")) if isinstance(gateways, dict) else None

        if not gw_ip:
            _set_na("Network Gateway")
            return

        if ipaddress.ip_address(gw_ip.split("%")[0]).version == 6:
            vendor = "IPv6 Gateway"
        else:
            mac = gw.get_mac_from_arp(gw_ip)
            vendor = gw.lookup_vendor(mac, device_ip=gw_ip) if mac else "Unknown"

        nat = gw.detect_nat() or "Unknown"
        vendor_str = _as_str(vendor)
        vendor_short = " ".join(vendor_str.split()[:2]) if vendor_str else "Unknown"
        vendor_display = vendor_short

        management_ports = gw.detect_management_ports(gw_ip)
        exposed_port = isinstance(management_ports, str) and "Exposed" in management_ports

        if exposed_port:
            _set_score("Network Gateway", -15, "Fail", vendor_display, "Exposed", "Med")
        elif vendor_short != "Unknown" or nat == "Detected":
            _set_score("Network Gateway", 5, "Pass", vendor_display, "Operates", "Med")
        else:
            _set_na("Network Gateway")

    _safe_section("Network Gateway", _score_gateway)

    # --- Auto Screen Lock ---
    def _score_auto_lock():
        if not infosec_ok:
            _set_na("Auto Screen Lock")
            return

        raw_lock = _as_str(infosec.get("Auto Screen Lock", "Unknown"))
        lock_parts = raw_lock.split()
        auto_lock = lock_parts[0] if lock_parts else "Unknown"

        match = re.search(r"\((.*?)\)", raw_lock)
        auto_lock_ref = match.group(1) if match else "Unknown"

        if auto_lock == "Disabled":
            _set_score("Auto Screen Lock", -10, "Fail", auto_lock_ref, "Inactive", "Med")
        elif auto_lock == "Default":
            _set_score("Auto Screen Lock", 5, "Pass", auto_lock_ref, "Operates", "Med")
        elif auto_lock == "Enforced":
            _set_score("Auto Screen Lock", 10, "Pass", auto_lock_ref, "Operates", "Med")
        else:
            _set_na("Auto Screen Lock")

    _safe_section("Auto Screen Lock", _score_auto_lock)

    # --- UAC Protection ---
    def _score_uac():
        if not infosec_ok:
            _set_na("Elevation Prompt")
            return

        uac = _as_str(infosec.get("UAC Elevation", "Unknown"))

        if uac.startswith(("Prompt for consent", "Prompt for credentials")):
            _set_score("Elevation Prompt", 5, "Pass", "UAC Protection", "Enforced", "Med")

        elif uac == "Disabled" or uac.startswith(("Without prompting", "Invalid")):
            _set_score("Elevation Prompt", -15, "Fail", "UAC Protection", "Inactive", "Med")

        else:
            _set_na("Elevation Prompt")

    _safe_section("Elevation Prompt", _score_uac)

    # --- Credential Security (LSA Protection) ---
    def _score_lsa_protection():
        if "Credential_Integrity" in failed_checks:
            _set_na("Credential Security")
            return

        cred = CredentialIntegrity()
        lsa_prot = _as_str(cred.check_lsa_protection()).strip()

        if lsa_prot.startswith("Enabled"):
            _set_score("Credential Security", 5, "Pass", "LSA Protection", "Enforced", "Med")
        elif lsa_prot.startswith("Disabled"):
            _set_score("Credential Security", -10, "Fail", "LSA Protection", "Inactive", "Med")
        else:
            _set_na("Credential Security")

    _safe_section("Credential Security", _score_lsa_protection)

    # --- Core Isolation ---
    def _score_core_isolation():
        if not infosec_ok:
            _set_na("Memory Integrity")
            return

        core = _as_str(infosec.get("Core Isolation", "Unknown"))
        if core.startswith("Enabled"):
            _set_score("Memory Integrity", 5, "Pass", "Core Isolation", "Enforced", "Low")
        elif core.startswith("Disabled"):
            _set_score("Memory Integrity", -5, "Fail", "Core Isolation", "Inactive", "Low")
        else:
            _set_na("Memory Integrity")

    _safe_section("Memory Integrity", _score_core_isolation)

    # --- UEFI Secure Boot ---
    def _score_secure_boot():
        if not infosec_ok:
            _set_na("Boot Security Layer")
            return

        secureboot = _as_str(infosec.get("UEFI Secure Boot", "Unknown"))
        if secureboot == "Enabled":
            _set_score("Boot Security Layer", 5, "Pass", "UEFI Secure Boot", "Enforced", "Low")
        elif secureboot == "Disabled":
            _set_score("Boot Security Layer", -5, "Fail", "UEFI Secure Boot", "Inactive", "Low")
        else:
            _set_na("Boot Security Layer")

    _safe_section("Boot Security Layer", _score_secure_boot)

    # --- System Restore ---
    def _score_system_restore():
        if not infosec_ok or secuditor_modules.is_windows_server():
            _set_na("System Restore")
            return

        sys_restore = _as_str(infosec.get("System Restore", "Unknown"))
        if sys_restore.startswith("Disabled"):
            _set_score("System Restore", -5, "Fail", "Restore Point", "Inactive", "Low")
        elif sys_restore.startswith("Enabled"):
            _set_score("System Restore", 5, "Pass", "Restore Point", "Enforced", "Low")
        else:
            _set_na("System Restore")

    _safe_section("System Restore", _score_system_restore)

    # --- BitLocker Drive Encryption ---
    def _score_bitlocker():
        if not infosec_ok:
            _set_na("Disk Encryption")
            return

        bitlock = _as_str(infosec.get("BitLocker Drive Encryption", "Unknown"))
        if bitlock == "Enabled":
            _set_score("Disk Encryption", 5, "Pass", "Enterprise Related", "Enforced", "Med")
        elif bitlock == "Disabled":
            _set_score("Disk Encryption", -5, "Fail", "Enterprise Related", "Inactive", "Med")
        else:
            _set_na("Disk Encryption")

    _safe_section("Disk Encryption", _score_bitlocker)

    # --- LAPS Protection & Domain Settings ---
    domain_set = {}
    domain_ok = False
    if "Domain_Settings" not in failed_checks:
        try:
            domain_set = ensure_dict(get_domain_settings())
            domain_ok = True
        except Exception as e:
            logging.warning("[Score Calculation] DomainSettings failed: %s", e)

    def _score_laps():
        if not domain_ok:
            _set_na("LAPS Protection")
            return

        laps = _as_str(domain_set.get("LAPS", "Unknown"), default="Unknown")

        if laps == "Enabled":
            _set_score("LAPS Protection", 5, "Pass", "Enterprise Related", "Enforced", "Med")
        elif secuditor_modules.is_domain_controller():
            # AD/Entra LAPS is not applicable on Domain Controllers
            _set_na("LAPS Protection")
        elif laps in ("Not Detected", "Disabled"):
            _set_score("LAPS Protection", -15, "Fail", "Enterprise Related", "Inactive", "Med")
        else:
            _set_na("LAPS Protection")

    _safe_section("LAPS Protection", _score_laps)

    # --- Domain Settings & Password Policy ---
    policy = {}
    policy_ok = False
    directory = "Unknown"
    if "Password_Policy" not in failed_checks:
        try:
            policy = ensure_dict(PasswordPolicy().get_password_policy_nonadmin())
            policy_ok = True
        except Exception as e:
            logging.warning("[Score Calculation] PasswordPolicy failed: %s", e)

    def _score_domain_settings():
        nonlocal directory
        if not domain_ok:
            _set_na("Domain Settings")
            if policy_ok:
                aff_fb = re.sub(
                    r"\(.*?\)", "", _as_str(policy.get("Policy Affiliation", "Unknown"))
                ).strip().casefold()
                if aff_fb in ("hybrid azure ad", "hybrid entra id"):
                    directory = "Hybrid Entra ID"
                elif aff_fb in ("azure ad", "entra id"):
                    directory = "Microsoft Entra ID"
                elif aff_fb.startswith("domain"):
                    directory = "Active Directory"
                elif aff_fb.startswith(("workgroup", "local")):
                    directory = "Workgroup (Local)"
            return

        affiliation_full = _as_str(domain_set.get("Type", "Unknown")).strip()
        cleaned = re.sub(r"\(.*?\)", "", affiliation_full).strip()
        cleaned_l = cleaned.casefold()

        if cleaned_l in ("hybrid azure ad", "hybrid entra id"):
            directory = "Hybrid Entra ID"
            _set_score("Domain Settings", 0, "Pass", directory, "Managed", "Med")
        elif cleaned_l in ("azure ad", "entra id"):
            directory = "Microsoft Entra ID"
            _set_score("Domain Settings", 0, "Pass", directory, "Managed", "Med")
        elif cleaned_l.startswith("domain"):
            directory = "Active Directory"
            _set_score("Domain Settings", 0, "Pass", directory, "Managed", "Med")
        elif cleaned_l.startswith(("workgroup", "local")):
            directory = "Workgroup (Local)"
            _set_score("Domain Settings", 0, "Pass", directory, "Default", "Med")
        else:
            directory = "Unknown"
            _set_na("Domain Settings")

    _safe_section("Domain Settings", _score_domain_settings)

    def _score_password_policy():
        if not policy_ok:
            _set_na("Password Policy")
            return

        verdict = _as_str(policy.get("Verdict", "Unknown"))
        if verdict == "Weak":
            _set_score("Password Policy", -30, "Fail", directory, "Minimal", "Hvy")
        elif verdict == "Moderate":
            _set_score("Password Policy", 0, "Pass", directory, "Moderate", "Hvy")
        elif verdict == "Strong":
            _set_score("Password Policy", 10, "Pass", directory, "Strong", "Hvy")
        else:
            _set_na("Password Policy")

    _safe_section("Password Policy", _score_password_policy)

    # --- Windows Environment ---
    def _score_windows_environment():
        if "Windows_Environment" in failed_checks:
            _set_na("Windows Environment")
            return

        env_data = ensure_dict(WindowsEnvironment().get_windows_environment())
        verdict = _as_str(env_data.get("verdict", "Unknown")).strip()
        if verdict == "Default":
            _set_score("Windows Environment", 0, "Pass", directory, "Default", "Hvy")
        elif verdict == "Detected":
            _set_score("Windows Environment", -15, "Fail", directory, "Detected", "Hvy")
        else:
            _set_na("Windows Environment")

    _safe_section("Windows Environment", _score_windows_environment)

    # --- Remote Security score ---
    ra = None
    remote = {}
    remote_ok = False
    if "Remote_Access_Settings" not in failed_checks:
        try:
            ra = RemoteAccessSettings()
            remote = ensure_dict(ra.get_remote_access_settings())
            remote_ok = True
        except Exception as e:
            logging.warning("[Score Calculation] RemoteAccessSettings failed: %s", e)

    # --- Bluetooth ---
    def _score_bluetooth():
        if not remote_ok:
            _set_na("Bluetooth Component")
            return

        bluetooth = _as_str(remote.get("Bluetooth", "Unknown"))
        if bluetooth.startswith(("Enabled, Moderate Risk", "Enabled, Exposure")):
            _set_score("Bluetooth Component", -5, "Fail", "Remote Access", "Exposed", "Low")
        elif bluetooth.startswith("Enabled, Low Risk"):
            _set_score("Bluetooth Component", 5, "Pass", "Remote Access", "Default", "Low")
        elif bluetooth.startswith("Disabled"):
            _set_score("Bluetooth Component", 0, "Pass", "Remote Access", "Disabled", "Low")
        else:
            # "Not Detected" (no Bluetooth radio), "Unknown", or "N/A" -> N/A
            _set_na("Bluetooth Component")

    _safe_section("Bluetooth Component", _score_bluetooth)

    # --- PowerShell Remoting ---
    def _score_psr():
        if not remote_ok:
            _set_na("PowerShell Remoting")
            return

        psr = _as_str(remote.get("PowerShell Remoting", "Unknown"))
        if psr.startswith("Enabled, Potentially Dangerous"):
            _set_score("PowerShell Remoting", -15, "Fail", "Remote Access", "Exposed", "Med")
        elif psr.startswith(("Enabled, Moderate Risk", "Enabled, Low Risk")):
            _set_score("PowerShell Remoting", 0, "Pass", "Remote Access", "Default", "Med")
        elif psr.startswith("Disabled"):
            _set_score("PowerShell Remoting", 0, "Pass", "Remote Access", "Disabled", "Med")
        else:
            _set_na("PowerShell Remoting")

    _safe_section("PowerShell Remoting", _score_psr)

    # --- RPC Print Spooler ---
    def _score_rpc():
        if not remote_ok:
            _set_na("RPC Print Spooler")
            return

        rpc = _as_str(remote.get("RPC Print Spooler", "Unknown"))
        if rpc.startswith("Enabled, Potentially Dangerous"):
            _set_score("RPC Print Spooler", -10, "Fail", "Remote Access", "Exposed", "Low")
        elif rpc.startswith(("Enabled, Low Risk", "Enabled, Moderate Risk")):
            _set_score("RPC Print Spooler", 0, "Pass", "Remote Access", "Hardened", "Low")
        elif rpc == "Disabled":
            _set_score("RPC Print Spooler", 0, "Pass", "Remote Access", "Disabled", "Low")
        else:
            _set_na("RPC Print Spooler")

    _safe_section("RPC Print Spooler", _score_rpc)

    # --- SMBv1 Protocol ---
    def _score_smb1():
        if not remote_ok:
            _set_na("SMBv1 Protocol")
            return

        smb1_raw = _as_str(remote.get("SMB1", "Unknown"))
        smb1 = " ".join(smb1_raw.split()[:3])
        if smb1 == "Enabled, High Risk":
            _set_score("SMBv1 Protocol", -25, "Fail", "Remote Access", "Exposed", "Hvy")
        elif smb1 == "Disabled":
            _set_score("SMBv1 Protocol", 0, "Pass", "Remote Access", "Disabled", "Hvy")
        else:
            _set_na("SMBv1 Protocol")

    _safe_section("SMBv1 Protocol", _score_smb1)

    # --- SMBv2 Protocol ---
    def _score_smb2():
        if not remote_ok:
            _set_na("SMBv2 Protocol")
            return

        smb2 = _as_str(remote.get("SMB2", "Unknown")).strip()
        if smb2.startswith("Enabled, Potentially Dangerous"):
            _set_score("SMBv2 Protocol", -15, "Fail", "Remote Access", "Exposed", "Hvy")
        elif smb2.startswith("Enabled, Low Risk"):
            _set_score("SMBv2 Protocol", 0, "Pass", "Remote Access", "Hardened", "Hvy")
        elif smb2.startswith("Enabled, Moderate Risk"):
            _set_score("SMBv2 Protocol", 0, "Pass", "Remote Access", "Default", "Hvy")
        elif smb2 == "Disabled":
            _set_score("SMBv2 Protocol", 0, "Pass", "Remote Access", "Disabled", "Hvy")
        else:
            _set_na("SMBv2 Protocol")

    _safe_section("SMBv2 Protocol", _score_smb2)

    # --- Network Shares ---
    def _score_network_shares():
        if "Detect_Shared_Folders" in failed_checks:
            _set_na("Network Shares")
            return

        shares_status = _as_str(SharedFolders().get_shared_folders_status()).strip()
        if shares_status == "Exposed":
            _set_score("Network Shares", -15, "Fail", "Remote Access", "Exposed", "Hvy")
        elif shares_status == "Hardened":
            _set_score("Network Shares", 0, "Pass", "Remote Access", "Hardened", "Hvy")
        elif shares_status == "Default":
            _set_score("Network Shares", 0, "Pass", "Remote Access", "Default", "Hvy")
        elif shares_status == "Disabled":
            _set_score("Network Shares", 0, "Pass", "Remote Access", "Disabled", "Hvy")
        else:
            _set_na("Network Shares")

    _safe_section("Network Shares", _score_network_shares)

    # --- FTP Service ---
    def _score_ftp():
        if not remote_ok:
            _set_na("FTP Service")
            return

        ftp = _as_str(remote.get("FTP Service", "Unknown"))
        if ftp.startswith("Running, Potentially Exposed"):
            _set_score("FTP Service", -10, "Fail", "Remote Access", "Exposed", "Med")
        elif ftp == "Running, No Active Listener":
            _set_score("FTP Service", 0, "Pass", "Remote Access", "Default", "Med")
        elif ftp.startswith(("Stopped", "Not Detected")):
            _set_score("FTP Service", 0, "Pass", "Remote Access", "Disabled", "Med")
        else:
            _set_na("FTP Service")

    _safe_section("FTP Service", _score_ftp)

    # --- DCOM Service ---
    def _score_dcom():
        if not remote_ok:
            _set_na("DCOM Service")
            return

        dcom = _as_str(remote.get("DCOM", "Unknown"))
        if dcom.startswith("Enabled, Potentially Dangerous"):
            _set_score("DCOM Service", -10, "Fail", "Remote Access", "Exposed", "Med")
        elif dcom.startswith(("Enabled, Low Risk", "Enabled, Hardened")):
            _set_score("DCOM Service", 0, "Pass", "Remote Access", "Hardened", "Med")
        elif dcom.startswith("Enabled, Moderate Risk"):
            _set_score("DCOM Service", 0, "Pass", "Remote Access", "Default", "Med")
        elif dcom == "Remote Disabled":
            _set_score("DCOM Service", 0, "Pass", "Remote Access", "Disabled", "Med")
        else:
            _set_na("DCOM Service")

    _safe_section("DCOM Service", _score_dcom)

    # --- WinRM Service ---
    def _score_winrm():
        if "Remote_Access_Settings" in failed_checks:
            _set_na("WinRM Service")
            return

        ra_inst = ra or RemoteAccessSettings()
        winrm_data = ensure_dict(ra_inst.audit_winrm())
        winrm = _as_str(winrm_data.get("verdict", "Unknown"))

        if winrm.startswith("Enabled, High Risk"):
            _set_score("WinRM Service", -10, "Fail", "Remote Access", "Exposed", "Med")
        elif winrm.startswith(("Enabled, Moderate Risk", "Enabled, Low Risk")):
            _set_score("WinRM Service", 0, "Pass", "Remote Access", "Default", "Med")
        elif winrm == "Disabled":
            _set_score("WinRM Service", 0, "Pass", "Remote Access", "Disabled", "Med")
        else:
            _set_na("WinRM Service")

    _safe_section("WinRM Service", _score_winrm)

    # --- Remote Desktop ---
    def _score_rdp():
        if not remote_ok:
            _set_na("Remote Desktop")
            return

        rdp = _as_str(remote.get("Remote Desktop", "Unknown"))
        if rdp.startswith("Enabled, Potentially Exposed"):
            _set_score("Remote Desktop", -10, "Fail", "Remote Access", "Exposed", "Med")
        elif rdp.startswith("Enabled, Low Risk"):
            _set_score("Remote Desktop", 0, "Pass", "Remote Access", "Default", "Med")
        elif rdp.startswith("Disabled"):
            _set_score("Remote Desktop", 0, "Pass", "Remote Access", "Disabled", "Med")
        else:
            _set_na("Remote Desktop")

    _safe_section("Remote Desktop", _score_rdp)

    # --- NTLM Policy ---
    def _score_ntlm():
        if "Domain_Settings" in failed_checks:
            _set_na("NTLM Configuration")
            return

        ntlm_verdict = _as_str(check_ntlm_policy())
        ntlm_parts = ntlm_verdict.split()
        ntlm_verdict_short = ntlm_parts[0].strip(",") if ntlm_parts else "Unknown"

        if ntlm_verdict_short in ("Critical", "Warning"):
            _set_score("NTLM Configuration", -20, "Fail", "Network Security", "Exposed", "Hvy")
        elif ntlm_verdict_short == "Moderate":
            _set_score("NTLM Configuration", 0, "Pass", "Network Security", "Moderate", "Hvy")
        elif ntlm_verdict_short == "Strong":
            _set_score("NTLM Configuration", 10, "Pass", "Network Security", "Strong", "Hvy")
        else:
            _set_na("NTLM Configuration")

    _safe_section("NTLM Configuration", _score_ntlm)

    # --- Proxy Configuration ---
    def _score_proxy():
        if "Proxy_Configuration" in failed_checks:
            _set_na("Proxy Configuration")
            return

        proxy_data = ensure_dict(SuspiciousProxy().check_suspicious_proxy())
        proxy_verdict = proxy_data.get("verdict", proxy_data.get("Verdict", "Unknown"))
        _score_interception_verdict("Proxy Configuration", proxy_verdict)

    _safe_section("Proxy Configuration", _score_proxy)

    # --- SSL Interception ---
    def _score_ssl():
        if "SSL/TLS_Interception" in failed_checks:
            _set_na("SSL/TLS Interception")
            return

        # Avoid re-running an uncached multi-host TLS probe on offline hosts if already evaluated as Unknown
        prior_ssl_text = _as_str(data.get("SSL/TLS_Interception", "")) if isinstance(data, dict) else ""
        if re.search(r"(?m)^Verdict:\s*\r?\n\s*Unknown\s*$", prior_ssl_text):
            _set_na("SSL/TLS Interception")
            return

        ssl_data = ensure_dict(SSLInspection().check_ssl_inspection(host="www.google.com", port=443))
        ssl_verdict = ssl_data.get("verdict", ssl_data.get("Verdict", "Unknown"))
        _score_interception_verdict("SSL/TLS Interception", ssl_verdict)

    _safe_section("SSL/TLS Interception", _score_ssl)

    # --- Suspicious Activity ---
    def _score_suspicious_activity():
        if "Scan_Suspicious_Activity" in failed_checks:
            _set_na("Suspicious Activity")
            return

        sus_proc = SuspiciousProcesses().show_suspicious_processes()

        if (isinstance(sus_proc, list) and len(sus_proc) > 0) or (
            isinstance(sus_proc, str) and sus_proc not in ("", "No suspicious activity detected")
        ):
            _set_score("Suspicious Activity", -15, "Fail", "Network Security", "Detected", "Med")
        elif sus_proc == "No suspicious activity detected":
            _set_score("Suspicious Activity", 0, "Pass", "Network Security", "NoDetect", "Med")
        else:
            _set_na("Suspicious Activity")

    _safe_section("Suspicious Activity", _score_suspicious_activity)

    # Ensure score stays between 0 and 100
    score = max(0, min(score, 100))
    return score, result, breakdown, config, gravity, severity

_LOGFMT_TS_PREFIX_RE = re.compile(r"^\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\]\s*")
_LOGFMT_SYMBOL_PREFIX_RE = re.compile(r"^(?:\[\+\]|\[=\]|\[-\]|\[!\]|⚠️|⚠|❌|✔|✓|->)\s*")
_LOGFMT_UNSAFE_VAL_RE = re.compile(r'[\s"=\\]')


def _is_process_admin() -> bool:
    """Return True if the current Windows process is elevated (System32-pinned shell32)."""
    if sys.platform != "win32":
        return False
    try:
        sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        shell32 = ctypes.WinDLL(os.path.join(sys32, "shell32.dll"))
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def _logfmt_timestamp() -> str:
    """Return local ISO-8601 timestamp with UTC offset, e.g. 2026-12-24T00:27:14+02:00."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _logfmt_escape(value) -> str:
    """Format a single value safely for Option 4 logfmt (single-line, injection-safe)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    raw = str(value)
    # Strip control/newline characters so untrusted data cannot forge extra log lines
    clean = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", raw).strip()
    if not clean or _LOGFMT_UNSAFE_VAL_RE.search(clean):
        escaped = clean.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return clean


def _format_logfmt(level: str, mod: str, msg: str, **fields) -> str:
    """Build a single Option 4 structured logfmt line (ts=... level=... mod=... msg=... k=v)."""
    lvl = str(level or "INFO").strip().upper()
    if lvl not in ("OK", "INFO", "WARN", "ERROR"):
        lvl = "INFO"
    module = re.sub(r"[^a-z0-9_-]+", "", str(mod or "core").strip().lower()) or "core"
    lvl_pad = " " * max(0, 5 - len(lvl))
    mod_pad = " " * max(0, 6 - len(module))
    parts = [
        f"ts={_logfmt_timestamp()}",
        f"level={lvl}{lvl_pad}",
        f"mod={module}{mod_pad}",
        f"msg={_logfmt_escape(msg)}",
    ]
    for k, v in fields.items():
        if v is None:
            continue
        key_clean = re.sub(r"[^a-zA-Z0-9_.-]+", "_", str(k).strip())
        if not key_clean:
            continue
        parts.append(f"{key_clean}={_logfmt_escape(v)}")
    return " ".join(parts)


def _classify_raw_log_line(raw_line: str, is_stderr: bool = False):
    """Classify a legacy print/stderr line into (level, mod, clean_msg) for Option 4 logfmt."""
    text = _LOGFMT_TS_PREFIX_RE.sub("", str(raw_line or "").strip()).strip()
    lower = text.lower()

    if is_stderr or any(tok in lower for tok in ("❌", "traceback", "exception", "failed", "error:")):
        level = "ERROR"
    elif any(tok in lower for tok in ("⚠️", "⚠", "timeout", "timed out", "unreachable", "could not", "invalid", "access denied", "restricted")):
        level = "WARN"
    elif (
        text.startswith(("[+]", "[=]", "✔", "✓"))
        or any(tok in lower for tok in ("up to date", "completed", "established", "retrieved successfully", "saved successfully"))
    ):
        level = "OK"
    else:
        level = "INFO"

    if "oui" in lower:
        mod = "oui"
    elif "update" in lower or "version:" in lower or "latest available version" in lower:
        mod = "update"
    elif any(tok in lower for tok in ("audit", "single run", "summary report", "report")):
        mod = "audit"
    elif any(tok in lower for tok in ("connection", "port=", "speed", "nat", "lan", "wi-fi", "wifi", "traffic", "ping", "filescan")):
        mod = "net"
    else:
        mod = "core"

    clean_msg = _LOGFMT_SYMBOL_PREFIX_RE.sub("", text).strip() or text
    return level, mod, clean_msg


class _KernelPulseSampler:
    """Native Windows hardware telemetry sampler matching Task Manager Performance tab accuracy.

    Tier chain per metric:
      - CPU:    pdh.dll (% Processor Utility, locale-safe English counter) -> kernel32.GetSystemTimes -> psutil
      - Memory: kernel32.GlobalMemoryStatusEx (- pdh.dll Modified Page List Bytes for Task Manager In-Use parity) -> psutil
      - Disk:   kernel32.GetDiskFreeSpaceExW (storage capacity) -> psutil
    """

    _PDH_FMT_DOUBLE = 0x00000200
    _PDH_VALID_STATUSES = (0x00000000, 0x00000001)  # PDH_CSTATUS_VALID_DATA / PDH_CSTATUS_NEW_DATA
    _PDH_CPU_COUNTER_PATH = r"\Processor Information(_Total)\% Processor Utility"
    _PDH_MEM_MOD_COUNTER_PATH = r"\Memory\Modified Page List Bytes"

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    class _PDH_FMT_COUNTERVALUE(ctypes.Structure):
        class _U(ctypes.Union):
            _fields_ = [
                ("longValue", ctypes.c_long),
                ("doubleValue", ctypes.c_double),
                ("largeValue", ctypes.c_longlong),
            ]

        _anonymous_ = ("u",)
        _fields_ = [("CStatus", wintypes.DWORD), ("u", _U)]

    def __init__(self):
        self._k32 = None
        self._pdh = None
        self._pdh_query = None
        self._pdh_cpu_counter = None
        self._pdh_mem_mod_counter = None
        self._pdh_failures = 0
        self._last_modified_bytes = 0
        self._prev_sys_times = None
        self._closed = False

        if sys.platform == "win32":
            self._init_kernel32()
            self._init_pdh()
            self._prime_sys_times()

    def _init_kernel32(self):
        try:
            sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            k32_path = os.path.join(sys32, "kernel32.dll")
            if not os.path.isfile(k32_path):
                return
            k32 = ctypes.WinDLL(k32_path, use_last_error=True)
            ft_p = ctypes.POINTER(self._FILETIME)
            k32.GetSystemTimes.argtypes = [ft_p, ft_p, ft_p]
            k32.GetSystemTimes.restype = wintypes.BOOL
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(self._MEMORYSTATUSEX)]
            k32.GlobalMemoryStatusEx.restype = wintypes.BOOL
            u64_p = ctypes.POINTER(ctypes.c_uint64)
            k32.GetDiskFreeSpaceExW.argtypes = [wintypes.LPCWSTR, u64_p, u64_p, u64_p]
            k32.GetDiskFreeSpaceExW.restype = wintypes.BOOL
            self._k32 = k32
        except Exception:
            self._k32 = None

    def _init_pdh(self):
        try:
            sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            pdh_path = os.path.join(sys32, "pdh.dll")
            if not os.path.isfile(pdh_path):
                return
            pdh = ctypes.WinDLL(pdh_path, use_last_error=True)
            pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(wintypes.HANDLE)]
            pdh.PdhOpenQueryW.restype = wintypes.LONG
            pdh.PdhAddEnglishCounterW.argtypes = [
                wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(wintypes.HANDLE)
            ]
            pdh.PdhAddEnglishCounterW.restype = wintypes.LONG
            pdh.PdhCollectQueryData.argtypes = [wintypes.HANDLE]
            pdh.PdhCollectQueryData.restype = wintypes.LONG
            pdh.PdhGetFormattedCounterValue.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(self._PDH_FMT_COUNTERVALUE),
            ]
            pdh.PdhGetFormattedCounterValue.restype = wintypes.LONG
            pdh.PdhCloseQuery.argtypes = [wintypes.HANDLE]
            pdh.PdhCloseQuery.restype = wintypes.LONG

            hq = wintypes.HANDLE()
            hc_cpu = wintypes.HANDLE()
            if pdh.PdhOpenQueryW(None, None, ctypes.byref(hq)) != 0:
                return
            if pdh.PdhAddEnglishCounterW(hq, self._PDH_CPU_COUNTER_PATH, None, ctypes.byref(hc_cpu)) != 0:
                pdh.PdhCloseQuery(hq)
                return

            # Optional: Modified Page List Bytes for Task Manager Memory "In use" parity
            hc_mod = wintypes.HANDLE()
            if pdh.PdhAddEnglishCounterW(hq, self._PDH_MEM_MOD_COUNTER_PATH, None, ctypes.byref(hc_mod)) != 0:
                hc_mod = None

            # Collect initial baseline sample so the next read can compute a delta
            if pdh.PdhCollectQueryData(hq) != 0:
                pdh.PdhCloseQuery(hq)
                return
            self._pdh = pdh
            self._pdh_query = hq
            self._pdh_cpu_counter = hc_cpu
            self._pdh_mem_mod_counter = hc_mod
        except Exception:
            self._close_pdh()

    def _close_pdh(self):
        hq = self._pdh_query
        pdh = self._pdh
        self._pdh_query = None
        self._pdh_cpu_counter = None
        self._pdh_mem_mod_counter = None
        self._last_modified_bytes = 0
        if hq and pdh is not None:
            try:
                pdh.PdhCloseQuery(hq)
            except Exception:
                pass

    def close(self):
        """Release native PDH query handle cleanly (idempotent)."""
        if self._closed:
            return
        self._closed = True
        self._close_pdh()

    @staticmethod
    def _ft_to_int(ft) -> int:
        return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)

    def _read_sys_times(self):
        if self._k32 is None:
            return None
        idle, kernel, user = self._FILETIME(), self._FILETIME(), self._FILETIME()
        if not self._k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        return (self._ft_to_int(idle), self._ft_to_int(kernel), self._ft_to_int(user))

    def _prime_sys_times(self):
        try:
            self._prev_sys_times = self._read_sys_times()
        except Exception:
            self._prev_sys_times = None

    def _read_pdh_double(self, counter_handle):
        val = self._PDH_FMT_COUNTERVALUE()
        rc = self._pdh.PdhGetFormattedCounterValue(
            counter_handle, self._PDH_FMT_DOUBLE, None, ctypes.byref(val)
        )
        if rc != 0 or val.CStatus not in self._PDH_VALID_STATUSES:
            return None
        num = float(val.doubleValue)
        if num != num or num == float("inf") or num == float("-inf"):
            return None
        return num

    def _sample_cpu_pdh(self):
        if self._closed or self._pdh is None or not self._pdh_query or not self._pdh_cpu_counter:
            return None
        try:
            if self._pdh.PdhCollectQueryData(self._pdh_query) != 0:
                raise OSError("PdhCollectQueryData failed")

            # Capture Modified Page List Bytes from the same atomic PDH collection
            if self._pdh_mem_mod_counter:
                mod_val = self._read_pdh_double(self._pdh_mem_mod_counter)
                if mod_val is not None and mod_val >= 0.0:
                    self._last_modified_bytes = int(mod_val)

            pct = self._read_pdh_double(self._pdh_cpu_counter)
            if pct is None:
                raise OSError("PDH CPU counter invalid")
            self._pdh_failures = 0
            # Match Windows Task Manager clamping under Turbo Boost (>100% raw utility)
            return max(0.0, min(100.0, pct))
        except Exception:
            self._pdh_failures += 1
            if self._pdh_failures >= 3:
                self._close_pdh()
            return None

    def _sample_cpu_kernel(self):
        try:
            curr = self._read_sys_times()
            if curr is None:
                return None
            prev = self._prev_sys_times
            self._prev_sys_times = curr
            if prev is None:
                return None
            d_idle = curr[0] - prev[0]
            d_kernel = curr[1] - prev[1]
            d_user = curr[2] - prev[2]
            # On Windows, KernelTime includes IdleTime
            total = d_kernel + d_user
            if total <= 0:
                return None
            busy = total - d_idle
            return max(0.0, min(100.0, 100.0 * busy / total))
        except Exception:
            return None

    def sample_cpu(self) -> float:
        # Keep kernel32 baseline fresh every tick so fallback is instantaneous if PDH drops out
        kernel_pct = self._sample_cpu_kernel()
        pdh_pct = self._sample_cpu_pdh()
        if pdh_pct is not None:
            return pdh_pct
        if kernel_pct is not None:
            return kernel_pct
        try:
            return max(0.0, min(100.0, float(psutil.cpu_percent(interval=None))))
        except Exception:
            return 0.0

    def sample_memory(self):
        """Return (mem_pct, used_gb, total_gb) matching Task Manager 'In use' (Total - Avail - Modified)."""
        if self._k32 is not None:
            try:
                ms = self._MEMORYSTATUSEX()
                ms.dwLength = ctypes.sizeof(ms)
                if self._k32.GlobalMemoryStatusEx(ctypes.byref(ms)) and ms.ullTotalPhys > 0:
                    total = int(ms.ullTotalPhys)
                    avail = min(total, int(ms.ullAvailPhys))
                    raw_used = total - avail
                    mod_bytes = min(raw_used, max(0, int(self._last_modified_bytes)))
                    used = raw_used - mod_bytes
                    pct = max(0.0, min(100.0, 100.0 * used / total))
                    return pct, used / (1024 ** 3), total / (1024 ** 3)
            except Exception:
                pass
        try:
            vm = psutil.virtual_memory()
            return float(vm.percent), vm.used / (1024 ** 3), vm.total / (1024 ** 3)
        except Exception:
            return 0.0, None, None

    def sample_disk(self, drive_root: str):
        """Return (disk_pct, used_gb, total_gb) for storage capacity or (0.0, None, None) on failure."""
        if self._k32 is not None:
            try:
                avail = ctypes.c_uint64(0)
                total = ctypes.c_uint64(0)
                free = ctypes.c_uint64(0)
                if self._k32.GetDiskFreeSpaceExW(
                    drive_root, ctypes.byref(avail), ctypes.byref(total), ctypes.byref(free)
                ) and total.value > 0:
                    tot = int(total.value)
                    fre = min(tot, int(free.value))
                    used = tot - fre
                    pct = max(0.0, min(100.0, 100.0 * used / tot))
                    return pct, used / (1024 ** 3), tot / (1024 ** 3)
            except Exception:
                pass
        try:
            du = psutil.disk_usage(drive_root)
            return float(du.percent), du.used / (1024 ** 3), du.total / (1024 ** 3)
        except Exception:
            return 0.0, None, None


# ===== CLASS GUI =====
# --- Single-window with tree-per-function ---
class OpSecGUI(tk.Tk):
    def __init__(self):
        super().__init__()

        # Prime native Windows Kernel Pulse early so first Welcome paint has a real CPU delta
        self._kernel_pulse = _KernelPulseSampler()

        # --- Load oui.csv database to cache ---
        initialize_oui_database()
        
        self.net_status = NetStatus()
        self.speedtest = SpeedTest(self)
        self._tool_procs = {}

        # Hide the ghost window
        self.withdraw()
        
        secuditor_modules.set_scan_mode(run_all=False, single=False)
        
        # --- App configuration (data/configuration.json with safe fallbacks) ---
        self.APP_NAME = get_config_value("app", "name", "Secuditor Lite")
        self.CURRENT_VERSION = get_config_value("app", "version")
        self.APP_COPYRIGHT = get_config_value(
            "app", "copyright", "Copyright © 2026 Menahem Levinski. All rights reserved."
        )
        self.WEBSITE_URL = _get_safe_config_url("links", "website_url", _DEFAULT_WEBSITE_URL)
        self.WEBSITE_DISPLAY = get_config_value("links", "website_display", "www.secuditor.com")
        raw_email = get_config_value("links", "contact_email", _DEFAULT_CONTACT_EMAIL)
        self.CONTACT_EMAIL = raw_email if _EMAIL_RE.fullmatch(str(raw_email)) else _DEFAULT_CONTACT_EMAIL
        self.PRIVACY_URL = _get_safe_config_url("links", "privacy_policy_url", _DEFAULT_PRIVACY_URL)
        self.LICENSE_URL = _get_safe_config_url("links", "license_url", _DEFAULT_LICENSE_URL)
        self.VERSION_URL = _get_safe_config_url("updates", "version_url", _DEFAULT_VERSION_URL)
        self.download_url = self.WEBSITE_URL

        self._idle_log_file = self.start_idle_logging()

        # --- Shared state ---
        self.FQDN = socket.getfqdn()

        # Initialized optimistically; refreshed asynchronously via _start_startup_network_checks()
        self.latest_version = self.CURRENT_VERSION
        self.version_check = False

        # --- Load icon safely ---
        try:
            ico_path = resource_path("icon.ico")
            if os.path.exists(ico_path):
                self.iconbitmap(default=ico_path)
                self.iconbitmap(ico_path)
            else:
                icon_path = resource_path("secuditor_icon.png")
                if os.path.exists(icon_path):
                    icon = tk.PhotoImage(file=icon_path)
                    self._icon_photo = icon
                    self.iconphoto(False, icon)
                else:
                    # Fallback to system info icon
                    user32, _ = _get_win32_ui_dlls()
                    WM_SETICON = 0x80
                    ICON_BIG = 1
                    ICON_SMALL = 0
                    IDI_INFORMATION = 32516
                    raw_hwnd = int(self.winfo_id())
                    hwnd = user32.GetParent(wintypes.HWND(raw_hwnd)) or raw_hwnd
                    hicon = user32.LoadIconW(None, ctypes.c_void_p(IDI_INFORMATION))
                    if hicon:
                        hicon_lp = ctypes.c_ssize_t(hicon).value
                        user32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_BIG, hicon_lp)
                        user32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_SMALL, hicon_lp)
        except Exception as e:
            print(f"⚠️ Could not load icon: {e}")

        # --- ASCII art / welcome text ---
        self.SECUDITOR_LINES = [
            """
░█▀▀░█▀▀░█▀▀░█░█░█▀▄░▀█▀░▀█▀░█▀█░█▀▄░░░█░░░▀█▀░▀█▀░█▀▀
░▀▀█░█▀▀░█░░░█░█░█░█░░█░░░█░░█░█░█▀▄░░░█░░░░█░░░█░░█▀▀
░▀▀▀░▀▀▀░▀▀▀░▀▀▀░▀▀░░▀▀▀░░▀░░▀▀▀░▀░▀░░░▀▀▀░▀▀▀░░▀░░▀▀▀
            """
        ]

        self.WELCOME_UPDATED = [
            "",
            "",
            f" {self.APP_NAME} is Up to Date ✔️",
            "",
            "",
        ]

        self.WELCOME_OUTDATED = [
            "",
            "",
            f" {self.APP_NAME} is Outdated ⚠",
            f" Download the Latest Version Here: {self.download_url}",
            "",
            "",
        ]

        self._host_pulse_job = None
        self._welcome_probe_job = None
        self._welcome_probe_busy = False
        self._welcome_pwd_last_ts = None
        self._endpoint_status_lines = ["Checking endpoint status..."]
        self._welcome_pwd_lines = ["  Checking password policy..."]
        try:
            psutil.cpu_percent(interval=None)
        except Exception:
            pass
        
        # --- window setup ---
        set_window_icon(self)
        self.title(self.APP_NAME)
        self.geometry("1024x768")
        self.minsize(900, 600)
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self._on_main_close)

        # --- Center the window on the screen ---
        self.update_idletasks()  # ensures winfo_width and height are accurate
        window_width = 1024
        window_height = 768
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        x = (screen_width // 2) - (window_width // 2)
        y = (screen_height // 2) - (window_height // 2)
        self.geometry(f"{window_width}x{window_height}+{x}+{y}")

        self._theme_mode = _get_default_theme_mode()
        set_theme_mode(self._theme_mode)
        self.configure(bg=self._palette()["bg_chrome"])

        # --- shared state ---
        self.data_cache = {}
        self.single_node_cache = {}
        self._current_single_stop = None
        self._current_single_run_id = 0
        self._active_single_key = None
        self._single_timeout_job = None
                
        # --- build GUI ---
        self._build_toolbar()
        self._build_status_bar()
        self._build_layout()
        self._load_tree_icons()
        self._populate_tree()
        self._bind_tree_context_menu()
        self._bind_keyboard_navigation()

        # --- Select hostname node and render welcome screen before showing window ---
        hostname_item = None
        for item in self.tree.get_children(''):
            if self.tree.item(item, "text") == self.hostname:
                hostname_item = item
                break

        if hostname_item is not None:
            self.tree.selection_set(hostname_item)  # select the node
            self.tree.focus(hostname_item)          # focus the node
            self._on_tree_single_click()
        else:
            self._render_welcome_banner(include_live_pulse=True)

        # Start live AV/FW & Password Policy probe after welcome banner & host_pulse tag exist
        self._start_welcome_probe()

        # --- startup tasks ---
        #self.after(100, self.ask_run_full_audit)

        # Show window only after setup is complete
        _apply_dark_titlebar(self, dark=(self._theme_mode == "dark"))
        self.deiconify()
        if hostname_item is not None:
            self.after_idle(self.tree.focus_set)

        # Non-blocking startup reachability & version check (0s offline startup delay)
        self._start_startup_network_checks()

    def _start_startup_network_checks(self):
        """Run startup website reachability and version check off the UI thread."""
        target_server = self.WEBSITE_URL

        def _worker():
            try:
                server_conn = check_transmission_port(target_server)
                if server_conn["reachable"]:
                    print(
                        f'Connection established with {server_conn["host"]} (port={server_conn["port"]})'
                    )
                else:
                    print(
                        f'Connection failed with {server_conn["host"]} (port={server_conn["port"]}): {server_conn["error"]}'
                    )
            except Exception:
                pass

            try:
                ok, latest_ver, dl_url, _ = self._fetch_latest_version_detail()
            except Exception:
                return

            if not ok:
                return

            def _apply_on_ui():
                try:
                    if not self.winfo_exists():
                        return
                except tk.TclError:
                    return
                self.latest_version = latest_ver
                self.download_url = dl_url
                self.version_check = _is_newer_version(latest_ver, self.CURRENT_VERSION)
                self.WELCOME_OUTDATED = [
                    "",
                    f" {self.APP_NAME} is Outdated ⚠",
                    f" Download the Latest Version Here: {self.download_url}",
                    "",
                    "",
                ]
                # Refresh welcome banner only if an update was found, welcome view is still shown,
                # and no full audit is actively displaying inline progress.
                if self.version_check and not getattr(secuditor_modules, "run_all_clicked", False):
                    try:
                        if bool(self.report_output.tag_ranges("host_pulse")):
                            self._render_welcome_banner(include_live_pulse=True)
                    except Exception:
                        pass

            try:
                self.after(0, _apply_on_ui)
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=_worker, daemon=True, name="Startup-NetCheck").start()

    def _palette(self):
        return THEMES[getattr(self, "_theme_mode", "light")]
    
    def show_network_status(self):
        self.net_status.show_network_status(self)

    def show_download_speed(self):
        self.speedtest.show_download_speed()

    _ALLOWED_STANDALONE_TOOLS = ("trafficflow", "ping", "lanscanner", "wifiaudit", "filecheck")

    @staticmethod
    def _get_private_user32():
        """Return a private System32-pinned user32 WinDLL without mutating global ctypes.windll."""
        sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        return ctypes.WinDLL(os.path.join(sys32, "user32.dll"))

    @classmethod
    def _find_visible_hwnds_for_pid(cls, pid):
        """Return visible top-level Win32 HWNDs belonging to a given PID."""
        hwnds = []
        if sys.platform != "win32" or not pid:
            return hwnds
        try:
            user32 = cls._get_private_user32()
            WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
            user32.EnumWindows.restype = wintypes.BOOL
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            user32.GetWindowThreadProcessId.restype = wintypes.DWORD
            user32.IsWindowVisible.argtypes = [wintypes.HWND]
            user32.IsWindowVisible.restype = wintypes.BOOL
            user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
            user32.GetWindow.restype = wintypes.HWND
            GW_OWNER = 4

            def _cb(hwnd, _lparam):
                if not user32.IsWindowVisible(hwnd):
                    return True
                if user32.GetWindow(hwnd, GW_OWNER):
                    return True
                win_pid = wintypes.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
                if int(win_pid.value) == int(pid):
                    hwnds.append(hwnd)
                return True

            user32.EnumWindows(WNDENUMPROC(_cb), 0)
        except Exception:
            pass
        return hwnds

    @classmethod
    def _focus_process_window(cls, pid):
        """Restore and focus the first visible top-level window for pid."""
        hwnds = cls._find_visible_hwnds_for_pid(pid)
        if not hwnds:
            return False
        try:
            user32 = cls._get_private_user32()
            user32.IsIconic.argtypes = [wintypes.HWND]
            user32.IsIconic.restype = wintypes.BOOL
            user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
            user32.ShowWindow.restype = wintypes.BOOL
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]
            user32.SetForegroundWindow.restype = wintypes.BOOL
            SW_RESTORE = 9
            hwnd = hwnds[0]
            if user32.IsIconic(hwnd):
                user32.ShowWindow(hwnd, SW_RESTORE)
            user32.SetForegroundWindow(hwnd)
            return True
        except Exception:
            return False

    @classmethod
    def _request_graceful_close_process(cls, proc):
        """Send WM_CLOSE to a running tool process so it shuts down cleanly without leaving temp files."""
        if proc is None or proc.poll() is not None:
            return
        try:
            hwnds = cls._find_visible_hwnds_for_pid(proc.pid)
            if not hwnds:
                return
            user32 = cls._get_private_user32()
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.PostMessageW.restype = wintypes.BOOL
            WM_CLOSE = 0x0010
            for hwnd in hwnds:
                user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        except Exception:
            pass

    def _launch_tool_process(self, tool_name):
        """Spawn TrafficFlow or LanScanner in a separate OS process (single-instance per tool)."""
        if tool_name not in self._ALLOWED_STANDALONE_TOOLS:
            return

        existing = self._tool_procs.get(tool_name)
        if existing is not None:
            if existing.poll() is None:
                self._focus_process_window(existing.pid)
                return
            # Close exited child's stdin pipe handle before replacing
            try:
                if existing.stdin is not None and not existing.stdin.closed:
                    existing.stdin.close()
            except Exception:
                pass
            self._tool_procs.pop(tool_name, None)

        try:
            self.update_idletasks()
            target_w = self.winfo_width() or 1024
            target_h = 500
            target_x = self.winfo_x()
            if hasattr(self, "report_output") and self.report_output.winfo_exists():
                target_y = self.report_output.winfo_rooty() - 4
            else:
                target_y = self.winfo_y() + (self.winfo_height() - target_h) // 2
            parent_geom = f"{target_w}x{target_h}+{target_x}+{target_y}"
        except tk.TclError:
            parent_geom = ""

        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "--tool", tool_name]
        else:
            cmd = [sys.executable, os.path.abspath(__file__), "--tool", tool_name]

        if parent_geom:
            cmd.extend(["--parent-geom", parent_geom])
        cmd.extend(["--theme", getattr(self, "_theme_mode", "light")])
        if "--debug" in sys.argv:
            cmd.append("--debug")

        popen_kwargs = {"shell": False, "close_fds": True, "stdin": subprocess.PIPE}
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
            self._tool_procs[tool_name] = proc
        except Exception as e:
            logging.error("[Tool Launch] Failed to start %s: %s", tool_name, e)
            messagebox.showerror(
                "Launch Error",
                f"Failed to launch {tool_name}: {e}",
                parent=self,
            )

    def _notify_tool_procs_theme(self, mode):
        """Push live theme updates to any open detached TrafficFlow / LanScanner windows."""
        payload = f"THEME:{mode}\n".encode("ascii")
        for tool_name, proc in list(getattr(self, "_tool_procs", {}).items()):
            if proc is None or proc.poll() is not None:
                self._tool_procs.pop(tool_name, None)
                if proc is not None and proc.stdin is not None:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass
                continue
            if proc.stdin is not None:
                try:
                    proc.stdin.write(payload)
                    proc.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass

    def _on_main_close(self):
        """Gracefully close open standalone tool processes and shut down the main window."""
        try:
            self._stop_host_pulse()
        except Exception:
            pass
        try:
            self.stop_current_run()
        except Exception:
            pass
        for proc in list(getattr(self, "_tool_procs", {}).values()):
            self._request_graceful_close_process(proc)
            if proc is not None and proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
        try:
            self.destroy()
        except tk.TclError:
            pass

    def show_lanscan_run(self):
        print("LAN Discovery function clicked")
        self._launch_tool_process("lanscanner")

    def show_wifi_audit_run(self):
        print("Wi-Fi Audit function clicked")
        self._launch_tool_process("wifiaudit")

    def show_traflow_run(self):
        print("Traffic Flow function clicked")
        self._launch_tool_process("trafficflow")

    def show_ping_run(self):
        print("Ping function clicked")
        self._launch_tool_process("ping")

    def show_filecheck_run(self):
        print("Filescan function clicked")
        self._launch_tool_process("filecheck")
                
    def _fetch_latest_version_detail(self):
        """Fetch latest version metadata from VERSION_URL. Returns (ok, latest_version, download_url, error_kind)."""
        try:
            sep = "&" if "?" in self.VERSION_URL else "?"
            url = f"{self.VERSION_URL}{sep}t={int(time.time())}"
            headers = {"User-Agent": secuditor_loader.get_client_user_agent()}
            with secuditor_loader._new_hybrid_session() as session:
                raw_body = secuditor_loader._safe_get_validated(
                    session,
                    url,
                    _is_safe_download_url,
                    headers=headers,
                    timeout=3,
                    max_bytes=256 * 1024,
                )
                data = json.loads(raw_body.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Update payload is not a JSON object")
            product_data = data.get("secuditor_lite", {})
            if not isinstance(product_data, dict):
                product_data = {}

            dl_url = self.download_url
            candidate_url = product_data.get("download_url")
            if _is_safe_download_url(candidate_url):
                dl_url = candidate_url.strip()

            raw_latest = product_data.get("latest_version")
            if isinstance(raw_latest, str) and raw_latest.strip():
                latest_version = raw_latest.strip()
            else:
                latest_version = self.CURRENT_VERSION

            print(
                f"Current version: {self.CURRENT_VERSION}\n"
                f"Latest available version: {latest_version}"
            )
            return True, latest_version, dl_url, None

        except ValueError as e:
            print(
                f"Current version: {self.CURRENT_VERSION}\n"
                f"⚠️ Invalid update server response: {e}"
            )
            return False, self.CURRENT_VERSION, self.download_url, "invalid_response"
        except Exception as e:
            print(
                f"Current version: {self.CURRENT_VERSION}\n"
                f"⚠️ Could not fetch latest available version: {e}"
            )
            return False, self.CURRENT_VERSION, self.download_url, "network_error"

    def _set_toolbar_locked(self, locked: bool):
        """Soft-lock toolbar buttons using dimmed RGBA icons (avoids Tk's bright gray stipple box)."""
        self._toolbar_locked = bool(locked)
        p = self._palette()
        is_dark = self._theme_mode == "dark"
        icons = (
            self._toolbar_disabled_icons_by_mode[self._theme_mode]
            if self._toolbar_locked
            else self._toolbar_icons_by_mode[self._theme_mode]
        )
        active_bg = p["bg_chrome"] if self._toolbar_locked else p["bg_hover"]
        lbl_fg = ("#5A6577" if is_dark else "#888888") if self._toolbar_locked else p["fg_primary"]

        for btn, icon_key in getattr(self, "_toolbar_buttons", ()):
            btn.configure(
                image=icons[icon_key],
                bg=p["bg_chrome"],
                activebackground=active_bg,
                takefocus=0 if self._toolbar_locked else 1,
            )
        for lbl in getattr(self, "_toolbar_labels", ()):
            lbl.configure(bg=p["bg_chrome"], fg=lbl_fg)

        if hasattr(self, "menu_button") and hasattr(self, "menu_popup"):
            self.menu_button.configure(menu="" if self._toolbar_locked else self.menu_popup)

    def lock_main_widgets(self):
        """Disable interactive widgets only, leave window frame functional."""
        # --- Toolbar buttons (dimmed transparent icons, no Tk gray stipple overlay) ---
        self._set_toolbar_locked(True)

        for w in [
            getattr(self, "report_search_entry", None),
            getattr(self, "report_search_prev_btn", None),
            getattr(self, "report_search_next_btn", None),
            getattr(self, "report_search_clear_btn", None),
        ]:
            if w is not None:
                w.config(state="disabled")

        # --- Treeview nodes: fully lock selection and expand/collapse ---
        self._tree_bindings = {}
        for sequence in ["<ButtonRelease-1>", "<Double-1>", "<Return>", "<Up>", "<Down>"]:
            self._tree_bindings[sequence] = self.tree.bind(sequence)
            self.tree.unbind(sequence)

        # Intercept all clicks and navigation keys to prevent expansion/collapse/navigation
        self._tree_click_id = self.tree.bind("<Button-1>", lambda e: "break")
        self._tree_rightclick_id = self.tree.bind("<Button-3>", lambda e: "break")
        self._tree_ctrlclick_id = self.tree.bind("<Control-Button-1>", lambda e: "break")
        self._tree_up_id = self.tree.bind("<Up>", lambda e: "break")
        self._tree_down_id = self.tree.bind("<Down>", lambda e: "break")

        # Clear blue selection highlight & focus from the left tree while audit runs
        sel = self.tree.selection()
        if sel:
            self.tree.selection_remove(*sel)
        self.tree.focus("")

        # Gray out tree items to indicate locked state and collapse all
        p = self._palette()
        self.tree.tag_configure("locked", background=p["bg_locked"], foreground=p["fg_muted"])
        for iid in self.tree.get_children():
            self.tree.item(iid, tags=("locked",))
            self.tree.item(iid, open=False)
            for child in self.tree.get_children(iid):
                self.tree.item(child, open=False)

        # --- Block Report and Console/Logs areas ---
        self.report_output.config(state="disabled")
        self._report_leftclick_id = self.report_output.bind("<Button-1>", lambda e: "break")
        self._report_rightclick_id = self.report_output.bind("<Button-3>", lambda e: "break")

        self.console_output.config(state="disabled")
        self._console_leftclick_id = self.console_output.bind("<Button-1>", lambda e: "break")
        self._console_rightclick_id = self.console_output.bind("<Button-3>", lambda e: "break")

        # --- Reset Report area to welcome text with live Host Pulse (probes paused during audit) ---
        self._render_welcome_banner(include_live_pulse=True)

    def unlock_main_widgets(self):
        """Re-enable previously disabled widgets."""
        # Toolbar buttons
        self._set_toolbar_locked(False)

        for w in [
            getattr(self, "report_search_entry", None),
            getattr(self, "report_search_prev_btn", None),
            getattr(self, "report_search_next_btn", None),
            getattr(self, "report_search_clear_btn", None),
        ]:
            if w is not None:
                w.config(state="normal")

        # --- Restore Treeview bindings ---
        if hasattr(self, "_tree_bindings"):
            for sequence, callback in self._tree_bindings.items():
                if callback:
                    self.tree.bind(sequence, callback)
            del self._tree_bindings

        # Remove Treeview click and key interception
        if hasattr(self, "_tree_click_id"):
            self.tree.unbind("<Button-1>", self._tree_click_id)
            del self._tree_click_id
        if hasattr(self, "_tree_up_id"):
            self.tree.unbind("<Up>", self._tree_up_id)
            del self._tree_up_id
        if hasattr(self, "_tree_down_id"):
            self.tree.unbind("<Down>", self._tree_down_id)
            del self._tree_down_id
        if hasattr(self, "_tree_ctrlclick_id"):
            self.tree.unbind("<Control-Button-1>", self._tree_ctrlclick_id)
            del self._tree_ctrlclick_id
        if hasattr(self, "_tree_rightclick_id"):
            self.tree.unbind("<Button-3>", self._tree_rightclick_id)
            del self._tree_rightclick_id
            # Restore Treeview right-click context menu
            self._bind_tree_context_menu()

        # Restore Treeview keyboard navigation
        self._bind_keyboard_navigation()

        # Remove gray-out from tree
        for iid in self.tree.get_children():
            self.tree.item(iid, tags=())

        # --- Unblock Report and Console/Logs areas (keep read-only state="disabled") ---
        self.report_output.config(state="disabled")
        if hasattr(self, "_report_leftclick_id"):
            self.report_output.unbind("<Button-1>", self._report_leftclick_id)
            del self._report_leftclick_id
        if hasattr(self, "_report_rightclick_id"):
            self.report_output.unbind("<Button-3>", self._report_rightclick_id)
            del self._report_rightclick_id

        def _popup_report_menu(e):
            try:
                self.report_menu.tk_popup(e.x_root, e.y_root)
            finally:
                self.report_menu.grab_release()

        self.report_output.bind("<Button-3>", _popup_report_menu)
        self.report_output.bind("<Control-Button-1>", _popup_report_menu)

        self.console_output.config(state="disabled")
        if hasattr(self, "_console_leftclick_id"):
            self.console_output.unbind("<Button-1>", self._console_leftclick_id)
            del self._console_leftclick_id
        if hasattr(self, "_console_rightclick_id"):
            self.console_output.unbind("<Button-3>", self._console_rightclick_id)
            del self._console_rightclick_id

    def set_busy_cursor(self):
        # Apply busy cursor to main window and all children
        for widget in self.winfo_children():
            widget.config(cursor="watch")
            if isinstance(widget, (tk.Frame, tk.PanedWindow, tk.Label, tk.Button)):
                for child in widget.winfo_children():
                    child.config(cursor="watch")
        self.config(cursor="watch")
        self.update_idletasks()

    def reset_cursor(self):
        # Restore default cursor for all children
        for widget in self.winfo_children():
            widget.config(cursor="")
            if isinstance(widget, (tk.Frame, tk.PanedWindow, tk.Label, tk.Button)):
                for child in widget.winfo_children():
                    child.config(cursor="")
        self.config(cursor="")
        self.update_idletasks()

    # --- About version ---
    def show_about_version(self):
        p = self._palette()
        is_dark = self._theme_mode == "dark"

        col_pill_bg = "#123334" if is_dark else "#CCFBF1"
        col_pill_fg = "#2DD4BF" if is_dark else "#0F766E"
        col_tile_bg = "#161C25" if is_dark else "#F8FAFC"
        col_tile_hover = "#1F2937" if is_dark else "#EEF2F7"
        col_tile_border = "#2D3746" if is_dark else "#DCE3EC"
        col_link = "#58A6FF" if is_dark else "#0369A1"

        about_win = tk.Toplevel(self, bg=p["bg_chrome"])
        about_win.withdraw()  # hide while configuring

        set_window_icon(about_win)

        about_win.title("About Secuditor")
        about_win.resizable(False, False)

        def close_about(_e=None):
            try:
                if about_win.winfo_exists():
                    about_win.destroy()
            except tk.TclError:
                pass

        body = tk.Frame(about_win, bg=p["bg_chrome"])
        body.pack(fill="both", expand=True, padx=16, pady=14)

        card = tk.Frame(
            body,
            bg=p["bg_surface"],
            highlightthickness=1,
            highlightbackground=p["border"],
            bd=0,
        )
        card.pack(fill="x", pady=(0, 12))

        # Hero section (logo + name + version pill + copyright)
        hero = tk.Frame(card, bg=p["bg_surface"])
        hero.pack(fill="x", padx=14, pady=(14, 12))

        try:
            logo = tk.PhotoImage(
                file=resource_path(r"icons\secuditor_logo.png")
            )
            logo_frame = tk.Frame(
                hero,
                bg=col_tile_border,
                bd=0,
                padx=1,
                pady=1,
            )
            logo_frame.pack(pady=(0, 10))
            logo_label = tk.Label(
                logo_frame,
                image=logo,
                bg="#050B11",
                bd=0,
            )
            logo_label.image = logo
            logo_label.pack()
        except Exception:
            # Continue without the logo if it cannot be loaded
            pass

        title_row = tk.Frame(hero, bg=p["bg_surface"])
        title_row.pack(pady=(0, 4))

        tk.Label(
            title_row,
            text=self.APP_NAME,
            bg=p["bg_surface"],
            fg=p["fg_primary"],
            font=("Segoe UI", 12, "bold"),
        ).pack(side="left", padx=(0, 8))

        tk.Label(
            title_row,
            text=f"v{self.CURRENT_VERSION}",
            bg=col_pill_bg,
            fg=col_pill_fg,
            font=("Consolas", 9, "bold"),
            padx=7,
            pady=1,
        ).pack(side="left")

        tk.Label(
            hero,
            text=self.APP_COPYRIGHT,
            bg=p["bg_surface"],
            fg=p["fg_muted"],
            font=("Segoe UI", 8),
        ).pack()

        # Subtle divider
        tk.Frame(card, height=1, bg=p["border"]).pack(fill="x")

        # 2x2 clickable link tiles
        tile_grid = tk.Frame(card, bg=p["bg_surface"])
        tile_grid.pack(fill="x", padx=14, pady=12)
        tile_grid.grid_columnconfigure(0, weight=1, uniform="about_tile")
        tile_grid.grid_columnconfigure(1, weight=1, uniform="about_tile")

        def _make_tile(row_idx, col_idx, heading, value_text, on_click):
            tile = tk.Frame(
                tile_grid,
                bg=col_tile_bg,
                highlightthickness=1,
                highlightbackground=col_tile_border,
                bd=0,
                cursor="hand2",
            )
            tile.grid(
                row=row_idx,
                column=col_idx,
                sticky="ew",
                padx=(0, 4) if col_idx == 0 else (4, 0),
                pady=(0, 8) if row_idx == 0 else (0, 0),
            )
            k_lbl = tk.Label(
                tile,
                text=heading,
                bg=col_tile_bg,
                fg=p["fg_muted"],
                font=("Segoe UI", 7, "bold"),
                anchor="w",
                cursor="hand2",
            )
            k_lbl.pack(fill="x", padx=10, pady=(7, 1))
            v_lbl = tk.Label(
                tile,
                text=value_text,
                bg=col_tile_bg,
                fg=col_link,
                font=("Segoe UI", 9, "bold"),
                anchor="w",
                cursor="hand2",
            )
            v_lbl.pack(fill="x", padx=10, pady=(0, 7))

            def _set_bg(bg_col):
                tile.configure(bg=bg_col)
                k_lbl.configure(bg=bg_col)
                v_lbl.configure(bg=bg_col)

            def _on_enter(_e):
                _set_bg(col_tile_hover)

            def _on_leave(_e):
                _set_bg(col_tile_bg)

            def _on_click(_e):
                on_click()

            for w in (tile, k_lbl, v_lbl):
                w.bind("<Enter>", _on_enter)
                w.bind("<Leave>", _on_leave)
                w.bind("<Button-1>", _on_click)

        email_address = self.CONTACT_EMAIL
        _make_tile(
            0, 0,
            "OFFICIAL WEBSITE",
            f"{self.WEBSITE_DISPLAY} ↗",
            lambda: webbrowser.open_new(self.WEBSITE_URL),
        )
        _make_tile(
            0, 1,
            "CONTACT US",
            email_address,
            lambda: webbrowser.open(f"mailto:{email_address}"),
        )
        _make_tile(
            1, 0,
            "PRIVACY POLICY",
            "View on GitHub ↗",
            lambda: webbrowser.open(self.PRIVACY_URL),
        )
        _make_tile(
            1, 1,
            "LICENSE AGREEMENT",
            "View on GitHub ↗",
            lambda: webbrowser.open(self.LICENSE_URL),
        )

        # Action footer
        footer = tk.Frame(body, bg=p["bg_chrome"])
        footer.pack(fill="x")

        close_btn = tk.Button(
            footer,
            text="Close",
            width=10,
            bg="#008C87",
            fg="#FFFFFF",
            activebackground="#007571",
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            pady=4,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
            command=close_about,
        )
        close_btn.pack(side="right")

        def open_updates():
            close_about()
            try:
                self.after(10, self.check_update_clicked)
            except tk.TclError:
                pass

        updates_btn = tk.Button(
            footer,
            text="Check Updates",
            bg=p["dialog_btn_bg"],
            fg=p["fg_primary"],
            activebackground=p["dialog_btn_active_bg"],
            activeforeground=p["fg_primary"],
            relief=p["dialog_btn_relief"],
            bd=p["dialog_btn_bd"],
            padx=12,
            pady=3,
            cursor="hand2",
            font=("Segoe UI", 9),
            command=open_updates,
        )
        updates_btn.pack(side="right", padx=(0, 8))

        # Keyboard shortcuts
        about_win.bind("<Return>", close_about)
        about_win.bind("<Escape>", close_about)

        # Size & center safely within screen bounds
        win_w = 432
        about_win.update_idletasks()
        win_h = max(360, about_win.winfo_reqheight() + 4)
        self.update_idletasks()
        sw = about_win.winfo_screenwidth()
        sh = about_win.winfo_screenheight()
        try:
            is_iconic = self.state() == "iconic"
        except tk.TclError:
            is_iconic = False
        main_x = self.winfo_x()
        main_y = self.winfo_y()
        if is_iconic or main_x <= -10000 or main_y <= -10000:
            pos_x = max(0, (sw - win_w) // 2)
            pos_y = max(0, (sh - win_h) // 2)
        else:
            pos_x = max(0, min(main_x + (self.winfo_width() - win_w) // 2, max(0, sw - win_w)))
            pos_y = max(0, min(main_y + (self.winfo_height() - win_h) // 2, max(0, sh - win_h)))
        about_win.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

        # Make modal
        attach_native_modal(self, about_win)

        self.wait_window(about_win)

    # --- Check for version update status ---
    def check_update_clicked(self):

        print("Check Update function started")
        p = self._palette()
        is_dark = self._theme_mode == "dark"

        col_ok = "#22C55E" if is_dark else "#16A34A"
        col_ok_bg = "#143022" if is_dark else "#DCFCE7"
        col_warn = "#FBBF24" if is_dark else "#B45309"
        col_warn_bg = "#332811" if is_dark else "#FEF3C7"
        col_err = "#F87171" if is_dark else "#DC2626"
        col_err_bg = "#351A1F" if is_dark else "#FEE2E2"
        col_sub = "#181F29" if is_dark else "#F8FAFC"

        update_win = tk.Toplevel(self, bg=p["bg_chrome"])
        update_win.withdraw()

        set_window_icon(update_win)

        def close_update(_e=None):
            try:
                if update_win.winfo_exists():
                    update_win.destroy()
            except tk.TclError:
                pass

        update_win.bind("<Escape>", close_update)
        update_win.title("Check Updates")
        update_win.resizable(False, False)

        win_w = 424

        def _center_update(w, h):
            self.update_idletasks()
            sw = update_win.winfo_screenwidth()
            sh = update_win.winfo_screenheight()
            try:
                is_iconic = self.state() == "iconic"
            except tk.TclError:
                is_iconic = False
            main_x = self.winfo_x()
            main_y = self.winfo_y()
            if is_iconic or main_x <= -10000 or main_y <= -10000:
                pos_x = max(0, (sw - w) // 2)
                pos_y = max(0, (sh - h) // 2)
            else:
                pos_x = max(0, min(main_x + (self.winfo_width() - w) // 2, max(0, sw - w)))
                pos_y = max(0, min(main_y + (self.winfo_height() - h) // 2, max(0, sh - h)))
            update_win.geometry(f"{w}x{h}+{pos_x}+{pos_y}")

        body = tk.Frame(update_win, bg=p["bg_chrome"])
        body.pack(fill="both", expand=True, padx=16, pady=14)

        card = tk.Frame(
            body,
            bg=p["bg_surface"],
            highlightthickness=1,
            highlightbackground=p["border"],
            bd=0,
        )
        card.pack(fill="x", pady=(0, 12))

        card_inner = tk.Frame(card, bg=p["bg_surface"])
        card_inner.pack(fill="x", padx=14, pady=12)

        # Status row
        hdr_row = tk.Frame(card_inner, bg=p["bg_surface"])
        hdr_row.pack(fill="x", pady=(0, 10))

        status_label = tk.Label(
            hdr_row,
            text="● Checking for updates...",
            bg=p["bg_surface"],
            fg=p["fg_primary"],
            font=("Segoe UI", 9, "bold"),
        )
        status_label.pack(side="left")

        pill_label = tk.Label(
            hdr_row,
            text="Checking",
            bg=p["bg_control"],
            fg=p["fg_muted"],
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
        )
        pill_label.pack(side="right")

        # Installed vs Latest comparison boxes
        ver_grid = tk.Frame(card_inner, bg=p["bg_surface"])
        ver_grid.pack(fill="x")
        ver_grid.grid_columnconfigure(0, weight=1, uniform="ver_col")
        ver_grid.grid_columnconfigure(1, weight=1, uniform="ver_col")

        def _make_ver_box(col_idx, heading, initial_val):
            box = tk.Frame(
                ver_grid,
                bg=col_sub,
                highlightthickness=1,
                highlightbackground=p["border"],
                bd=0,
            )
            box.grid(row=0, column=col_idx, sticky="ew", padx=(0, 5) if col_idx == 0 else (5, 0))
            tk.Label(
                box,
                text=heading,
                bg=col_sub,
                fg=p["fg_muted"],
                font=("Segoe UI", 8, "bold"),
            ).pack(pady=(7, 1))
            val_lbl = tk.Label(
                box,
                text=initial_val,
                bg=col_sub,
                fg=p["fg_primary"],
                font=("Consolas", 11, "bold"),
            )
            val_lbl.pack(pady=(0, 7))
            return val_lbl

        _make_ver_box(0, "INSTALLED", f"v{self.CURRENT_VERSION}")
        latest_val_lbl = _make_ver_box(1, "LATEST", "…")

        detail_lbl = tk.Label(
            card_inner,
            text="",
            bg=p["bg_surface"],
            fg=p["fg_muted"],
            font=("Segoe UI", 8),
            anchor="w",
            wraplength=360,
        )

        # Action footer
        footer = tk.Frame(body, bg=p["bg_chrome"])
        footer.pack(fill="x")

        close_btn = tk.Button(
            footer,
            text="Close",
            width=10,
            bg=p["dialog_btn_bg"],
            fg=p["fg_primary"],
            activebackground=p["dialog_btn_active_bg"],
            activeforeground=p["fg_primary"],
            relief=p["dialog_btn_relief"],
            bd=p["dialog_btn_bd"],
            font=("Segoe UI", 9),
            command=close_update,
        )
        close_btn.pack(side="right")

        download_btn = tk.Button(
            footer,
            text="Download Update ↗",
            bg="#008C87",
            fg="#FFFFFF",
            activebackground="#007571",
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            padx=12,
            pady=4,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
        )

        def _fit_update_win():
            try:
                update_win.update_idletasks()
                _center_update(win_w, max(196, update_win.winfo_reqheight() + 4))
            except tk.TclError:
                pass

        _fit_update_win()
        attach_native_modal(self, update_win)

        def _render_update_result(connected, ok, latest_ver, dl_url, err_kind):
            try:
                if not update_win.winfo_exists():
                    return
            except tk.TclError:
                return

            if connected and ok:
                self.latest_version = latest_ver
                self.download_url = dl_url
                self.version_check = _is_newer_version(latest_ver, self.CURRENT_VERSION)
                self.WELCOME_OUTDATED = [
                    "",
                    f" {self.APP_NAME} is Outdated ⚠",
                    f" Download the Latest Version Here: {self.download_url}",
                    "",
                    "",
                ]
                # Refresh welcome banner live only if the welcome banner is currently displayed
                try:
                    if bool(self.report_output.tag_ranges("host_pulse")):
                        self._render_welcome_banner(include_live_pulse=True)
                except Exception:
                    pass

                latest_val_lbl.config(text=f"v{self.latest_version}", fg=col_ok)

                if self.version_check:
                    status_label.config(text="● Update Available", fg=col_warn)
                    pill_label.config(text="New Release", bg=col_warn_bg, fg=col_warn)
                    print("Check Update function completed")

                    def open_download():
                        safe_url = self.download_url if _is_safe_download_url(self.download_url) else self.WEBSITE_URL
                        webbrowser.open(safe_url)
                        try:
                            self.clipboard_clear()
                            self.clipboard_append(safe_url)
                            self.update_idletasks()
                        except tk.TclError:
                            pass

                    download_btn.configure(command=open_download)
                    if not download_btn.winfo_ismapped():
                        download_btn.pack(side="right", padx=(0, 8))
                else:
                    status_label.config(text="✔ You are Up to Date", fg=col_ok)
                    pill_label.config(text="Current", bg=col_ok_bg, fg=col_ok)
                    print("Check Update function completed")
            elif err_kind == "invalid_response":
                status_label.config(text="✖ Update Check Failed", fg=col_err)
                pill_label.config(text="Error", bg=col_err_bg, fg=col_err)
                latest_val_lbl.config(text="Error", fg=col_err)
                detail_lbl.config(text="Invalid response received from the update server.")
                detail_lbl.pack(fill="x", pady=(8, 0))
                print("Check Update function failed. Invalid Server Response")
            elif connected:
                status_label.config(text="✖ Update Check Failed", fg=col_err)
                pill_label.config(text="Error", bg=col_err_bg, fg=col_err)
                latest_val_lbl.config(text="Unavailable", fg=col_err)
                detail_lbl.config(text="Update server is temporarily unreachable.")
                detail_lbl.pack(fill="x", pady=(8, 0))
                print("Update check error: Update server unreachable.")
                print("Check Update function failed. Server unreachable")
            else:
                status_label.config(text="✖ Update Check Failed", fg=col_err)
                pill_label.config(text="Offline", bg=col_err_bg, fg=col_err)
                latest_val_lbl.config(text="Unavailable", fg=col_err)
                detail_lbl.config(text="No internet connection or update server unreachable.")
                detail_lbl.pack(fill="x", pady=(8, 0))
                print("Update check error: No internet connection or server unreachable.")
                print("Check Update function failed. No internet connection")

            _fit_update_win()

        def _update_worker():
            ok, latest_ver, dl_url, err_kind = self._fetch_latest_version_detail()
            connected = ok
            if not ok and err_kind != "invalid_response":
                try:
                    net_status = self.net_status.check_internet_connection()
                    connected = bool(net_status.get("Connected"))
                except Exception:
                    connected = False
            try:
                self.after(
                    0,
                    lambda: _render_update_result(connected, ok, latest_ver, dl_url, err_kind),
                )
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=_update_worker, daemon=True, name="Check-Update").start()
        self.wait_window(update_win)

    def _close_realtime_log(self):
        lock = getattr(self, "_log_lock", None)
        def _do_close():
            log_file = getattr(self, "_realtime_log_file", None)
            if log_file:
                try:
                    log_file.flush()
                    log_file.close()
                except Exception:
                    pass
                self._realtime_log_file = None
        if lock is not None:
            with lock:
                _do_close()
        else:
            _do_close()

    def destroy(self):
        self._stop_host_pulse()
        kp = getattr(self, "_kernel_pulse", None)
        if kp is not None:
            try:
                kp.close()
            except Exception:
                pass
        self._close_realtime_log()
        super().destroy()

    def show_exit_program(self):
        self._on_main_close()

    def _write_logfmt_line(self, formatted_line: str):
        """Write a pre-formatted Option 4 logfmt line under lock to memory buffer and disk log."""
        line_out = formatted_line + "\n"
        lock = getattr(self, "_log_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            for stream in (
                getattr(self, "_idle_log_file", None),
                getattr(self, "_realtime_log_file", None),
            ):
                if stream is None or getattr(stream, "closed", False):
                    continue
                try:
                    stream.write(line_out)
                    stream.flush()
                except Exception:
                    pass
        finally:
            if lock is not None:
                lock.release()

    def _emit_logfmt(self, level: str, mod: str, msg: str, **fields):
        """Emit a structured Option 4 logfmt entry to memory buffer, real-time .log, and console stdout."""
        formatted = _format_logfmt(level, mod, msg, **fields)
        self._write_logfmt_line(formatted)
        orig_out = getattr(self, "_orig_stdout", None)
        if orig_out is not None and not getattr(orig_out, "closed", False):
            try:
                orig_out.write(formatted + "\n")
                orig_out.flush()
            except Exception:
                pass

    # --- Start capturing IDLE Shell output automatically ---
    def start_idle_logging(self):

        timestamp_file = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        
        # --- Memory buffer ---
        log_buffer = io.StringIO()

        # --- Real-time log file (per-user AppData\Local\Secuditor Lite\Logs) ---
        local_app_data = os.getenv("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local"
        )
        log_dir = os.path.join(local_app_data, "Secuditor Lite", "Logs")

        log_file = None
        try:
            os.makedirs(log_dir, exist_ok=True)
            candidate_path = os.path.join(log_dir, f"secuditor_{timestamp_file}.log")
            log_file = open(candidate_path, "a", encoding="utf-8", buffering=1)
        except OSError:
            log_file = None

        # Save references
        self._idle_log_file = log_buffer
        self._realtime_log_file = log_file

        # Save original streams
        orig_stdout = sys.stdout
        orig_stderr = sys.stderr
        self._orig_stdout = orig_stdout
        self._orig_stderr = orig_stderr
        log_lock = threading.Lock()
        self._log_lock = log_lock

        class TeeStream:
            def __init__(self, terminal_stream, log_streams, is_stderr=False):
                self.terminal_stream = terminal_stream
                self.log_streams = log_streams
                self.is_stderr = is_stderr
                self.buffer = ""

            def _emit_line(self, raw_line):
                stripped = raw_line.strip()
                if not stripped:
                    return
                level, mod, clean_msg = _classify_raw_log_line(stripped, is_stderr=self.is_stderr)
                logfmt_line = _format_logfmt(level, mod, clean_msg)

                if self.terminal_stream is not None and not getattr(self.terminal_stream, "closed", False):
                    try:
                        self.terminal_stream.write(logfmt_line + "\n")
                        self.terminal_stream.flush()
                    except Exception:
                        pass

                for s in self.log_streams:
                    if s is None or getattr(s, "closed", False):
                        continue
                    try:
                        s.write(logfmt_line + "\n")
                        s.flush()
                    except Exception:
                        pass

            def write(self, data):
                if not data:
                    return 0
                with log_lock:
                    self.buffer += data
                    while "\n" in self.buffer:
                        line, self.buffer = self.buffer.split("\n", 1)
                        self._emit_line(line)
                return len(data)

            def flush(self):
                with log_lock:
                    if self.buffer:
                        line, self.buffer = self.buffer, ""
                        self._emit_line(line)
                    for s in [self.terminal_stream, *self.log_streams]:
                        if s is None or getattr(s, "closed", False):
                            continue
                        try:
                            s.flush()
                        except Exception:
                            pass

        # Redirect stdout/stderr to terminal + structured Option 4 logfmt memory/disk streams
        log_targets = [log_buffer] + ([log_file] if log_file else [])
        sys.stdout = TeeStream(orig_stdout, log_targets, is_stderr=False)
        sys.stderr = TeeStream(orig_stderr, log_targets, is_stderr=True)

        # Capture uncaught exceptions cleanly as sanitized logfmt
        def log_exceptions(exc_type, exc_value, exc_traceback):
            sys.__excepthook__(exc_type, exc_value, exc_traceback)
            try:
                tb_lines = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback)).splitlines()
                tail = " | ".join(l.strip() for l in tb_lines[-4:] if l.strip())
                self._write_logfmt_line(
                    _format_logfmt(
                        "ERROR",
                        "core",
                        "Uncaught exception",
                        exc_type=getattr(exc_type, "__name__", str(exc_type)),
                        exc_msg=str(exc_value),
                        trace=tail,
                    )
                )
            except Exception:
                pass

        sys.excepthook = log_exceptions

        try:
            host_name = socket.gethostname()
        except Exception:
            host_name = "unknown"
        self._emit_logfmt(
            "INFO",
            "core",
            "Secuditor Lite started",
            ver=getattr(self, "CURRENT_VERSION", "unknown"),
            host=host_name,
            admin=_is_process_admin(),
        )
        return log_buffer

    # --- Wrap Tk console insert method ---
    def wrap_console_for_logging(self):

        console = self.console_output
        original_insert = console.insert
        self._wrap_console_enabled = True

        def new_insert(self_console, index, text, *args, **kwargs):

            stripped = text.strip()

            # Timestamp new console lines only (skip progress dots, checkmarks, continuation suffixes, or pre-timestamped lines)
            if (
                getattr(self, "_wrap_console_enabled", False)
                and stripped
                and stripped not in (".", "✓")
                and not _LOGFMT_TS_PREFIX_RE.match(stripped)
                and not text.startswith((" Timeout after ", " Error: "))
            ):
                timestamp = datetime.now().strftime("[%Y-%m-%d %H:%M:%S] ")
                text = timestamp + text

            original_insert(index, text, *args, **kwargs)

        console.insert = types.MethodType(new_insert, console)
        
    def stop_wrap_console_logging(self):
        self._wrap_console_enabled = False

    # --- Resume memory logging for this wrapper only ---
    def resume_wrap_console_logging(self):
        self._wrap_console_enabled = True

    # --- Export logs ---
    def export_logs_clicked(self):
        try:
            if not hasattr(self, "_idle_log_file") or self._idle_log_file is None:
                messagebox.showinfo(
                    "Export Logs",
                    "No logs have been captured yet.",
                    parent=self
                )
                return

            lock = getattr(self, "_log_lock", None)
            if lock is not None:
                with lock:
                    log_content = self._idle_log_file.getvalue()
            else:
                log_content = self._idle_log_file.getvalue()

            if not log_content.strip():
                messagebox.showinfo(
                    "Export Logs",
                    "No logs have been captured yet.",
                    parent=self
                )
                return

            save_path = filedialog.asksaveasfilename(
                title="Save Logs As",
                defaultextension=".txt",
                filetypes=[
                    ("Text Files (logfmt)", "*.txt"),
                    ("Log Files (logfmt)", "*.log"),
                    ("All Files", "*.*")
                ],
                parent=self
            )

            if save_path:
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write(log_content)

                messagebox.showinfo(
                    "Export Logs",
                    f"Logs saved successfully to:\n{save_path}",
                    parent=self
                )

        except Exception as e:
            messagebox.showerror(
                "Export Logs Error",
                f"Failed to export logs:\n{e}",
                parent=self
            )
                
    # --- UI builders ---
    def _build_toolbar(self):
        p = self._palette()
        bar = tk.Frame(self, bd=0, relief="flat", bg=p["bg_chrome"])
        bar.pack(side="top", fill="x")
        self._toolbar_frame = bar

        icon_files = {
            "speed": "speed_icon.png",
            "network": "network_icon.png",
            "lan": "lan_icon.png",
            "wifi": "wifi_icon.png",
            "ping": "ping_icon.png",
            "filecheck": "filecheck_icon.png",
            "run": "run_icon.png",
            "txt": "txt_icon.png",
            "traf": "traf_icon.png",
            "home": "home_icon.png",
            "about": "about_icon.png",
            "menu": "menu_icon.png",
            "toggle": "toggle_icon.png",
        }
        self._toolbar_icons_by_mode = {"dark": {}, "light": {}}
        self._toolbar_disabled_icons_by_mode = {"dark": {}, "light": {}}
        for key, filename in icon_files.items():
            full_path = resource_path(os.path.join("icons", filename))
            self._toolbar_icons_by_mode["dark"][key] = _load_dark_icon(full_path)
            self._toolbar_icons_by_mode["light"][key] = tk.PhotoImage(file=full_path)
            self._toolbar_disabled_icons_by_mode["dark"][key] = _load_dark_icon(
                full_path, tint_rgb=(78, 90, 108), alpha_scale=0.55, preserve_accent=False
            )
            self._toolbar_disabled_icons_by_mode["light"][key] = _load_dark_icon(
                full_path, tint_rgb=(150, 158, 170), alpha_scale=0.55, preserve_accent=False
            )

        icons = self._toolbar_icons_by_mode[self._theme_mode]

        self._toolbar_locked = False
        self._toolbar_item_frames = []
        self._toolbar_buttons = []
        self._toolbar_labels = []

        # --- Hover helpers (palette-aware) ---
        def on_enter(btn):
            if not getattr(self, "_toolbar_locked", False) and str(btn.cget("state")) != "disabled":
                btn.configure(bg=self._palette()["bg_hover"])

        def on_leave(btn):
            btn.configure(bg=self._palette()["bg_chrome"])

        def _make_tb_button(side, icon_key, label_text, command=None, padx=0, is_menubutton=False):
            frame = tk.Frame(bar, bg=p["bg_chrome"])
            frame.pack(side=side, padx=padx, pady=5)
            self._toolbar_item_frames.append(frame)

            if is_menubutton:
                btn = tk.Menubutton(
                    frame, image=icons[icon_key],
                    bg=p["bg_chrome"], activebackground=p["bg_hover"],
                    bd=2, relief="flat", padx=10, pady=10
                )
            else:
                def _guarded_cmd(fn=command):
                    if not getattr(self, "_toolbar_locked", False) and fn is not None:
                        fn()
                btn = tk.Button(
                    frame, image=icons[icon_key], command=_guarded_cmd,
                    bg=p["bg_chrome"], activebackground=p["bg_hover"],
                    bd=2, relief="flat", padx=10, pady=10
                )
            btn.pack()
            btn.bind("<Enter>", lambda e, b=btn: on_enter(b))
            btn.bind("<Leave>", lambda e, b=btn: on_leave(b))
            self._toolbar_buttons.append((btn, icon_key))

            lbl = tk.Label(frame, text=label_text, bg=p["bg_chrome"], fg=p["fg_primary"], font=("Segoe UI", 8))
            lbl.pack()
            self._toolbar_labels.append(lbl)
            return btn, lbl

        # --- Right-aligned utility & audit buttons ---
        # Packed right-to-left -> renders left-to-right as:
        # Audit | Filescan | Traffic | Ping | Wi-Fi | LAN | NAT | Speed
        _make_tb_button("right", "speed",     "Speed",    self.show_download_speed, padx=0)
        _make_tb_button("right", "network",   "NAT",      self.show_network_status, padx=0)
        _make_tb_button("right", "lan",       "LAN",      self.show_lanscan_run,    padx=0)
        _make_tb_button("right", "wifi",      "Wi-Fi",    self.show_wifi_audit_run, padx=2)
        _make_tb_button("right", "ping",      "Ping",     self.show_ping_run,       padx=2)
        _make_tb_button("right", "traf",      "Traffic",  self.show_traflow_run,    padx=2)
        _make_tb_button("right", "filecheck", "Filescan", self.show_filecheck_run,  padx=2)
        _make_tb_button("right", "run",       "Audit",    self.ask_run_full_audit,  padx=2)

        # --- Left-aligned buttons: Menu, Home, About, Export, Theme Toggle ---
        self.menu_button, _ = _make_tb_button("left", "menu",  "Menu",   padx=0, is_menubutton=True)
        _make_tb_button("left", "home",  "Home",   self.show_welcome_screen, padx=(5, 0))
        _make_tb_button("left", "about", "About",  self.show_about_version,  padx=(5, 0))
        _make_tb_button("left", "txt",   "Export", self.save_as_txt_clicked, padx=(5, 0))
        toggle_text = "Light" if self._theme_mode == "dark" else "Dark"
        _, self.theme_label = _make_tb_button(
            "left", "toggle", toggle_text, self.toggle_theme, padx=(5, 0)
        )

        # --- Menu items ---
        menu = tk.Menu(
            self.menu_button, tearoff=0,
            bg=p["menu_bg"], fg=p["fg_primary"],
            activebackground=p["menu_active_bg"], activeforeground=p["menu_active_fg"]
        )
        menu.add_command(label="Security Audit", command=self.ask_run_full_audit)
        menu.add_command(label="Filescan", command=self.show_filecheck_run)
        menu.add_command(label="Traffic Flow", command=self.show_traflow_run)
        menu.add_command(label="Ping", command=self.show_ping_run)
        menu.add_command(label="Wi-Fi Audit", command=self.show_wifi_audit_run)
        menu.add_command(label="LAN Discovery", command=self.show_lanscan_run)
        menu.add_separator()
        menu.add_command(label="NAT Status", command=self.show_network_status)
        menu.add_command(label="Speed Test", command=self.show_download_speed)
        menu.add_command(label="Check Updates", command=self.check_update_clicked)
        menu.add_separator()
        menu.add_command(label="Export Report", command=self.save_as_txt_clicked)
        menu.add_command(label="Export Logs", command=self.export_logs_clicked)
        menu.add_separator()
        menu.add_command(label="About", command=self.show_about_version)
        menu.add_command(label="Exit", command=self.show_exit_program)
        self.menu_button.config(menu=menu)
        self.menu_popup = menu

        # Subtle bottom toolbar divider
        self._toolbar_divider = tk.Frame(self, height=1, bg=p["border"])
        self._toolbar_divider.pack(side="top", fill="x")

    def toggle_theme(self):
        """Toggle between Dark and Light UI modes across the main window and child dialogs/tools."""
        new_mode = "light" if self._theme_mode == "dark" else "dark"
        self.apply_theme(new_mode)

    def _apply_ttk_theme_styles(self, p):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background=p["bg_surface"],
            fieldbackground=p["bg_surface"],
            foreground=p["fg_primary"],
            bordercolor=p["border"],
            lightcolor=p["border"],
            darkcolor=p["border"],
            rowheight=24,
            font=("Segoe UI", 10),
        )
        style.map(
            "Treeview",
            background=[("selected", p["bg_select"])],
            foreground=[("selected", p["fg_select"])],
        )
        for orient_name in ("Dark.Vertical.TScrollbar", "Dark.Horizontal.TScrollbar"):
            style.configure(
                orient_name,
                background=p["bg_control"],
                troughcolor=p["bg_surface"],
                bordercolor=p["bg_surface"],
                arrowcolor=p["fg_muted"],
                lightcolor=p["bg_control"],
                darkcolor=p["bg_control"],
            )
            style.map(
                orient_name,
                background=[("active", p["bg_hover"]), ("pressed", p["bg_select"])],
            )

    def _apply_report_tags(self, p):
        if not hasattr(self, "report_output") or not self.report_output.winfo_exists():
            return
        self.report_output.tag_config("search_match", background=p["search_match_bg"], foreground=p["search_match_fg"])
        self.report_output.tag_config("search_current", background=p["search_curr_bg"], foreground=p["search_curr_fg"])
        for tag_name in ("jump_gateway", "jump_credential", "jump_suspicious", "jump_proxy", "jump_ssl", "jump_domain", "jump_password", "jump_shares", "jump_win_env"):
            self.report_output.tag_config(tag_name, foreground=p["fg_jump"], underline=True)
        self.report_output.tag_config("bold", font=("Consolas", 10, "bold"), foreground=p["fg_primary"])
        self.report_output.tag_config("pass_green", foreground=p["fg_pass"], font=("Consolas", 10, "bold"))
        self.report_output.tag_config("fail_red", foreground=p["fg_fail"], font=("Consolas", 10, "bold"))
        self.report_output.tag_config("na_gray", foreground=p["fg_na"], font=("Consolas", 10))
        self.report_output.tag_config("detected_purple", foreground=p["fg_detected"], font=("Consolas", 10, "bold"))
        self.report_output.tag_config("moredata", foreground=p["fg_primary"], font=("TkDefaultFont", 11, "bold"))
        self.report_output.tag_config("bold_ascii", font=("Consolas", 14, "bold"), foreground=p["fg_primary"])
        self.report_output.tag_config("normal_ascii", font=("Consolas", 10), foreground=p["fg_primary"])
        self.report_output.tag_config("normal_text", font=("Segoe UI", 10), foreground=p["fg_primary"])
        self.report_output.tag_config("audit_progress", font=("Segoe UI", 14, "bold"), foreground=p["fg_primary"])
        self.report_output.tag_config("host_pulse", font=("Consolas", 10), foreground=p["fg_host_pulse"])
        self.report_output.tag_config("pulse_active", font=("Consolas", 10, "bold"), foreground=p["fg_pass"])
        self.report_output.tag_config("pulse_inactive", font=("Consolas", 10, "bold"), foreground=p["fg_fail"])
        self.report_output.tag_config("pulse_high", font=("Consolas", 10, "bold"), foreground=p["fg_high"])
        self.report_output.tag_config("pulse_pwd_bold", font=("Consolas", 10, "bold"), foreground=p["fg_host_pulse"])
        self.report_output.tag_config("pulse_pwd_strong", font=("Consolas", 10, "bold"), foreground=p["fg_pass"])
        self.report_output.tag_config("pulse_pwd_moderate", font=("Consolas", 10, "bold"), foreground=p["fg_warn"])
        self.report_output.tag_config("pulse_pwd_weak", font=("Consolas", 10, "bold"), foreground=p["fg_fail"])
        self.report_output.tag_config("download_link", foreground=p["fg_link"], underline=True)

    def apply_theme(self, mode):
        """Apply 'dark' or 'light' theme live to the entire main window and sync utilities."""
        self._theme_mode = "light" if str(mode).strip().lower() == "light" else "dark"
        set_theme_mode(self._theme_mode)
        p = self._palette()
        is_dark = self._theme_mode == "dark"

        # Root window & native title bar
        self.configure(bg=p["bg_chrome"])
        _apply_dark_titlebar(self, dark=is_dark)

        # Toolbar frames, buttons, labels, divider
        self._toolbar_frame.configure(bg=p["bg_chrome"])
        self._toolbar_divider.configure(bg=p["border"])
        for frame in self._toolbar_item_frames:
            frame.configure(bg=p["bg_chrome"])
        self._set_toolbar_locked(getattr(self, "_toolbar_locked", False))
        self.theme_label.configure(text="Light" if is_dark else "Dark")

        # Menus
        for m in (
            getattr(self, "menu_popup", None),
            getattr(self, "report_menu", None),
            getattr(self, "subnode_menu", None),
            getattr(self, "root_menu", None),
        ):
            if m is not None:
                try:
                    m.configure(
                        bg=p["menu_bg"],
                        fg=p["fg_primary"],
                        activebackground=p["menu_active_bg"],
                        activeforeground=p["menu_active_fg"],
                    )
                except tk.TclError:
                    pass

        # Status bar
        if hasattr(self, "_status_divider"):
            self._status_divider.configure(bg=p["border"])
        if hasattr(self, "_status_label"):
            self._status_label.configure(
                bg=p["bg_status"],
                fg=p["fg_muted"] if is_dark else p["fg_primary"],
                relief=p["status_relief"],
                bd=p["status_bd"],
            )

        # Layout chrome frames & paned windows
        for widget in (
            getattr(self, "_paned", None),
            getattr(self, "_left_frame", None),
            getattr(self, "_right_frame", None),
            getattr(self, "_right_paned", None),
            getattr(self, "_report_frame", None),
            getattr(self, "_report_header", None),
            getattr(self, "_search_controls", None),
            getattr(self, "_log_frame", None),
        ):
            if widget is not None:
                widget.configure(bg=p["bg_chrome"])

        if hasattr(self, "_report_title_label"):
            self._report_title_label.configure(bg=p["bg_chrome"], fg=p["fg_primary"])
        if hasattr(self, "_log_title_label"):
            self._log_title_label.configure(bg=p["bg_chrome"], fg=p["fg_primary"])
        if hasattr(self, "_search_label"):
            self._search_label.configure(bg=p["bg_chrome"], fg=p["fg_muted"])
        if hasattr(self, "report_search_count"):
            self.report_search_count.configure(bg=p["bg_chrome"], fg=p["fg_muted"])
        if hasattr(self, "report_search_entry"):
            self.report_search_entry.configure(
                bg=p["bg_surface"],
                fg=p["fg_primary"],
                insertbackground=p["fg_primary"],
                disabledbackground=p["bg_locked"],
                disabledforeground=p["fg_muted"],
                highlightbackground=p["border"],
                highlightcolor=p["fg_link"],
            )
        for btn in (
            getattr(self, "report_search_prev_btn", None),
            getattr(self, "report_search_next_btn", None),
            getattr(self, "report_search_clear_btn", None),
        ):
            if btn is not None:
                btn.configure(
                    bg=p["bg_control"],
                    fg=p["fg_primary"],
                    activebackground=p["bg_hover"],
                    activeforeground=p["fg_primary"],
                    disabledforeground=p["fg_muted"],
                    relief=p["btn_relief"],
                    bd=p["btn_bd"],
                )

        # Scrolled text boxes (Report & Console)
        for box, txt in (
            (getattr(self, "_report_box", None), getattr(self, "report_output", None)),
            (getattr(self, "_console_box", None), getattr(self, "console_output", None)),
        ):
            if box is not None:
                box.configure(bg=p["border"], highlightbackground=p["border"], highlightcolor=p["border"])
                if hasattr(box, "_inner"):
                    box._inner.configure(bg=p["bg_surface"])
            if txt is not None:
                txt.configure(
                    bg=p["bg_surface"],
                    fg=p["fg_primary"],
                    insertbackground=p["fg_primary"],
                    selectbackground=p["bg_select"],
                    selectforeground=p["fg_select"],
                )

        # ttk Treeview + Scrollbar styles
        self._apply_ttk_theme_styles(p)

        # Tree icons & locked tag
        if hasattr(self, "_tree_icons_by_mode"):
            self.tree_icons = self._tree_icons_by_mode[self._theme_mode]
            if hasattr(self, "tree") and hasattr(self, "_tree_root_nodes"):
                for iid, icon_key in self._tree_root_nodes:
                    try:
                        self.tree.item(iid, image=self.tree_icons[icon_key])
                    except tk.TclError:
                        pass
                self.tree.tag_configure("locked", background=p["bg_locked"], foreground=p["fg_muted"])

        # Report text tags
        self._apply_report_tags(p)

        # Propagate live theme change to any open TrafficFlow / LanScanner windows
        self._notify_tool_procs_theme(self._theme_mode)

    # --- Status bar ---
    def _build_status_bar(self):
        p = self._palette()
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")
        self._status_divider = tk.Frame(self, height=1, bg=p["border"])
        self._status_divider.pack(side="bottom", fill="x")
        self._status_label = tk.Label(
            self,
            textvariable=self.status_var,
            bd=p["status_bd"],
            relief=p["status_relief"],
            anchor="w",
            padx=8,
            pady=3,
            bg=p["bg_status"],
            fg=p["fg_muted"] if self._theme_mode == "dark" else p["fg_primary"],
            font=("Segoe UI", 9),
        )
        self._status_label.pack(side="bottom", fill="x")

    # --- Build Layout ---
    def _build_layout(self):
        p = self._palette()

        # --- Helper to lock PanedWindow sashes ---
        def disable_pane_drag(paned):
            def block_sash(event):
                return "break"
            paned.bind("<ButtonPress-1>", block_sash)
            paned.bind("<B1-Motion>", block_sash)  
        
        # PanedWindow fills the remaining space above the status bar
        paned = tk.PanedWindow(self, orient="horizontal", bg=p["bg_chrome"], bd=0, relief="flat", sashwidth=4)
        paned.pack(fill="both", expand=True)
        self._paned = paned

        # Left frame (tree + search)
        left = tk.Frame(paned, bg=p["bg_chrome"], bd=0, relief="flat")
        paned.add(left, minsize=250)
        self._left_frame = left

        # --- Treeview & Scrollbar styles ---
        self._apply_ttk_theme_styles(p)

        style = ttk.Style(self)
        style.layout("Treeview.Item", [
            ('Treeitem.padding', {
                'sticky': 'nswe',
                'children': [
                    ('Treeitem.indicator', {'side': 'left', 'sticky': ''}),
                    ('Treeitem.image',     {'side': 'left', 'sticky': ''}),
                    ('Treeitem.text',      {'side': 'left', 'sticky': ''}),
                ]
            })
        ])

        # Treeview
        self.tree = ttk.Treeview(left, selectmode="browse", show="tree", style="Treeview")
        self.tree.pack(fill="both", expand=True, padx=6, pady=6)

        # Right frame
        right = tk.Frame(paned, bg=p["bg_chrome"], bd=0, relief="flat")
        paned.add(right)
        self._right_frame = right

        right_paned = tk.PanedWindow(right, orient="vertical", bg=p["bg_chrome"], bd=0, relief="flat", sashwidth=4)
        right_paned.pack(fill="both", expand=True)
        self._right_paned = right_paned

        disable_pane_drag(paned)

        # Report area
        report_frame = tk.Frame(right_paned, bg=p["bg_chrome"])
        self._report_frame = report_frame
        report_header = tk.Frame(report_frame, bg=p["bg_chrome"])
        report_header.pack(fill="x", padx=8, pady=(4, 0))
        self._report_header = report_header
        self._report_title_label = tk.Label(report_header, text="Report", bg=p["bg_chrome"], fg=p["fg_primary"], font=("Segoe UI", 10, "bold"))
        self._report_title_label.pack(side="left")

        # Report search bar
        self._report_search_matches = []
        self._report_search_index = -1
        self.report_search_var = tk.StringVar()

        search_controls = tk.Frame(report_header, bg=p["bg_chrome"])
        search_controls.pack(side="right")
        self._search_controls = search_controls
        self._search_label = tk.Label(search_controls, text="Search:", bg=p["bg_chrome"], fg=p["fg_muted"], font=("Segoe UI", 9))
        self._search_label.pack(side="left", padx=(0, 4))
        self.report_search_entry = tk.Entry(
            search_controls,
            textvariable=self.report_search_var,
            width=24,
            font=("Segoe UI", 9),
            bg=p["bg_surface"],
            fg=p["fg_primary"],
            insertbackground=p["fg_primary"],
            disabledbackground=p["bg_locked"],
            disabledforeground=p["fg_muted"],
            relief="flat",
            highlightthickness=1,
            highlightbackground=p["border"],
            highlightcolor=p["fg_link"],
        )
        self.report_search_entry.pack(side="left")
        self.report_search_count = tk.Label(search_controls, text="", bg=p["bg_chrome"], fg=p["fg_muted"], font=("Segoe UI", 9), width=7, anchor="e")
        self.report_search_count.pack(side="left", padx=(4, 2))
        search_btn_opts = dict(
            font=("Segoe UI", 8),
            padx=5,
            pady=0,
            bg=p["bg_control"],
            fg=p["fg_primary"],
            activebackground=p["bg_hover"],
            activeforeground=p["fg_primary"],
            disabledforeground=p["fg_muted"],
            relief=p["btn_relief"],
            bd=p["btn_bd"],
        )
        self.report_search_prev_btn = tk.Button(search_controls, text="▲", command=self._report_search_prev, **search_btn_opts)
        self.report_search_prev_btn.pack(side="left", padx=(2, 1))
        self.report_search_next_btn = tk.Button(search_controls, text="▼", command=self._report_search_next, **search_btn_opts)
        self.report_search_next_btn.pack(side="left", padx=(1, 1))
        self.report_search_clear_btn = tk.Button(search_controls, text="✕", command=self._clear_report_search, **search_btn_opts)
        self.report_search_clear_btn.pack(side="left", padx=(1, 0))

        self._report_box, self.report_output = _create_dark_scrolled_text(
            report_frame, horiz_scroll=False, palette=p, wrap=tk.WORD, font=("Consolas", 10)
        )
        self._report_box.pack(fill="both", expand=True, padx=8, pady=(6, 4))
        self.report_output.tag_config("search_match", background=p["search_match_bg"], foreground=p["search_match_fg"])
        self.report_output.tag_config("search_current", background=p["search_curr_bg"], foreground=p["search_curr_fg"])
        self.report_output.config(state="disabled")  # Make read-only
        right_paned.add(report_frame, minsize=550)

        self.report_search_var.trace_add("write", lambda *_: self._refresh_report_search(scroll=True))
        self.report_search_entry.bind("<Return>", self._report_search_next)
        self.report_search_entry.bind("<Shift-Return>", self._report_search_prev)
        self.report_search_entry.bind("<Escape>", self._clear_report_search)
        self.bind("<Control-f>", self._focus_report_search)
        self.bind("<Control-F>", self._focus_report_search)

        # --- Clickable report links ---
        jump_links = [
            ("jump_gateway", "Gateway_Discovery"),
            ("jump_credential", "Credential_Integrity"),
            ("jump_suspicious", "Scan_Suspicious_Activity"),
            ("jump_proxy", "Proxy_Configuration"),
            ("jump_ssl", "SSL/TLS_Interception"),
            ("jump_domain", "Domain_Settings"),
            ("jump_password", "Password_Policy"),
            ("jump_shares", "Detect_Shared_Folders"),
            ("jump_win_env", "Windows_Environment"),
        ]
        for tag_name, target_key in jump_links:
            self.report_output.tag_config(tag_name, foreground=p["fg_jump"], underline=True)
            self.report_output.tag_bind(
                tag_name, "<Button-1>", lambda e, k=target_key: self._jump_to_node(k)
            )
            self.report_output.tag_bind(
                tag_name, "<Enter>", lambda e: self.report_output.config(cursor="hand2")
            )
            self.report_output.tag_bind(
                tag_name, "<Leave>", lambda e: self.report_output.config(cursor="")
            )

        def _select_all_report_text(event=None):
            self.report_output.focus_set()
            self.report_output.tag_add(tk.SEL, "1.0", "end-1c")
            return "break"

        # --- Add right-click context menu to report ---
        self.report_menu = tk.Menu(
            self.report_output,
            tearoff=0,
            bg=p["menu_bg"],
            fg=p["fg_primary"],
            activebackground=p["menu_active_bg"],
            activeforeground=p["menu_active_fg"],
        )
        self.report_menu.add_command(label="Copy", command=lambda: self._copy_report_text())
        self.report_menu.add_command(label="Select All", command=_select_all_report_text)

        def do_report_popup(event):
            self.report_menu.tk_popup(event.x_root, event.y_root)
            self.report_menu.grab_release()

        self.report_output.bind("<Button-3>", do_report_popup)  # Right-click
        self.report_output.bind("<Control-Button-1>", do_report_popup)  # macOS Ctrl+Click
        self.report_output.bind("<Control-a>", _select_all_report_text)
        self.report_output.bind("<Control-A>", _select_all_report_text)

        # Function to copy selected text
        def _copy_report_text():
            try:
                selected_text = self.report_output.get(tk.SEL_FIRST, tk.SEL_LAST)
                self.report_output.clipboard_clear()
                self.report_output.clipboard_append(selected_text)
            except tk.TclError:
                pass  # Nothing selected

        self._copy_report_text = _copy_report_text  # save method

        # Console/log area
        log_frame = tk.Frame(right_paned, bg=p["bg_chrome"])
        self._log_frame = log_frame
        self._log_title_label = tk.Label(log_frame, text="Console / Logs", bg=p["bg_chrome"], fg=p["fg_primary"], font=("Segoe UI", 10, "bold"))
        self._log_title_label.pack(anchor="w", padx=8)
        self._console_box, self.console_output = _create_dark_scrolled_text(
            log_frame, horiz_scroll=True, palette=p, wrap=tk.NONE, height=12, font=("Segoe UI", 10)
        )
        self._console_box.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        self.console_output.config(state="disabled")  # Make read-only
        right_paned.add(log_frame, minsize=150)
        
        self.wrap_console_for_logging()

        # Bind tree actions
        self.tree.bind("<ButtonRelease-1>", self._on_tree_single_click)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<Return>", lambda e: self._run_or_show_selection())

    def _focus_report_search(self, event=None):
        if hasattr(self, "report_search_entry") and self.report_search_entry.winfo_exists():
            if str(self.report_search_entry.cget("state")) == "disabled":
                return "break"
            self.report_search_entry.focus_set()
            self.report_search_entry.selection_range(0, tk.END)
        return "break"

    def _clear_report_search(self, event=None):
        if hasattr(self, "report_search_var"):
            self.report_search_var.set("")
        if hasattr(self, "report_output") and self.report_output.winfo_exists():
            self.report_output.tag_remove("search_match", "1.0", tk.END)
            self.report_output.tag_remove("search_current", "1.0", tk.END)
        self._report_search_matches = []
        self._report_search_index = -1
        if hasattr(self, "report_search_count"):
            self.report_search_count.config(text="")
        return "break"

    def _highlight_current_report_match(self, scroll=True):
        if not hasattr(self, "report_output") or not self.report_output.winfo_exists():
            return
        self.report_output.tag_remove("search_current", "1.0", tk.END)
        if not self._report_search_matches or not (0 <= self._report_search_index < len(self._report_search_matches)):
            return
        start_idx, end_idx = self._report_search_matches[self._report_search_index]
        self.report_output.tag_add("search_current", start_idx, end_idx)
        self.report_output.tag_raise("search_current")
        if hasattr(self, "report_search_count"):
            self.report_search_count.config(text=f"{self._report_search_index + 1} / {len(self._report_search_matches)}")
        if scroll:
            self.report_output.see(start_idx)

    def _refresh_report_search(self, scroll=False):
        if not hasattr(self, "report_output") or not self.report_output.winfo_exists():
            return
        self.report_output.tag_remove("search_match", "1.0", tk.END)
        self.report_output.tag_remove("search_current", "1.0", tk.END)
        self._report_search_matches = []
        self._report_search_index = -1

        query = self.report_search_var.get() if hasattr(self, "report_search_var") else ""
        if not query:
            if hasattr(self, "report_search_count"):
                self.report_search_count.config(text="")
            return

        start_idx = "1.0"
        count_var = tk.IntVar()
        while True:
            pos = self.report_output.search(query, start_idx, stopindex=tk.END, nocase=True, count=count_var)
            if not pos:
                break
            length = count_var.get()
            if length <= 0:
                break
            end_idx = f"{pos}+{length}c"
            self._report_search_matches.append((pos, end_idx))
            self.report_output.tag_add("search_match", pos, end_idx)
            start_idx = end_idx

        if self._report_search_matches:
            self.report_output.tag_raise("search_match")
            self._report_search_index = 0
            self._highlight_current_report_match(scroll=scroll)
        elif hasattr(self, "report_search_count"):
            self.report_search_count.config(text="0 / 0")

    def _report_search_next(self, event=None):
        if not hasattr(self, "report_search_var") or not self.report_search_var.get():
            return "break"
        if not self._report_search_matches:
            self._refresh_report_search(scroll=True)
            return "break"
        self._report_search_index = (self._report_search_index + 1) % len(self._report_search_matches)
        self._highlight_current_report_match(scroll=True)
        return "break"

    def _report_search_prev(self, event=None):
        if not hasattr(self, "report_search_var") or not self.report_search_var.get():
            return "break"
        if not self._report_search_matches:
            self._refresh_report_search(scroll=True)
            return "break"
        self._report_search_index = (self._report_search_index - 1) % len(self._report_search_matches)
        self._highlight_current_report_match(scroll=True)
        return "break"

    def _jump_to_node(self, key):
        iid = self.tree_keys_to_iid.get(key)
        if not iid:
            return

        def do_jump():
            parent = self.tree.parent(iid)
            while parent:
                self.tree.item(parent, open=True)
                parent = self.tree.parent(parent)

            self.tree.see(iid)
            self.tree.focus_set()
            self.tree.selection_set(iid)
            self.tree.focus(iid)

            class Event:
                pass

            event = Event()
            bbox = self.tree.bbox(iid)
            event.x = 1
            event.y = bbox[1] if bbox else 0
            self._on_tree_single_click(event)

        self.tree.after(10, do_jump)

    # --- Right-click context menu ---
    def _bind_tree_context_menu(self):
        for attr in ("subnode_menu", "root_menu"):
            old_menu = getattr(self, attr, None)
            if old_menu is not None:
                try:
                    old_menu.destroy()
                except tk.TclError:
                    pass

        p = self._palette()
        # Menu for sub-nodes
        self.subnode_menu = tk.Menu(
            self,
            tearoff=0,
            bg=p["menu_bg"],
            fg=p["fg_primary"],
            activebackground=p["menu_active_bg"],
            activeforeground=p["menu_active_fg"],
        )
        self.subnode_menu.add_command(label="Run Check")  # command set dynamically below
        self.subnode_menu.add_command(label="Export Node", command=self._export_node_txt)

        # Menu for root nodes
        self.root_menu = tk.Menu(
            self,
            tearoff=0,
            bg=p["menu_bg"],
            fg=p["fg_primary"],
            activebackground=p["menu_active_bg"],
            activeforeground=p["menu_active_fg"],
        )
        self.root_menu.add_command(label="Expand", command=lambda: self._expand_collapse_root(True))
        self.root_menu.add_command(label="Collapse", command=lambda: self._expand_collapse_root(False))

        def do_popup(event):
            iid = self.tree.identify_row(event.y)
            if iid:
                self.tree.selection_set(iid)
                self.tree.focus(iid)

                # Disable right-click for hostname node
                hostname = getattr(self, "hostname", "Unknown Host")
                if self.tree.item(iid, "text") == hostname:
                    return

                if self.tree.parent(iid) == '':
                    # Top-level node → root menu
                    try:
                        self.root_menu.tk_popup(event.x_root, event.y_root)
                    finally:
                        self.root_menu.grab_release()
                else:
                    # Sub-node → sub-node menu
                    key = self.tree_items.get(iid)  # resolve the key dynamically
                    if key:
                        # Update menu command dynamically with correct key
                        self.subnode_menu.entryconfig(0, command=lambda k=key: self.run_single_check(k))
                        try:
                            self.subnode_menu.tk_popup(event.x_root, event.y_root)
                        finally:
                            self.subnode_menu.grab_release()

        # Bind right-click
        self.tree.bind("<Button-3>", do_popup)
        self.tree.bind("<Control-Button-1>", do_popup)  # macOS Ctrl+Click
        
    def _expand_collapse_root(self, expand=True):
        # Use the node that was right-clicked, not just selection
        selected = self.tree.selection()
        if not selected:
            return
        node_id = selected[0]
        self._expand_collapse_subtree(node_id, expand)

    def _expand_collapse_subtree(self, node_id, expand=True):
        # Only try to open if node has children
        children = self.tree.get_children(node_id)
        if not children:
            return
        self.tree.item(node_id, open=expand)
        for child in children:
            self._expand_collapse_subtree(child, expand)

    def _load_tree_icons(self):
        tree_tint = (203, 213, 225)
        icon_files = {
            "windows": "icons/x_windows.png",
            "computer": "icons/x_computer.png",
            "network": "icons/x_network.png",
            "security": "icons/x_security.png",
            "detection": "icons/x_search.png",
            "events": "icons/x_warning.png",
        }
        self._tree_icons_by_mode = {"dark": {}, "light": {}}
        for key, rel_path in icon_files.items():
            full_path = resource_path(rel_path)
            if not os.path.isfile(full_path):
                alt_path = resource_path(rel_path.replace("icons/", "Icons/", 1))
                if os.path.isfile(alt_path):
                    full_path = alt_path
            try:
                self._tree_icons_by_mode["dark"][key] = _load_dark_icon(full_path, tint_rgb=tree_tint)
                self._tree_icons_by_mode["light"][key] = tk.PhotoImage(file=full_path)
            except Exception:
                fallback = tk.PhotoImage(width=16, height=16)
                self._tree_icons_by_mode["dark"][key] = fallback
                self._tree_icons_by_mode["light"][key] = fallback
        self.tree_icons = self._tree_icons_by_mode[self._theme_mode]
    
    def _populate_tree(self):
        # Category roots with example data
        self.tree_keys_to_iid = {}
        self.hostname = self.get_hostname_gui()

        hostname_node = self.tree.insert(
            '',
            'end',
            text=self.hostname,
            image=self.tree_icons["computer"],
            open=True
        )

        nodes = {}

        nodes['system'] = self.tree.insert(
            '',
            'end',
            text=' System',
            image=self.tree_icons["windows"],
            values=('system_info',),
            open=True
        )

        nodes['network'] = self.tree.insert(
            '',
            'end',
            text=' Network',
            image=self.tree_icons["network"],
            values=('network_info',),
            open=True
        )

        nodes['security'] = self.tree.insert(
            '',
            'end',
            text=' Security',
            image=self.tree_icons["security"],
            values=('security_info',),
            open=True
        )

        nodes['detection'] = self.tree.insert(
            '',
            'end',
            text=' Detection',
            image=self.tree_icons["detection"],
            values=('detection_info',),
            open=True
        )

        nodes['events'] = self.tree.insert(
            '',
            'end',
            text=' Events',
            image=self.tree_icons["events"],
            values=('events_info',),
            open=True
        )

        self._tree_root_nodes = [
            (hostname_node, "computer"),
            (nodes['system'], "windows"),
            (nodes['network'], "network"),
            (nodes['security'], "security"),
            (nodes['detection'], "detection"),
            (nodes['events'], "events"),
        ]

        # Function registry
        self.checks = [
            ("System_Settings", "System Settings", 'system', lambda: SystemSettings().get_formatted_system_settings()),
            ("Hardware_Components", "Hardware Components", 'system', lambda: HardwareReport().get_hardware_report()),
            ("Installed_Applications", "Installed Applications", 'system', lambda: InstalledApps().get_installed_apps()),
            ("Network_Settings", "Network Settings", 'network', lambda: NetworkSettings().get_network_settings()),
            ("Gateway_Discovery", "Gateway Discovery", 'network', lambda: GatewayDiscovery().detect_gateway_device()),
            ("Detect_Shared_Folders", "Shares Mapping", 'network', lambda: SharedFolders().get_shared_folders()),
            ("Endpoint_Security_Settings", "Endpoint Security", 'security', lambda: SecuritySettings().show_security_settings()),
            ("Remote_Access_Settings", "Remote Access", 'security', lambda: RemoteAccessSettings().show_remote_access_settings()),
            ("Domain_Settings", "Domain Settings", 'security', lambda: DomainSettings().show_domain_settings()),
            ("Password_Policy", "Password Policy", 'security', lambda: PasswordPolicy().show_password_policy_nonadmin()),
            ("Credential_Integrity", "Credential Integrity", 'security', lambda: CredentialIntegrity().run_credential_integrity_checks()),
            ("OS_Version_Status", "Operating System", 'security', lambda: WindowsUpdates().display_windows_update_info()),
            ("Security_Events", "Security Events", 'events', lambda: WindowsEvents().get_security_events()),
            ("Windows_Events", "Windows Events", 'events', lambda: WindowsEvents().get_system_events()),
            ("Proxy_Configuration", "Proxy Configuration", 'security', lambda: SuspiciousProxy().show_suspicious_proxy()),
            ("SSL/TLS_Interception", "SSL/TLS Interception", 'security', lambda: SSLInspection().show_ssl_inspection()),
            ("Windows_Environment", "Windows Environment", 'security', lambda: WindowsEnvironment().show_windows_environment()),
            ("Scan_Sensitive_Paths", "Scan Sensitive Paths", 'detection', lambda: SensitivePaths().show_sensitive_paths()),
            ("Scan_Suspicious_Activity", "Scan Suspicious Activity", 'detection', lambda: SuspiciousProcesses().show_suspicious_processes()),
            ("Scan_Web_Browsers", "Scan Web Browsers", 'detection', lambda: WebBrowserScanner().show_web_browsers()),
        ]

        # Build tree items per category
        self.tree_items = {}
        for key, title, cat, func in self.checks:
            parent = nodes[cat]
            iid = self.tree.insert(parent, 'end', text=title, values=(key,))
            self.tree_items[iid] = key
            self.tree_keys_to_iid[key] = iid
            
        for child in self.tree.get_children():
            self.tree.item(child, open=False)

    # ---------- Actions ----------
    # --- Stop current run ---
    def _reset_single_mode(self):
        secuditor_modules.set_scan_mode(single=False)

    def stop_current_run(self):
        """Stop the current running single-check task immediately and invalidate stale callbacks."""
        self._current_single_run_id = getattr(self, "_current_single_run_id", 0) + 1
        self._active_single_key = None
        self._dots_running = False
        self._reset_single_mode()

        timeout_job = getattr(self, "_single_timeout_job", None)
        if timeout_job is not None:
            try:
                self.after_cancel(timeout_job)
            except tk.TclError:
                pass
            self._single_timeout_job = None

        stop_ev = getattr(self, "_current_single_stop", None)
        if stop_ev is not None:
            stop_ev.set()

        self.stop_wrap_console_logging()

    # --- Check Internet Connection ---
    # --- Ask Run Full Audit ---
    def ask_run_full_audit(self):
        p = self._palette()
        is_dark = self._theme_mode == "dark"

        col_warn = "#FBBF24" if is_dark else "#B45309"
        col_warn_bg = "#332811" if is_dark else "#FEF3C7"

        is_admin = False
        try:
            sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            shell32 = ctypes.WinDLL(os.path.join(sys32, "shell32.dll"))
            is_admin = bool(shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False

        prompt = tk.Toplevel(self, bg=p["bg_chrome"])
        prompt.withdraw()
        set_window_icon(prompt)

        prompt.title("Security Audit")
        prompt.resizable(False, False)

        body = tk.Frame(prompt, bg=p["bg_chrome"])
        body.pack(fill="both", expand=True, padx=16, pady=14)

        card = tk.Frame(
            body,
            bg=p["bg_surface"],
            highlightthickness=1,
            highlightbackground=p["border"],
            bd=0,
        )
        card.pack(fill="x", pady=(0, 12))

        card_inner = tk.Frame(card, bg=p["bg_surface"])
        card_inner.pack(fill="x", padx=14, pady=12)

        hdr = tk.Frame(card_inner, bg=p["bg_surface"])
        hdr.pack(fill="x", pady=(0, 6))

        tk.Label(
            hdr,
            text="Start Full Security Audit?",
            bg=p["bg_surface"],
            fg=p["fg_primary"],
            font=("Segoe UI", 10, "bold"),
        ).pack(side="left")

        total_nodes = len(getattr(self, "checks", []))
        tk.Label(
            hdr,
            text=f"{total_nodes} Nodes · Read-Only",
            bg=p["bg_surface"],
            fg=p["fg_muted"],
            font=("Consolas", 8),
        ).pack(side="right")

        tk.Label(
            card_inner,
            text="Audits endpoint controls, network posture, local policies, environment integrity, and more. It may take a few minutes.",
            bg=p["bg_surface"],
            fg=p["fg_muted"],
            font=("Segoe UI", 9),
            justify="left",
            anchor="w",
            wraplength=368,
        ).pack(fill="x", pady=(0, 10) if not is_admin else (0, 0))

        # Live privilege status banner (shown when running without Administrator rights)
        if not is_admin:
            priv_box = tk.Frame(
                card_inner,
                bg=col_warn_bg,
                highlightthickness=1,
                highlightbackground=col_warn,
                bd=0,
            )
            priv_box.pack(fill="x")
            tk.Label(
                priv_box,
                text="● Run as Administrator for complete Event Log & ACL coverage.",
                bg=col_warn_bg,
                fg=col_warn,
                font=("Segoe UI", 8, "bold"),
                anchor="w",
                justify="left",
                wraplength=352,
                padx=9,
                pady=6,
            ).pack(fill="x")

        # --- Buttons ---
        def yes_action(_e=None):
            try:
                if prompt.winfo_exists():
                    prompt.destroy()
            except tk.TclError:
                pass
            self.run_all_clicked()

        def no_action(_e=None):
            try:
                if prompt.winfo_exists():
                    prompt.destroy()
            except tk.TclError:
                pass

        btn_frame = tk.Frame(body, bg=p["bg_chrome"])
        btn_frame.pack(fill="x")

        start_btn = tk.Button(
            btn_frame,
            text="Start Audit",
            bg="#008C87",
            fg="#FFFFFF",
            activebackground="#007571",
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            padx=14,
            pady=4,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
            command=yes_action,
        )
        cancel_btn = tk.Button(
            btn_frame,
            text="Cancel",
            width=10,
            bg=p["dialog_btn_bg"],
            fg=p["fg_primary"],
            activebackground=p["dialog_btn_active_bg"],
            activeforeground=p["fg_primary"],
            relief=p["dialog_btn_relief"],
            bd=p["dialog_btn_bd"],
            font=("Segoe UI", 9),
            command=no_action,
        )
        start_btn.pack(side="right")
        cancel_btn.pack(side="right", padx=(0, 8))

        prompt.bind("<Return>", yes_action)
        prompt.bind("<Escape>", no_action)

        win_w = 428
        prompt.update_idletasks()
        win_h = max(164 if is_admin else 204, prompt.winfo_reqheight() + 4)
        self.update_idletasks()
        sw = prompt.winfo_screenwidth()
        sh = prompt.winfo_screenheight()
        try:
            is_iconic = self.state() == "iconic"
        except tk.TclError:
            is_iconic = False
        main_x = self.winfo_x()
        main_y = self.winfo_y()
        if is_iconic or main_x <= -10000 or main_y <= -10000:
            pos_x = max(0, (sw - win_w) // 2)
            pos_y = max(0, (sh - win_h) // 2)
        else:
            pos_x = max(0, min(main_x + (self.winfo_width() - win_w) // 2, max(0, sw - win_w)))
            pos_y = max(0, min(main_y + (self.winfo_height() - win_h) // 2, max(0, sh - win_h)))
        prompt.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

        attach_native_modal(self, prompt)
        self.wait_window(prompt)

    # --- Keyboard settings ---
    def _bind_keyboard_navigation(self):
        self.tree.bind("<Return>", lambda e: self._run_or_show_selection())
        self.tree.bind("<Up>", lambda e: self._after_move_selection())
        self.tree.bind("<Down>", lambda e: self._after_move_selection())

    def _after_move_selection(self):
        # Stop any active single check immediately when navigating away, then render new selection
        self.stop_current_run()
        self.after(50, self._on_tree_single_click)

    # --- Enter / run or show selection ---
    def _run_or_show_selection(self):
        selected_item = self.tree.selection()
        if not selected_item:
            return

        iid = selected_item[0]

        # --- Cancel Enter on hostname node ---
        if self.tree.parent(iid) == "" and self.tree.item(iid, "text") == getattr(self, "hostname", "Unknown Host"):
            self.stop_current_run()
            return

        key = self.tree_items.get(iid)

        # --- Root node → show children ---
        if self.tree.parent(iid) == "":
            self.stop_current_run()
            self.report_output.config(state="normal")
            self.console_output.config(state="normal")
            self.report_output.delete("1.0", tk.END)
            self.console_output.delete("1.0", tk.END)
            children = self.tree.get_children(iid)
            if children:
                title = self.tree.item(iid, "text")
                self.report_output.insert(tk.END, f"{title} contains:\n\n")
                for child in children:
                    self.report_output.insert(tk.END, f"    • {self.tree.item(child, 'text')}\n")

            # Scroll to top
            self.report_output.after(50, self.scroll_to_top)

            self.report_output.config(state="disabled")
            self.console_output.config(state="disabled")
            self._refresh_report_search(scroll=False)
            return

        # --- Sub-node → cached or run ---
        if key:
            if key in self.single_node_cache or key in self.data_cache:
                self.stop_current_run()
                self.report_output.config(state="normal")
                self.console_output.config(state="normal")
                self.report_output.delete("1.0", tk.END)
                self.console_output.delete("1.0", tk.END)
                # Show cached result
                self.show_cached_result(key)
                self.report_output.config(state="disabled")
                self.console_output.config(state="disabled")
                self._refresh_report_search(scroll=False)
                # Scroll to top after cached inserts
                self.report_output.after(50, self.scroll_to_top)
            else:
                # Must run on the main thread (run_single_check manages its own worker thread)
                self.run_single_check(key)
        else:
            self.stop_current_run()

    # --- Scroll to top safely after all text is inserted ---
    def scroll_to_top(self):
        self.report_output.config(state="normal")
        self.console_output.config(state="normal")
        self.report_output.see("1.0")
        self.console_output.see("1.0")
        self.report_output.config(state="disabled")
        self.console_output.config(state="disabled")


    # --- Format single check output ---
    def format_single_check(self, title, data, indent=0):
        spacing = " " * indent
        output = f"{spacing}{title}:\n"

        if isinstance(data, dict):
            for k, v in data.items():
                output += self.format_single_check(k, v, indent + 4)
        elif isinstance(data, list):
            if not data:
                output += f"{spacing}    (None)\n"
            else:
                for item in data:
                    output += f"{spacing}    - {item}\n"
        else:
            output += f"{spacing}    {data}\n"

        return output

    # --- Helper to get full tree path ---
    def _get_tree_node_path(self, node_id):
        path = []
        while node_id:
            text = self.tree.item(node_id, "text")
            path.insert(0, text)  # prepend so root comes first
            node_id = self.tree.parent(node_id)
        return " → ".join(path)

    # --- Single-click handler (integrated with status bar) ---
    def _on_tree_single_click(self, event=None):
        # --- Update status bar with full path ---
        item = self.tree.focus()
        if item:
            self.status_var.set(self._get_tree_node_path(item))
        else:
            self.status_var.set("Ready")

        selected_item = self.tree.selection()
        selected_key = self.tree_items.get(selected_item[0]) if selected_item else None
        active_single_key = getattr(self, "_active_single_key", None)

        # Ignore redundant single-click on the currently running node so in-progress output stays intact
        if active_single_key is not None and selected_key == active_single_key:
            return

        # Stop any active single check immediately when navigating away from its node
        if active_single_key is not None and selected_key != active_single_key:
            self.stop_current_run()
        elif not selected_item and active_single_key is not None:
            self.stop_current_run()

        self._stop_host_pulse()
        self.report_output.config(state="normal")
        self.console_output.config(state="normal")
        self.report_output.delete("1.0", tk.END)

        if not selected_item:
            self.report_output.config(state="disabled")
            self.console_output.config(state="disabled")
            self._refresh_report_search(scroll=False)
            return

        iid = selected_item[0]
        node_text = self.tree.item(iid, "text")
        hostname = getattr(self, "hostname", "Unknown Host")

        key = self.tree_items.get(iid)

        # Clear logs only if no cache exists
        if not key or (key not in getattr(self, "single_node_cache", {}) and key not in getattr(self, "data_cache", {})):
            self.console_output.config(state="normal")
            self.console_output.delete("1.0", tk.END)
            self.console_output.config(state="disabled")

        # --- Hostname node special handling ---
        if node_text == hostname:
            final_text = self.generate_scorebreakdown()
            last_run = self.data_cache.get("report_timestamp")
            if isinstance(last_run, datetime):
                timestamp = last_run.strftime("[%Y-%m-%d %H:%M:%S] ")
            elif last_run:
                timestamp = f"[{last_run}] "
            else:
                timestamp = "[Unknown time] "

            if final_text:
                self.report_output.config(state="normal")
                self.report_output.delete("1.0", tk.END)

                # Configure tags
                p = self._palette()
                self.report_output.tag_config("bold", font=("Consolas", 10, "bold"), foreground=p["fg_primary"])
                self.report_output.tag_config("pass_green", foreground=p["fg_pass"], font=("Consolas", 10, "bold"))
                self.report_output.tag_config("fail_red", foreground=p["fg_fail"], font=("Consolas", 10, "bold"))
                self.report_output.tag_config("na_gray", foreground=p["fg_na"], font=("Consolas", 10))
                self.report_output.tag_config("detected_purple", foreground=p["fg_detected"], font=("Consolas", 10, "bold"))

                # Console header
                self.console_output.config(state="normal")
                self.console_output.delete("1.0", tk.END)
                self.console_output.insert("1.0", f"{timestamp} Summary Report for {self.FQDN}\n")
                self.console_output.see("1.0")

                # Clickable jump links for summary rows
                clickable_checks = {
                    "Network Gateway": "jump_gateway",
                    "Credential Security": "jump_credential",
                    "Domain Settings": "jump_domain",
                    "Password Policy": "jump_password",
                    "Windows Environment": "jump_win_env",
                    "Network Shares": "jump_shares",
                    "NTLM Configuration": "jump_domain",
                    "Proxy Configuration": "jump_proxy",
                    "SSL/TLS Interception": "jump_ssl",
                    "Suspicious Activity": "jump_suspicious",
                }

                # Loop over each line in the report (omit trailing newline on last line)
                summary_lines = final_text.splitlines()
                last_line_no = len(summary_lines)
                for i, line in enumerate(summary_lines, start=1):
                    self.report_output.insert(f"{i}.0", line + ("\n" if i < last_line_no else ""))
                    stripped_line = line.strip()

                    # Bold executive summary & table headers
                    if stripped_line.startswith("Summary Report"):
                        self.report_output.tag_add("bold", f"{i}.0", f"{i}.end")
                        continue
                    if "Security Element" in line and "Status" in line and "Result" in line:
                        self.report_output.tag_add("bold", f"{i}.0", f"{i}.end")
                        continue

                    # Highlight Result column (Pass / Fail / N/A)
                    res_match = re.search(r"\s{2,}(Pass|Fail|N/A)(?:\s{2,}(?:T\d{4}|–)|\s*$)", line)
                    if res_match:
                        res_word = res_match.group(1)
                        res_start = f"{i}.0+{res_match.start(1)}c"
                        res_end = f"{i}.0+{res_match.end(1)}c"
                        if res_word == "Fail":
                            self.report_output.tag_add("fail_red", res_start, res_end)
                        elif res_word == "Pass":
                            self.report_output.tag_add("pass_green", res_start, res_end)
                        else:
                            self.report_output.tag_add("na_gray", res_start, res_end)

                    # Highlight Detected text in purple
                    if "Detected" in line:
                        start_idx = f"{i}.0"
                        while True:
                            pos = self.report_output.search("Detected", start_idx, stopindex=f"{i}.end")
                            if not pos:
                                break
                            end_pos = f"{pos}+{len('Detected')}c"
                            self.report_output.tag_add("detected_purple", pos, end_pos)
                            start_idx = end_pos

                    # Add clickable links for security elements
                    for display_name, tag_name in clickable_checks.items():
                        if stripped_line.startswith(display_name):
                            col = line.find(display_name)
                            start_idx = f"{i}.0+{col}c"
                            end_idx = f"{start_idx}+{len(display_name)}c"
                            self.report_output.tag_add(tag_name, start_idx, end_idx)
                            break

                self.report_output.tag_raise("pass_green")
                self.report_output.tag_raise("fail_red")
                self.report_output.tag_raise("detected_purple")
                self.report_output.tag_raise(tk.SEL)
                    
            else:
                # If no report, show welcome banner (ASCII) + live Host Pulse
                self._render_welcome_banner(include_live_pulse=True)

        else:
            # --- Other nodes ---
            children = self.tree.get_children(iid)
            if children:
                self.report_output.insert(tk.END, f"{node_text} contains:\n\n")
                for child in children:
                    child_text = self.tree.item(child, "text")
                    self.report_output.insert(tk.END, f"    • {child_text}\n")
            else:
                if key:
                    if key in self.single_node_cache or key in self.data_cache:
                        self.show_cached_result(key)
                    else:
                        self.report_output.insert(tk.END, 'Press "Enter" for More Data\n', "moredata")
                        self.report_output.tag_configure("moredata", foreground=self._palette()["fg_primary"], font=("TkDefaultFont", 11, "bold"))
                else:
                    self.report_output.insert(tk.END, "(No sub-items)\n")

        # Scroll to top
        self.report_output.after(50, self.scroll_to_top)

        # Disable writing
        self.report_output.config(state="disabled")
        self.console_output.config(state="disabled")
        self._refresh_report_search(scroll=False)

    # --- Double-click handler ---
    def _on_tree_double_click(self, event):
        # Just call the single-click handler
        self._on_tree_single_click(event)

    # --- Live Host Pulse helpers (welcome view via psutil) ---
    @staticmethod
    def _render_pulse_bar(percent, width=20):
        clamped = max(0.0, min(100.0, float(percent)))
        filled = int(round((clamped / 100.0) * width))
        return "[" + ("█" * filled) + ("░" * (width - filled)) + "]"

    @staticmethod
    def _resolve_system_version():
        """Return the friendly Windows version/edition matching the System Settings node."""
        try:
            edition = SystemSettings()._get_windows_edition()
            if edition and edition != "Unknown":
                return edition
        except Exception:
            pass
        return "Windows" if sys.platform == "win32" else sys.platform

    def _format_host_pulse(self):
        """Collect current OS version, CPU, memory, and disk telemetry (Kernel Pulse -> psutil fallback)."""
        os_version = getattr(self, "_welcome_os_version", None)
        if not os_version:
            os_version = self._resolve_system_version()
            self._welcome_os_version = os_version

        kp = getattr(self, "_kernel_pulse", None)
        if kp is None:
            kp = _KernelPulseSampler()
            self._kernel_pulse = kp

        cpu_pct = kp.sample_cpu()

        mem_pct, mem_used_gb, mem_total_gb = kp.sample_memory()
        if mem_used_gb is not None and mem_total_gb is not None:
            mem_detail = f"({mem_used_gb:.1f} / {mem_total_gb:.1f} GB)"
        else:
            mem_detail = ""

        sys_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\/")
        disk_label = f"Disk Usage ({sys_drive})"
        disk_pct, disk_used_gb, disk_total_gb = kp.sample_disk(sys_drive + "\\")
        if disk_used_gb is not None and disk_total_gb is not None:
            disk_detail = f"({disk_used_gb:.1f} / {disk_total_gb:.1f} GB)"
        else:
            disk_detail = ""

        endpoint_lines = getattr(self, "_endpoint_status_lines", ["Checking endpoint status..."])
        parsed_endpoint_lines = []
        max_label_len = 0
        for raw_line in endpoint_lines:
            text_line = str(raw_line or "").strip()
            if " is: " in text_line:
                label_part, status_part = text_line.split(" is: ", 1)
                label_cut = label_part.strip()[:25]
                max_label_len = max(max_label_len, len(label_cut))
                parsed_endpoint_lines.append((label_cut, status_part.strip()))
            else:
                parsed_endpoint_lines.append((None, text_line))

        col_width = max_label_len
        formatted_endpoint_lines = [
            f"   {label_cut:<{col_width}} – {status_part}" if label_cut is not None else f"   {status_part}"
            for label_cut, status_part in parsed_endpoint_lines
        ]

        pwd_lines = getattr(self, "_welcome_pwd_lines", ["  Checking password policy..."])
        lines = [
            " Endpoint Security Status:",
            " " + "–" * 80,
            *formatted_endpoint_lines,
            "",
            "",
            f" Operating System: {os_version}",
            " " + "–" * 80,
            f"   {'CPU Usage':<18}{self._render_pulse_bar(cpu_pct)} {cpu_pct:5.1f}%",
            f"   {'Memory Usage':<18}{self._render_pulse_bar(mem_pct)} {mem_pct:5.1f}%  {mem_detail}".rstrip(),
            f"   {disk_label:<18}{self._render_pulse_bar(disk_pct)} {disk_pct:5.1f}%  {disk_detail}".rstrip(),
            "",
            "",
            " Password Policy:",
            " " + "–" * 80,
            *(f" {line}" if not line.startswith(" ") else line for line in pwd_lines),
        ]
        return "\n".join(lines)

    def _apply_host_pulse_highlights(self):
        """Color status keywords and >=90% percentages inside the welcome block."""
        ranges = self.report_output.tag_ranges("host_pulse")
        if not ranges:
            return
        self.report_output.tag_remove("pulse_active", "1.0", tk.END)
        self.report_output.tag_remove("pulse_inactive", "1.0", tk.END)
        self.report_output.tag_remove("pulse_high", "1.0", tk.END)
        self.report_output.tag_remove("pulse_pwd_bold", "1.0", tk.END)
        self.report_output.tag_remove("pulse_pwd_strong", "1.0", tk.END)
        self.report_output.tag_remove("pulse_pwd_moderate", "1.0", tk.END)
        self.report_output.tag_remove("pulse_pwd_weak", "1.0", tk.END)

        start_line, start_col = (int(x) for x in str(self.report_output.index(ranges[0])).split("."))
        block_text = self.report_output.get(ranges[0], ranges[1])
        status_re = re.compile(r"^\s{3}\S.{0,24}\s+–\s+(Active|Inactive)\s*$")
        pwd_status_re = re.compile(
            r"\(\s*(Strong Policy|Moderate Policy|Hello\s*/\s*PIN|Weak Policy|Unverified Policy)\s*\)"
        )
        pwd_weak_suffix_re = re.compile(r"[-–]\s+(Weak Policy)\s*$")
        resource_re = re.compile(
            r"^\s*(?:CPU Usage|Memory Usage|Disk Usage \([^)]+\))\s+\[[█░]+\]\s+((\d+(?:\.\d+)?)%)"
        )
        in_endpoint_section = False
        in_pwd_section = False
        for idx, line_text in enumerate(block_text.splitlines()):
            line_num = start_line + idx
            col_offset = start_col if idx == 0 else 0

            stripped = line_text.strip()
            if stripped == "Endpoint Security Status:":
                in_endpoint_section = True
                in_pwd_section = False
                continue
            if stripped == "Password Policy:":
                in_endpoint_section = False
                in_pwd_section = True
                continue
            if in_endpoint_section and (not stripped or stripped.startswith("Operating System:")):
                in_endpoint_section = False

            if in_endpoint_section:
                st_match = status_re.match(line_text)
                if st_match:
                    word = st_match.group(1)
                    tag = "pulse_active" if word == "Active" else "pulse_inactive"
                    w_start = f"{line_num}.{col_offset + st_match.start(1)}"
                    w_end = f"{line_num}.{col_offset + st_match.end(1)}"
                    self.report_output.tag_add(tag, w_start, w_end)
                continue

            if in_pwd_section:
                for pwd_match in pwd_status_re.finditer(line_text):
                    badge = pwd_match.group(1)
                    if badge == "Strong Policy":
                        tag = "pulse_pwd_strong"
                    elif badge in ("Moderate Policy", "Hello / PIN", "Hello/PIN"):
                        tag = "pulse_pwd_moderate"
                    elif badge == "Weak Policy":
                        tag = "pulse_pwd_weak"
                    else:
                        tag = "pulse_pwd_bold"
                    w_start = f"{line_num}.{col_offset + pwd_match.start(1)}"
                    w_end = f"{line_num}.{col_offset + pwd_match.end(1)}"
                    self.report_output.tag_add(tag, w_start, w_end)
                weak_match = pwd_weak_suffix_re.search(line_text)
                if weak_match:
                    w_start = f"{line_num}.{col_offset + weak_match.start(1)}"
                    w_end = f"{line_num}.{col_offset + weak_match.end(1)}"
                    self.report_output.tag_add("pulse_pwd_weak", w_start, w_end)
                continue

            match = resource_re.match(line_text)
            if match and float(match.group(2)) >= 90.0:
                pct_start = f"{line_num}.{col_offset + match.start(1)}"
                pct_end = f"{line_num}.{col_offset + match.end(1)}"
                self.report_output.tag_add("pulse_high", pct_start, pct_end)

        self.report_output.tag_raise("pulse_pwd_bold")
        self.report_output.tag_raise("pulse_pwd_strong")
        self.report_output.tag_raise("pulse_pwd_moderate")
        self.report_output.tag_raise("pulse_pwd_weak")
        self.report_output.tag_raise("pulse_active")
        self.report_output.tag_raise("pulse_inactive")
        self.report_output.tag_raise("pulse_high")
        self.report_output.tag_raise(tk.SEL)

    def _update_host_pulse_text(self):
        """Replace the tagged 'host_pulse' text range in place without disturbing selection/scroll."""
        try:
            if not self.winfo_exists() or not self.report_output.winfo_exists():
                return False
            ranges = self.report_output.tag_ranges("host_pulse")
            if not ranges:
                return False

            sel = self.report_output.tag_ranges(tk.SEL)
            if sel and (
                self.report_output.compare(sel[1], ">", ranges[0])
                and self.report_output.compare(sel[0], "<", ranges[1])
            ):
                return True

            top_y = self.report_output.yview()[0]
            prev_state = str(self.report_output.cget("state"))
            start_idx = self.report_output.index(ranges[0])
            self.report_output.config(state="normal")
            self.report_output.delete(ranges[0], ranges[1])
            self.report_output.insert(start_idx, self._format_host_pulse(), ("normal_ascii", "host_pulse"))
            self._apply_host_pulse_highlights()
            self.report_output.config(state=prev_state)
            self.report_output.yview_moveto(top_y)

            if getattr(self, "report_search_var", None) and self.report_search_var.get().strip():
                self._refresh_report_search(scroll=False)
            return True
        except tk.TclError:
            return False

    _WELCOME_STATUS_INTERVAL_MS = 15000
    _WELCOME_PWD_INTERVAL_SEC = 60.0

    def _schedule_welcome_probe(self, delay_ms=_WELCOME_STATUS_INTERVAL_MS):
        """Schedule the next guarded welcome status refresh (AV/FW 15s, Password Policy 60s)."""
        job = getattr(self, "_welcome_probe_job", None)
        if job is not None:
            try:
                self.after_cancel(job)
            except tk.TclError:
                pass
            self._welcome_probe_job = None
        try:
            if (
                self.winfo_exists()
                and hasattr(self, "report_output")
                and self.report_output.winfo_exists()
                and self.report_output.tag_ranges("host_pulse")
            ):
                self._welcome_probe_job = self.after(delay_ms, self._on_welcome_probe_timer)
        except tk.TclError:
            pass

    def _on_welcome_probe_timer(self):
        """Timer callback: refresh AV/FW every 15s and Password Policy every 60s while idle on welcome."""
        self._welcome_probe_job = None
        try:
            if (
                not self.winfo_exists()
                or not hasattr(self, "report_output")
                or not self.report_output.winfo_exists()
                or not self.report_output.tag_ranges("host_pulse")
            ):
                return
        except tk.TclError:
            return

        if secuditor_modules.run_all_clicked or secuditor_modules.single_check:
            self._schedule_welcome_probe(self._WELCOME_STATUS_INTERVAL_MS)
            return

        self._start_welcome_probe()

    def _finish_welcome_probe(self, endpoint_lines, pwd_lines=None, pwd_checked_at=None):
        """Apply refreshed AV/FW (and optional Password Policy) status on the main thread and schedule next 15s cycle."""
        self._welcome_probe_busy = False
        self._endpoint_status_lines = list(endpoint_lines)
        if pwd_lines is not None:
            self._welcome_pwd_lines = list(pwd_lines)
            if pwd_checked_at is not None:
                self._welcome_pwd_last_ts = pwd_checked_at
        if self._update_host_pulse_text():
            self._schedule_welcome_probe(self._WELCOME_STATUS_INTERVAL_MS)

    def _welcome_probe_worker(self, run_pwd=True):
        """Background worker collecting AV/FW (15s) and Password Policy (60s) without touching audit caches."""
        try:
            quick = SecuritySettings().get_quick_endpoint_status()
            ep_lines = [quick["av_line"], quick["fw_line"]]
        except Exception:
            ep_lines = ["Antivirus status is: Unknown", "Host-based FW status is: Unknown"]

        pwd_lines = None
        pwd_checked_at = None
        if run_pwd:
            try:
                pwd_res = PasswordPolicy().get_password_policy_nonadmin(use_cache=False)
                raw_pwd = PasswordPolicy._format_illustration(pwd_res).splitlines()
                pwd_lines = raw_pwd[1:] if len(raw_pwd) > 1 else raw_pwd
            except Exception:
                pwd_lines = [
                    "  [ User Sign-In ] --? ( Unverified Policy ) ?--> [ Local ]",
                    "                   └─ Policy attributes unavailable (non-admin / unreadable)",
                ]
            pwd_checked_at = time.monotonic()

        try:
            self.after(
                0,
                lambda e=ep_lines, p=pwd_lines, ts=pwd_checked_at: self._finish_welcome_probe(
                    e, p, ts
                ),
            )
        except (tk.TclError, RuntimeError):
            self._welcome_probe_busy = False

    def _start_welcome_probe(self):
        """Launch non-overlapping background worker for AV/FW (15s) + gated Password Policy (60s) telemetry."""
        if getattr(self, "_welcome_probe_busy", False):
            return
        last_pwd_ts = getattr(self, "_welcome_pwd_last_ts", None)
        run_pwd = (
            last_pwd_ts is None
            or (time.monotonic() - last_pwd_ts) >= (self._WELCOME_PWD_INTERVAL_SEC - 1.0)
        )
        self._welcome_probe_busy = True
        threading.Thread(
            target=self._welcome_probe_worker,
            args=(run_pwd,),
            daemon=True,
            name="Welcome-SecurityProbe",
        ).start()

    def _stop_host_pulse(self):
        """Cancel active Host Pulse and 15s security probe timers and clear the host_pulse tag."""
        for attr in ("_host_pulse_job", "_welcome_probe_job"):
            job = getattr(self, attr, None)
            if job is not None:
                try:
                    self.after_cancel(job)
                except tk.TclError:
                    pass
                setattr(self, attr, None)

        try:
            if hasattr(self, "report_output") and self.report_output.winfo_exists():
                self.report_output.tag_remove("host_pulse", "1.0", tk.END)
                self.report_output.tag_remove("audit_progress_span", "1.0", tk.END)
                if "audit_progress_pos" in self.report_output.mark_names():
                    self.report_output.mark_unset("audit_progress_pos")
        except tk.TclError:
            pass

    def _tick_host_pulse(self):
        """Periodic main-thread UI refresh while welcome screen is displayed."""
        self._host_pulse_job = None
        if self._update_host_pulse_text():
            try:
                self._host_pulse_job = self.after(2000, self._tick_host_pulse)
            except tk.TclError:
                pass

    def show_welcome_screen(self):
        """Return to the welcome screen with live Host Pulse and Endpoint/SSL telemetry."""
        if secuditor_modules.run_all_clicked:
            return
        if getattr(self, "_active_single_key", None) is not None or secuditor_modules.single_check:
            self.stop_current_run()

        if hasattr(self, "tree"):
            sel = self.tree.selection()
            if sel:
                self.tree.selection_remove(*sel)

        if hasattr(self, "status_var"):
            self.status_var.set("Ready")

        if hasattr(self, "console_output") and self.console_output.winfo_exists():
            self.console_output.config(state="normal")
            self.console_output.delete("1.0", tk.END)
            self.console_output.config(state="disabled")

        self._render_welcome_banner(include_live_pulse=True)
        if not getattr(self, "_welcome_probe_busy", False):
            self._start_welcome_probe()
        if hasattr(self, "report_output") and self.report_output.winfo_exists():
            self.report_output.after(50, self.scroll_to_top)

    def _render_welcome_banner(self, include_live_pulse=True):
        """Insert the ASCII banner, version notice, and optional selectable live Host Pulse."""
        self._stop_host_pulse()
        self.report_output.config(state="normal")
        self.report_output.delete("1.0", tk.END)

        p = self._palette()
        self.report_output.tag_config("bold_ascii", font=("Consolas", 14, "bold"), foreground=p["fg_primary"])
        self.report_output.tag_config("normal_ascii", font=("Consolas", 10), foreground=p["fg_primary"])
        self.report_output.tag_config("normal_text", font=("Segoe UI", 10), foreground=p["fg_primary"])
        self.report_output.tag_config("audit_progress", font=("Segoe UI", 14, "bold"), foreground=p["fg_primary"])
        self.report_output.tag_config("host_pulse", font=("Consolas", 10), foreground=p["fg_host_pulse"])
        self.report_output.tag_config("pulse_active", font=("Consolas", 10, "bold"), foreground=p["fg_pass"])
        self.report_output.tag_config("pulse_inactive", font=("Consolas", 10, "bold"), foreground=p["fg_fail"])
        self.report_output.tag_config("pulse_high", font=("Consolas", 10, "bold"), foreground=p["fg_high"])
        self.report_output.tag_config("pulse_pwd_bold", font=("Consolas", 10, "bold"), foreground=p["fg_host_pulse"])
        self.report_output.tag_config("pulse_pwd_strong", font=("Consolas", 10, "bold"), foreground=p["fg_pass"])
        self.report_output.tag_config("pulse_pwd_moderate", font=("Consolas", 10, "bold"), foreground=p["fg_warn"])
        self.report_output.tag_config("pulse_pwd_weak", font=("Consolas", 10, "bold"), foreground=p["fg_fail"])

        for line in self.SECUDITOR_LINES:
            self.report_output.insert("end", line + "\n", "bold_ascii")

        lines_to_insert = self.WELCOME_UPDATED if not self.version_check else self.WELCOME_OUTDATED
        version_prefix = f"{self.APP_NAME} is "
        for line in lines_to_insert:
            if line.strip().startswith(version_prefix):
                from tkinter import font as tkfont
                ref_font = tkfont.Font(root=self, family="Segoe UI", size=10)
                target_x = ref_font.measure(f" {self.APP_NAME} is Up to Date ✔️" + " " * 20)
                self.report_output.tag_config("welcome_status_line", tabs=(target_x, "left"))
                self.report_output.insert("end", line, ("normal_text", "welcome_status_line"))
                self.report_output.mark_set("audit_progress_pos", "end-1c")
                self.report_output.mark_gravity("audit_progress_pos", tk.LEFT)
                self.report_output.insert("end", "\n", ("normal_text", "welcome_status_line"))
            else:
                self.report_output.insert("end", line + "\n", "normal_text")
                if self.version_check and self.download_url in line:
                    start_idx = f"{float(self.report_output.index('end')) - 2} + {line.find(self.download_url)} chars"
                    end_idx = f"{start_idx}+{len(self.download_url)}c"
                    self.report_output.tag_add("download_link", start_idx, end_idx)
                    self.report_output.tag_config("download_link", foreground=p["fg_link"], underline=True)
                    self.report_output.tag_bind(
                        "download_link",
                        "<Button-1>",
                        lambda e, url=self.download_url: webbrowser.open(
                            url if _is_safe_download_url(url) else self.WEBSITE_URL
                        ),
                    )

        if include_live_pulse:
            self.report_output.insert("end", self._format_host_pulse(), ("normal_ascii", "host_pulse"))
            self._apply_host_pulse_highlights()
            self.report_output.insert("end", "\n")
            self._host_pulse_job = self.after(2000, self._tick_host_pulse)
            if not getattr(self, "_welcome_probe_busy", False):
                self._schedule_welcome_probe(15000)

        self.report_output.config(state="disabled")
        self._refresh_report_search(scroll=False)

    def _set_audit_progress(self, pct=None):
        """Update or clear the inline Full Audit progress indicator on the welcome screen."""
        try:
            if (
                not self.winfo_exists()
                or not hasattr(self, "report_output")
                or not self.report_output.winfo_exists()
            ):
                return
            if "audit_progress_pos" not in self.report_output.mark_names():
                return

            top_y = self.report_output.yview()[0]
            prev_state = str(self.report_output.cget("state"))
            self.report_output.config(state="normal")

            existing = self.report_output.tag_ranges("audit_progress_span")
            if existing:
                self.report_output.delete(existing[0], existing[1])

            if pct is not None:
                p = self._palette()
                self.report_output.tag_config("audit_progress", font=("Segoe UI", 14, "bold"), foreground=p["fg_primary"])
                pos = self.report_output.index("audit_progress_pos")
                self.report_output.insert(pos, "\t", ("normal_text", "welcome_status_line", "audit_progress_span"))
                self.report_output.insert(
                    f"{pos}+1c",
                    f"Processing Security Data: {pct}%",
                    ("audit_progress", "welcome_status_line", "audit_progress_span"),
                )

            self.report_output.config(state=prev_state)
            self.report_output.yview_moveto(top_y)
        except tk.TclError:
            pass

    # --- Show cached result ---
    def show_cached_result(self, key):
        self._stop_host_pulse()
        # Check both caches
        if key in getattr(self, "single_node_cache", {}):
            result = self.single_node_cache[key]
            source = "Single Node"
        elif key in getattr(self, "data_cache", {}):
            result = self.data_cache[key]
            source = "Audit Cache"
        else:
            messagebox.showwarning("No Data", f"No cached result available for '{key}'.")
            return

        # Clear previous output
        self.report_output.delete('1.0', tk.END)
        self.console_output.delete('1.0', tk.END)

        # Show formatted result
        title = next((t for k, t, _, _ in self.checks if k == key), key)
        self.report_output.insert(tk.END, self.format_single_check(title, result))
        self._apply_node_detection_highlights(key)
        self.report_output.see("1.0")

        self.console_output.insert(tk.END, f"Cached {source} for {title}\n")
        self.console_output.see(tk.END)

    def _apply_node_detection_highlights(self, key):
        """Highlight targeted alert markers/tokens in bold red (theme-aware) per node view."""
        bracket_marker_nodes = {
            "Endpoint_Security_Settings",
            "Remote_Access_Settings",
            "Domain_Settings",
            "Windows_Environment",
            "Credential_Integrity",
            "OS_Version_Status",
            "Password_Policy",
            "Network_Settings",
            "Proxy_Configuration",
            "SSL/TLS_Interception",
        }
        if key not in bracket_marker_nodes and key not in ("Detect_Shared_Folders", "Gateway_Discovery"):
            return
        try:
            if not self.report_output.winfo_exists():
                return
            p = self._palette()
            self.report_output.tag_config("fail_red", foreground=p["fg_fail"], font=("Consolas", 10, "bold"))
            content = self.report_output.get("1.0", "end-1c")
            for line_no, line in enumerate(content.split("\n"), start=1):
                if key in bracket_marker_nodes:
                    start = 0
                    while True:
                        idx = line.find("[!]", start)
                        if idx == -1:
                            break
                        self.report_output.tag_add("fail_red", f"{line_no}.{idx}", f"{line_no}.{idx + 3}")
                        start = idx + 3
                elif key == "Detect_Shared_Folders":
                    for m_warn in re.finditer(r"⚠️?", line):
                        self.report_output.tag_add("fail_red", f"{line_no}.{m_warn.start()}", f"{line_no}.{m_warn.end()}")
                elif key == "Gateway_Discovery":
                    if line.lstrip().startswith("Management Ports:"):
                        colon_idx = line.find(":")
                        if colon_idx != -1:
                            val_start = colon_idx + 1
                            val_part = line[val_start:]
                            pos = 0
                            for entry in val_part.split(","):
                                e_start = val_part.find(entry, pos)
                                stripped = entry.strip()
                                if stripped and "exposed" in stripped.lower():
                                    lead = len(entry) - len(entry.lstrip())
                                    abs_s = val_start + e_start + lead
                                    abs_e = abs_s + len(stripped)
                                    self.report_output.tag_add("fail_red", f"{line_no}.{abs_s}", f"{line_no}.{abs_e}")
                                pos = e_start + len(entry) + 1
            self.report_output.tag_raise("fail_red")
            self.report_output.tag_raise(tk.SEL)
        except tk.TclError:
            pass

    # --- Run single check and store in single-node cache ---
    def run_single_check(self, key):
        func = None
        title = key
        for k, t, cat, f in self.checks:
            if k == key:
                func = f
                title = t
                break
        if func is None:
            messagebox.showerror("Error", f"No function bound for key '{key}'")
            return

        # Stop any previous running single check before enabling mode and logging for the new run
        self.stop_current_run()

        secuditor_modules.set_scan_mode(single=True)
        self.resume_wrap_console_logging()

        self._current_single_run_id = getattr(self, "_current_single_run_id", 0) + 1
        run_id = self._current_single_run_id
        self._active_single_key = key

        stop_event = threading.Event()
        self._current_single_stop = stop_event
        self._dots_running = True

        # Clear previous outputs and show running feedback immediately on main thread
        self._stop_host_pulse()
        self.report_output.config(state="normal")
        self.report_output.delete('1.0', tk.END)
        self.report_output.insert(tk.END, f"[Running check: {title}] Please wait...\n")
        self.report_output.config(state="disabled")
        self._refresh_report_search(scroll=False)

        self.console_output.config(state="normal")
        self.console_output.delete('1.0', tk.END)
        self.console_output.config(state="disabled")

        def _is_active():
            if stop_event.is_set():
                return False
            if run_id != getattr(self, "_current_single_run_id", None):
                return False
            try:
                return bool(self.winfo_exists())
            except tk.TclError:
                return False

        # --- Animate dots for a single check (main thread only) ---
        def animate_dots(max_dots=100, interval_ms=300):
            dot_count = [0]

            def _step():
                if not _is_active() or not getattr(self, "_dots_running", False):
                    return
                if dot_count[0] >= max_dots:
                    return
                try:
                    if not self.console_output.winfo_exists():
                        return
                    self.console_output.config(state="normal")
                    self.console_output.insert(tk.END, ".")
                    self.console_output.see(tk.END)
                    self.console_output.config(state="disabled")
                except tk.TclError:
                    return

                dot_count[0] += 1
                self.console_output.after(interval_ms, _step)

            _step()

        # --- Log function for single checks (main thread only) ---
        def log(msg, add_dot=False, new_line=False):
            if not _is_active():
                return
            try:
                if not self.console_output.winfo_exists():
                    return
                self.console_output.config(state="normal")
                self.console_output.insert(tk.END, msg)
                if add_dot:
                    self.console_output.insert(tk.END, ".")
                if new_line:
                    self.console_output.insert(tk.END, "\n")
                self.console_output.see(tk.END)
                self.console_output.config(state="disabled")
            except tk.TclError:
                pass

        single_started_at = time.perf_counter()
        self._emit_logfmt("INFO", "audit", "Single check started", check=title)
        log("\n")
        log(f"[Single Run] {title} started...", add_dot=True)
        animate_dots()

        def _complete_ui(result):
            if not _is_active():
                return

            self._dots_running = False
            self._active_single_key = None
            timeout_job = getattr(self, "_single_timeout_job", None)
            if timeout_job is not None:
                try:
                    self.after_cancel(timeout_job)
                except tk.TclError:
                    pass
                self._single_timeout_job = None

            single_dur = time.perf_counter() - single_started_at
            self._emit_logfmt("OK", "audit", "Single check completed", check=title, dur_s=f"{single_dur:.1f}")
            log("\n")
            log(f"[Single Run] {title} completed.", new_line=True)

            self.single_node_cache[key] = result

            try:
                self._stop_host_pulse()
                if self.report_output.winfo_exists():
                    self.report_output.config(state="normal")
                    self.report_output.delete('1.0', tk.END)
                    self.report_output.insert(tk.END, self.format_single_check(title, result))
                    self._apply_node_detection_highlights(key)
                    self.report_output.config(state="disabled")
                    self._refresh_report_search(scroll=False)
                    self.after(0, self.scroll_to_top)
            except tk.TclError:
                pass

            self._reset_single_mode()
            self.stop_wrap_console_logging()

        def worker(ev, my_run_id):
            result = safe_call(func)
            if ev.is_set() or my_run_id != getattr(self, "_current_single_run_id", None):
                return
            try:
                self.after(0, lambda r=result: _complete_ui(r))
            except (tk.TclError, RuntimeError):
                pass

        worker_thread = threading.Thread(
            target=worker,
            args=(stop_event, run_id),
            daemon=True
        )
        worker_thread.start()

        def check_timeout():
            self._single_timeout_job = None
            if not _is_active():
                return
            if worker_thread.is_alive():
                single_dur = time.perf_counter() - single_started_at
                self._emit_logfmt(
                    "WARN",
                    "audit",
                    "Single check timed out",
                    check=title,
                    err="timeout",
                    dur_s=f"{single_dur:.1f}",
                )
                log("\n")
                log(f"[Single Run] {title} timeout after {MODULE_TIMEOUT}s", new_line=True)
                self._current_single_run_id += 1
                self._active_single_key = None
                self._dots_running = False
                stop_event.set()
                self._reset_single_mode()
                self.stop_wrap_console_logging()

        self._single_timeout_job = self.after(MODULE_TIMEOUT * 1000, check_timeout)

    def _assemble_data(self):
        defaults = {
            'System_Settings': {},
            'Network_Settings': {},
            'Detect_Shared_Folders': [],
            'Remote_Access_Settings': {},
            'Hardware_Components': [],
            'Installed_Applications': [],
            'Scan_Sensitive_Paths': [],
            'Domain_Settings': {},
            'Security_Events': {},
            'Windows_Events': {},
            'Password_Policy': {},
            'Credential_Integrity': {},
            'OS_Version_Status': {},
            'Endpoint_Security_Settings': {},
            'Gateway_Discovery': {},
            'Scan_Suspicious_Activity': [],
            'Scan_Web_Browsers': [],
            'Proxy_Configuration': {},
            'SSL/TLS_Interception': [],
            'Windows_Environment': {},
        }

        data = defaults.copy()

        # Fill with actual collected data from full report cache
        for k in defaults.keys():
            if k in getattr(self, "data_cache", {}):
                data[k] = self.data_cache[k]

        # Merge single-node cache if keys match
        for key, value in getattr(self, "single_node_cache", {}).items():
            if key in data:
                data[key] = value

        return data
    
    # --- Check hostname ---
    def get_hostname_gui(self):
        try:
            return socket.gethostname()
        except Exception as e:
            return f"Error: {e}"

    # --- Reset flag ---
    def reset_run_all_flag(self):
            secuditor_modules.set_scan_mode(run_all=False)
            
    # --- Run full audit ---
    def run_all_clicked(self):
        self.stop_current_run()
        secuditor_modules.set_scan_mode(run_all=True, single=False)
        self.resume_wrap_console_logging()
        self.set_busy_cursor()
        self.lock_main_widgets()
        self._set_audit_progress(0)

        hostname = self.get_hostname_gui()
        
        # --- Main console/log area ---
        console = self.console_output
        console.config(state="normal")
        console.delete("1.0", tk.END)
        console.insert(tk.END, "\n")
        console.insert(tk.END, f"Security Audit Run started on {hostname}\n")
        console.see(tk.END)
        console.config(state="disabled")

        def _append_console(text):
            try:
                if not console.winfo_exists():
                    return
                console.config(state="normal")
                console.insert(tk.END, text)
                console.see(tk.END)
                console.config(state="disabled")
            except tk.TclError:
                pass

        def _safe_append_console(text):
            try:
                self.after(0, lambda t=text: _append_console(t))
            except (tk.TclError, RuntimeError):
                pass
        
        def on_audit_stop():
            try:
                if not self.winfo_exists():
                    return
                self.reset_cursor()      # <-- restore cursor
                self.unlock_main_widgets()
                self._set_audit_progress(None)

                # Restore Treeview blue selection highlight to the hostname root node
                root_children = self.tree.get_children('')
                hostname_node = None
                for item in root_children:
                    if self.tree.item(item, "text") == getattr(self, "hostname", "Unknown Host"):
                        hostname_node = item
                        break
                if hostname_node is None and root_children:
                    hostname_node = root_children[0]
                if hostname_node:
                    self.tree.selection_set(hostname_node)
                    self.tree.focus(hostname_node)
                    self.tree.focus_set()
                    self.tree.see(hostname_node)
                    # simulate click event to display report
                    class Event: pass
                    event = Event()
                    event.x = 1
                    bbox = self.tree.bbox(hostname_node)
                    event.y = bbox[1] if bbox else 0
                    self._on_tree_single_click(event)
            except tk.TclError:
                pass

        def expand_all(tree, item=""):
            try:
                if not tree.winfo_exists():
                    return
                children = tree.get_children(item)
                for child in children:
                    tree.item(child, open=True)
                    expand_all(tree, child)
            except tk.TclError:
                pass

        # --- Audit worker ---
        def worker():
            try:
                self.data_cache.clear()
                self.single_node_cache.clear()
                _clear_all_audit_caches()
                failed_checks = set()
                total = len(self.checks)
                audit_started_at = time.perf_counter()
                self._emit_logfmt("INFO", "audit", "Full Security Audit started", host=hostname, checks=total)

                audit_completed = False

                for i, (key, title, _cat, func) in enumerate(self.checks, start=1):

                    # --- Start module log & dots animation on main thread ---
                    dots_state = {"running": True, "count": 0}
                    check_started_at = time.perf_counter()

                    def start_module_ui(t_name=title, state=dots_state):
                        _append_console(f" -> {t_name}")

                        def _step():
                            if not state["running"] or state["count"] >= 120:
                                return
                            try:
                                if not console.winfo_exists():
                                    return
                                _append_console(".")
                                state["count"] += 1
                                console.after(1000, _step)
                            except tk.TclError:
                                pass

                        _step()

                    try:
                        self.after(0, start_module_ui)
                    except (tk.TclError, RuntimeError):
                        pass

                    # --- Run module with timeout ---
                    result_container = {"result": None, "error": None}

                    def run_module():
                        try:
                            result_container["result"] = func()
                        except Exception as e:
                            result_container["error"] = e

                    t = threading.Thread(target=run_module, daemon=True)
                    t.start()
                    t.join(MODULE_TIMEOUT)
                    check_dur = time.perf_counter() - check_started_at

                    if t.is_alive():
                        _safe_append_console(f" Timeout after {MODULE_TIMEOUT}s\n")
                        self._emit_logfmt(
                            "WARN",
                            "audit",
                            "Check timed out",
                            check=title,
                            err="timeout",
                            dur_s=f"{check_dur:.1f}",
                        )
                        self.single_node_cache.pop(key, None)
                        failed_checks.add(key)
                        module_ok = False
                    else:
                        if result_container["error"]:
                            _safe_append_console(f" Error: {result_container['error']}\n")
                            self._emit_logfmt(
                                "ERROR",
                                "audit",
                                "Check failed",
                                check=title,
                                err=str(result_container["error"]),
                                dur_s=f"{check_dur:.1f}",
                            )
                            self.single_node_cache.pop(key, None)
                            failed_checks.add(key)
                            module_ok = False
                        else:
                            self.data_cache[key] = result_container["result"]
                            self.single_node_cache[key] = result_container["result"]
                            self._emit_logfmt(
                                "OK",
                                "audit",
                                "Check completed",
                                check=title,
                                dur_s=f"{check_dur:.1f}",
                            )
                            module_ok = True

                    def finish_module_ui(state=dots_state, ok=module_ok):
                        state["running"] = False
                        if not ok:
                            return
                        try:
                            if not console.winfo_exists():
                                return
                            console.config(state="normal")
                            if state["count"] == 0:
                                console.insert(tk.END, ".")
                            last_line = console.index("end-1c linestart")
                            console.insert(f"{last_line} lineend", " ✓\n")
                            console.see(tk.END)
                            console.config(state="disabled")
                        except tk.TclError:
                            pass

                    try:
                        self.after(0, finish_module_ui)
                    except (tk.TclError, RuntimeError):
                        pass

                    # Update welcome screen inline progress indicator
                    pct = int(i * 100 / total)

                    try:
                        self.after(0, lambda p=pct: self._set_audit_progress(p))
                    except (tk.TclError, RuntimeError):
                        pass

                else:
                    audit_completed = True

                # --- Assemble final report ---
                if audit_completed:
                    self.reset_run_all_flag()
                    calc_container = {"data": None, "error": None}

                    def run_calculation():
                        try:
                            assembled = self._assemble_data()
                            assembled["_failed_checks"] = set(failed_checks)
                            score, result, breakdown, config, gravity, severity = calculate_score_with_breakdown(assembled)

                            assembled["security_score"] = score
                            assembled["function_result"] = result
                            assembled["gravity_balance"] = gravity
                            assembled["severity_balance"] = severity
                            assembled["score_breakdown"] = breakdown
                            assembled["config_breakdown"] = config

                            calc_container["data"] = assembled

                        except Exception as e:
                            calc_container["error"] = e

                    calc_thread = threading.Thread(target=run_calculation, daemon=True)
                    calc_thread.start()
                    calc_thread.join(CALCULATION_TIMEOUT)

                    if calc_thread.is_alive():
                        _safe_append_console(f"[Calculation timeout after {CALCULATION_TIMEOUT}s]\n")
                        self._emit_logfmt(
                            "WARN",
                            "audit",
                            "Score calculation timed out",
                            err="timeout",
                            timeout_s=CALCULATION_TIMEOUT,
                        )

                        assembled = {}
                        score = 0
                        breakdown = {}
                        config = {}
                        gravity = {}
                        severity = {}
                        result = {}

                    elif calc_container["error"]:
                        _safe_append_console(f"[Calculation error: {calc_container['error']}]\n")
                        self._emit_logfmt(
                            "ERROR",
                            "audit",
                            "Score calculation failed",
                            err=str(calc_container["error"]),
                        )

                        assembled = {}
                        score = 0
                        breakdown = {}
                        config = {}
                        gravity = {}
                        severity = {}
                        result = {}

                    else:
                        assembled = calc_container["data"]
                        score = assembled["security_score"]
                        breakdown = assembled["score_breakdown"]
                        config = assembled["config_breakdown"]
                        gravity = assembled["gravity_balance"]
                        severity = assembled["severity_balance"]
                        result = assembled["function_result"]

                    score_rows = []
                    for reason, points in breakdown.items():
                        score_rows.append({
                            "element": reason,
                            "status": gravity.get(reason, "Unknown"),
                            "reference": config.get(reason, "Default"),
                            "result": result.get(reason, "Unknown"),
                            "severity": severity.get(reason, "Unknown"),
                            "points": points,
                        })

                    report_ts = datetime.now().replace(microsecond=0)
                    formatted_summary = self._build_summary_report(
                        score_rows,
                        hostname=getattr(self, "hostname", hostname),
                        timestamp=report_ts,
                        include_banner=True,
                    )

                    self.data_cache["score_rows"] = score_rows
                    self.data_cache["last_report"] = formatted_summary
                    self.data_cache["security_score"] = score
                    self.data_cache["report_timestamp"] = report_ts

                    audit_dur = time.perf_counter() - audit_started_at
                    self._emit_logfmt(
                        "OK",
                        "audit",
                        "Full Security Audit completed",
                        host=hostname,
                        passed=f"{total - len(failed_checks)}/{total}",
                        dur_s=f"{audit_dur:.1f}",
                    )
            finally:
                self.reset_run_all_flag()
                _clear_all_audit_caches()
                try:
                    self.after(0, self.stop_wrap_console_logging)
                    self.after(0, on_audit_stop)
                    self.after(0, lambda: expand_all(self.tree))
                except (tk.TclError, RuntimeError):
                    self.stop_wrap_console_logging()
        
        threading.Thread(target=worker, daemon=True).start()

    # --- Export node to txt (vertical presentation with headline) ---
    def _export_node_txt(self):
        selected = self.tree.selection()
        node_id = selected[0] if selected else self.tree.focus()
        if not node_id:
            messagebox.showwarning("Export Node", "No node selected.")
            return

        if self.tree.parent(node_id) == '':
            messagebox.showwarning("Export Node", "Cannot export a category node. Select a sub-item.")
            return

        values = self.tree.item(node_id, "values")
        if not values:
            messagebox.showwarning("Export Node", "Selected node has no associated key.")
            return
        key = values[0]

        node_name = self.tree.item(node_id, "text")  # Get the node's display name

        # Check both caches
        node_data = None
        if key in getattr(self, "single_node_cache", {}):
            node_data = self.single_node_cache[key]
        elif key in getattr(self, "data_cache", {}):
            node_data = self.data_cache[key]

        if not node_data or (isinstance(node_data, (dict, list)) and not node_data):
            messagebox.showwarning("Export Node", "Selected node is empty.")
            return

        # Convert to vertical text
        def format_vertical(data, indent=0):
            spacer = '  ' * indent
            if isinstance(data, dict):
                lines = []
                for k, v in data.items():
                    if isinstance(v, (dict, list)):
                        lines.append(f"{spacer}{k}:")
                        lines.append(format_vertical(v, indent + 1))
                    else:
                        lines.append(f"{spacer}{k}: {v}")
                return "\n".join(lines)
            elif isinstance(data, list):
                lines = []
                for i, item in enumerate(data, 1):
                    if isinstance(item, (dict, list)):
                        lines.append(f"{spacer}- Item {i}:")
                        lines.append(format_vertical(item, indent + 1))
                    else:
                        lines.append(f"{spacer}- {item}")
                return "\n".join(lines)
            else:
                return f"{spacer}{data}"

        node_text = format_vertical(node_data).strip()
        if not node_text:
            messagebox.showwarning("Export Node", "Selected node is empty.")
            return

        # --- Add date/time above the headline ---
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        export_text = f"Exported for {self.FQDN} on: {now_str}\n\n{node_name}\n{'=' * len(node_name)}\n\n{node_text}"

        # Ask user where to save
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            title="Export Node"
        )
        if not path:
            return

        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(export_text)
            messagebox.showinfo("Export Node", f"Node saved to {path}")
        except Exception as e:
            messagebox.showerror("Export Node Error", f"Failed to save node: {e}")

    @staticmethod
    def _clip_cell(text, width):
        s = str(text if text is not None else "Unknown").strip()
        if len(s) <= width:
            return s
        return s[: max(1, width - 3)].rstrip() + "..."

    _SUMMARY_MITRE_MAP = {
        "Endpoint Protection": "T1562.001 (Disable or Modify Tools)",
        "Host-based Firewall": "T1562.004 (Windows Host Firewall)",
        "Network Gateway": "T1046 (Network Service Discovery)",
        "Auto Screen Lock": "–",
        "Elevation Prompt": "T1548.002 (Bypass UAC)",
        "Memory Integrity": "T1014 (Kernel / Rootkit)",
        "Boot Security Layer": "T1542.003 (Bootkit)",
        "System Restore": "T1490 (Inhibit System Recovery)",
        "Disk Encryption": "T1005 (Offline Data Access)",
        "LAPS Protection": "T1078.003 (Local Accounts)",
        "Credential Security": "T1003.001 (Credential Dumping)",
        "Domain Settings": "–",
        "Password Policy": "T1110 (Brute Force)",
        "Windows Environment": "T1574.007 (PATH Interception)",
        "Bluetooth Component": "T1011.001 (Exfiltration Over Bluetooth)",
        "PowerShell Remoting": "T1059.001 (Scripting Interpreter)",
        "RPC Print Spooler": "T1210 (Exploitation of Remote Services)",
        "SMBv1 Protocol": "T1210 (Exploitation of Remote Services)",
        "SMBv2 Protocol": "T1021.002 (SMB/Windows Admin Shares)",
        "Network Shares": "T1135 (Network Share Discovery)",
        "FTP Service": "T1071.002 (File Transfer Protocol)",
        "DCOM Service": "T1021.003 (DCOM Remote)",
        "WinRM Service": "T1021.006 (Windows Remote Management)",
        "Remote Desktop": "T1021.001 (Remote Desktop Protocol)",
        "NTLM Configuration": "T1557.001 (NTLM Poisoning)",
        "Proxy Configuration": "T1090 (Proxy)",
        "SSL/TLS Interception": "T1557 (Adversary-in-the-Middle)",
        "Suspicious Activity": "T1055 (Process Injection)",
    }

    @classmethod
    def _build_summary_report(cls, rows, hostname, timestamp, include_banner=True):
        """Render the structured summary report (5 columns with MITRE ATT&CK on Fail)."""
        w_elem, w_stat, w_ref, w_res, w_mitre = 24, 9, 20, 6, 34
        total_w = w_elem + 2 + w_stat + 2 + w_ref + 2 + w_res + 2 + w_mitre  # 101 chars
        sep = " " + ("–" * total_w)

        pass_cnt = sum(1 for r in rows if r.get("result") == "Pass")
        fail_cnt = sum(1 for r in rows if r.get("result") == "Fail")
        na_cnt = sum(1 for r in rows if r.get("result") == "N/A")

        lines = []
        if include_banner:
            ts_str = (
                timestamp.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
                if isinstance(timestamp, datetime)
                else str(timestamp)
            )
            lines.append(
                f" Summary Report – {hostname}  |  {ts_str}  |  Pass: {pass_cnt}   Fail: {fail_cnt}   N/A: {na_cnt}"
            )
            lines.append(sep)

        header = (
            f" {'Security Element':<{w_elem}}  "
            f"{'Status':<{w_stat}}  "
            f"{'Reference':<{w_ref}}  "
            f"{'Result':<{w_res}}  "
            f"{'MITRE ATT&CK (Related Scenarios)':<{w_mitre}}"
        ).rstrip()
        lines.append(header)
        lines.append(sep)

        for r in rows:
            raw_elem = r.get("element", "Unknown")
            raw_res = r.get("result", "Unknown")
            elem = cls._clip_cell(raw_elem, w_elem)
            stat = cls._clip_cell(r.get("status", "Unknown"), w_stat)
            ref = cls._clip_cell(r.get("reference", "Default"), w_ref)
            res = cls._clip_cell(raw_res, w_res)
            mitre_raw = (
                (r.get("mitre") or cls._SUMMARY_MITRE_MAP.get(raw_elem, "–"))
                if raw_res == "Fail"
                else "–"
            )
            mitre = cls._clip_cell(mitre_raw, w_mitre)
            lines.append(
                f" {elem:<{w_elem}}  {stat:<{w_stat}}  {ref:<{w_ref}}  {res:<{w_res}}  {mitre:<{w_mitre}}".rstrip()
            )

        return "\n".join(lines)

    # --- Generate the score breakdown ---
    def generate_scorebreakdown(self):
        """Return the formatted summary report if an audit has been run, otherwise None."""
        hostname = getattr(self, "hostname", "Unknown Host")
        score_rows = self.data_cache.get("score_rows")
        score = self.data_cache.get("security_score", None)
        timestamp = self.data_cache.get("report_timestamp", datetime.now())

        if score is None:
            return None

        if isinstance(score_rows, list) and score_rows:
            return self._build_summary_report(
                score_rows,
                hostname=hostname,
                timestamp=timestamp,
                include_banner=True,
            )

        report_text = self.data_cache.get("last_report", "")
        return report_text.rstrip("\n") if report_text else None

    _SUMMARY_NODE_KEY_MAP = {
        "Endpoint Protection": "Endpoint_Security_Settings",
        "Host-based Firewall": "Endpoint_Security_Settings",
        "Network Gateway": "Gateway_Discovery",
        "Auto Screen Lock": "Endpoint_Security_Settings",
        "Elevation Prompt": "Endpoint_Security_Settings",
        "Memory Integrity": "Endpoint_Security_Settings",
        "Boot Security Layer": "Endpoint_Security_Settings",
        "System Restore": "Endpoint_Security_Settings",
        "Disk Encryption": "Endpoint_Security_Settings",
        "LAPS Protection": "Domain_Settings",
        "Credential Security": "Credential_Integrity",
        "Domain Settings": "Domain_Settings",
        "Password Policy": "Password_Policy",
        "Windows Environment": "Windows_Environment",
        "Bluetooth Component": "Remote_Access_Settings",
        "PowerShell Remoting": "Remote_Access_Settings",
        "RPC Print Spooler": "Remote_Access_Settings",
        "SMBv1 Protocol": "Remote_Access_Settings",
        "SMBv2 Protocol": "Remote_Access_Settings",
        "Network Shares": "Detect_Shared_Folders",
        "FTP Service": "Remote_Access_Settings",
        "DCOM Service": "Remote_Access_Settings",
        "WinRM Service": "Remote_Access_Settings",
        "Remote Desktop": "Remote_Access_Settings",
        "NTLM Configuration": "Domain_Settings",
        "Proxy Configuration": "Proxy_Configuration",
        "SSL/TLS Interception": "SSL/TLS_Interception",
    }

    @staticmethod
    def _html_node_anchor_id(key):
        safe = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(key or "node")).strip("-").lower()
        return f"node-{safe or 'item'}"

    @staticmethod
    def _highlight_html_node_body(key, raw_text):
        """Escape node output safely and apply bold-red highlights matching the GUI view."""
        bracket_marker_nodes = {
            "Endpoint_Security_Settings",
            "Remote_Access_Settings",
            "Domain_Settings",
            "Windows_Environment",
            "Credential_Integrity",
            "OS_Version_Status",
            "Password_Policy",
            "Network_Settings",
            "Proxy_Configuration",
            "SSL/TLS_Interception",
        }
        has_alert = False
        rendered_lines = []
        for line in str(raw_text or "").split("\n"):
            if key in bracket_marker_nodes and "[!]" in line:
                has_alert = True
                parts = line.split("[!]")
                rendered_lines.append(
                    '<span class="alert-mark">[!]</span>'.join(
                        html.escape(part, quote=True) for part in parts
                    )
                )
            elif key == "Detect_Shared_Folders" and ("\u26a0" in line):
                has_alert = True
                out = []
                last = 0
                for m_warn in re.finditer(r"\u26a0\ufe0f?", line):
                    out.append(html.escape(line[last:m_warn.start()], quote=True))
                    out.append(f'<span class="alert-mark">{html.escape(m_warn.group(0), quote=True)}</span>')
                    last = m_warn.end()
                out.append(html.escape(line[last:], quote=True))
                rendered_lines.append("".join(out))
            elif key == "Gateway_Discovery" and line.lstrip().startswith("Management Ports:") and ":" in line:
                colon_idx = line.find(":")
                prefix = html.escape(line[:colon_idx + 1], quote=True)
                val_part = line[colon_idx + 1:]
                chunks = []
                for idx_e, entry in enumerate(val_part.split(",")):
                    sep_txt = "," if idx_e > 0 else ""
                    stripped = entry.strip()
                    if stripped and "exposed" in stripped.lower():
                        has_alert = True
                        lead_len = len(entry) - len(entry.lstrip())
                        trail_len = len(entry) - len(entry.rstrip())
                        lead = html.escape(entry[:lead_len], quote=True)
                        core = html.escape(stripped, quote=True)
                        trail = html.escape(entry[len(entry) - trail_len:] if trail_len else "", quote=True)
                        chunks.append(f'{sep_txt}{lead}<span class="alert-mark">{core}</span>{trail}')
                    else:
                        chunks.append(sep_txt + html.escape(entry, quote=True))
                rendered_lines.append(prefix + "".join(chunks))
            else:
                rendered_lines.append(html.escape(line, quote=True))
        return "\n".join(rendered_lines), has_alert

    def _format_node_for_html(self, value):
        """Convert cached audit node value to clean readable text while omitting internal '_' keys."""
        if isinstance(value, str):
            return value.strip("\n")

        def _fmt_nested(obj, indent=0):
            pad = "  " * indent
            if isinstance(obj, dict):
                out = []
                for k, v in obj.items():
                    if str(k).startswith("_"):
                        continue
                    if isinstance(v, (dict, list)):
                        out.append(f"{pad}{k}:")
                        out.append(_fmt_nested(v, indent + 1))
                    else:
                        out.append(f"{pad}{k}: {v}")
                return "\n".join(out)
            if isinstance(obj, list):
                out = []
                for item in obj:
                    if isinstance(item, (dict, list)):
                        out.append(_fmt_nested(item, indent))
                    else:
                        out.append(f"{pad}- {item}")
                return "\n".join(out)
            return f"{pad}{obj}"

        return _fmt_nested(value).strip("\n")

    def _build_html_report(self, selected_nodes=None, theme_mode=None):
        """Build a self-contained, offline, XSS-safe HTML security report matching Dark/Light theme."""
        active_theme = (theme_mode or getattr(self, "_theme_mode", "dark") or "dark").strip().lower()
        if active_theme not in ("dark", "light"):
            active_theme = "dark"

        hostname = getattr(self, "hostname", "Unknown Host")
        fqdn = getattr(self, "FQDN", hostname) or hostname
        score_rows = self.data_cache.get("score_rows")
        report_text = self.data_cache.get("last_report", "")
        timestamp = self.data_cache.get("report_timestamp", datetime.now())
        if isinstance(timestamp, datetime):
            ts_str = timestamp.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
        else:
            ts_str = str(timestamp)

        rows = score_rows if isinstance(score_rows, list) else []
        pass_cnt = sum(1 for r in rows if r.get("result") == "Pass")
        fail_cnt = sum(1 for r in rows if r.get("result") == "Fail")
        na_cnt = sum(1 for r in rows if r.get("result") == "N/A")
        total_cnt = len(rows)
        eval_cnt = pass_cnt + fail_cnt
        pass_rate_pct = round((pass_cnt / eval_cnt) * 100) if eval_cnt > 0 else 0

        bar_denom = max(1, pass_cnt + fail_cnt + na_cnt)
        pass_w = round((pass_cnt / bar_denom) * 100, 2)
        fail_w = round((fail_cnt / bar_denom) * 100, 2)
        na_w = round(max(0.0, 100.0 - pass_w - fail_w), 2) if na_cnt > 0 else 0.0
        cov_summary_html = (
            f"<strong>{pass_cnt}</strong> of <strong>{eval_cnt}</strong> evaluated controls passed "
            f"(<strong>{pass_rate_pct}%</strong>)"
            if eval_cnt > 0
            else "No evaluated controls"
        )

        directory_label = "Unknown"
        for r in rows:
            if r.get("element") == "Domain Settings" and r.get("reference") not in (None, "", "N/A"):
                directory_label = str(r.get("reference"))
                break

        # Resolve display titles for selected nodes
        title_map = {k: t for k, t, _, _ in getattr(self, "checks", [])}
        selected_set = set(selected_nodes or [])
        included_keys = [
            k for k in self.data_cache.keys()
            if k in selected_set
            and k not in ("last_report", "score_rows", "security_score", "report_timestamp")
        ]
        included_set = set(included_keys)

        # Build Summary Table HTML rows
        summary_rows_html = []
        for r in rows:
            elem = str(r.get("element") or "Unknown")
            stat = str(r.get("status") or "Unknown")
            ref = str(r.get("reference") or "Default")
            res = str(r.get("result") or "Unknown")
            mitre = (
                str(r.get("mitre") or self._SUMMARY_MITRE_MAP.get(elem, "–"))
                if res == "Fail"
                else "–"
            )

            res_key = res.lower() if res in ("Pass", "Fail") else "na"
            row_cls = "row-fail" if res == "Fail" else ("row-na" if res_key == "na" else "row-pass")
            badge_cls = "badge-fail" if res == "Fail" else ("badge-pass" if res == "Pass" else "badge-na")

            node_key = self._SUMMARY_NODE_KEY_MAP.get(elem)
            elem_esc = html.escape(elem, quote=True)
            if node_key and node_key in included_set:
                anchor_id = self._html_node_anchor_id(node_key)
                elem_cell = f'<a class="jump-link" href="#{anchor_id}">{elem_esc}</a>'
            else:
                elem_cell = f'<span class="elem-name">{elem_esc}</span>'

            stat_cls = "status-fail" if res == "Fail" else ("status-na" if res_key == "na" else "")

            summary_rows_html.append(
                f'<tr class="{row_cls}" data-res="{res_key}">'
                f'<td>{elem_cell}</td>'
                f'<td class="{stat_cls}">{html.escape(stat, quote=True)}</td>'
                f'<td class="muted">{html.escape(ref, quote=True)}</td>'
                f'<td><span class="pill {badge_cls}">{html.escape(res, quote=True)}</span></td>'
                f'<td class="muted mitre-cell">{html.escape(mitre, quote=True)}</td>'
                f'</tr>'
            )

        if summary_rows_html:
            summary_section_html = (
                '<div class="table-wrap">'
                '<table class="summary-table">'
                '<thead><tr>'
                '<th>Security Element</th>'
                '<th>Status</th>'
                '<th>Reference</th>'
                '<th>Result</th>'
                '<th>MITRE ATT&amp;CK (Related Scenarios)</th>'
                '</tr></thead>'
                f'<tbody id="summary-tbody">{"".join(summary_rows_html)}</tbody>'
                '</table></div>'
            )
        elif report_text:
            summary_section_html = (
                f'<pre class="node-pre">{html.escape(report_text.strip(), quote=True)}</pre>'
            )
        else:
            summary_section_html = '<p class="muted empty-note">No summary score data available.</p>'

        # Build Detailed Node Sections + Quick Jump Navigation
        nav_pills_html = []
        detail_cards_html = []
        for key in included_keys:
            disp_title = title_map.get(key, key.replace("_", " "))
            anchor_id = self._html_node_anchor_id(key)
            body_plain = self._format_node_for_html(self.data_cache.get(key))
            body_html, has_alert = self._highlight_html_node_body(key, body_plain)
            dot_html = '<span class="nav-dot alert"></span>' if has_alert else '<span class="nav-dot ok"></span>'
            nav_pills_html.append(
                f'<a class="nav-pill" href="#{anchor_id}">{dot_html}{html.escape(disp_title, quote=True)}</a>'
            )
            status_chip = (
                '<span class="pill badge-fail">Alert Detected</span>'
                if has_alert
                else '<span class="pill badge-neutral">Reviewed</span>'
            )
            detail_cards_html.append(
                f'<details id="{anchor_id}" open class="card node-card">'
                f'<summary class="node-summary">'
                f'<div class="node-title-wrap">'
                f'<span class="chev">▾</span>'
                f'<span class="node-title">{html.escape(disp_title, quote=True)}</span>'
                f'</div>'
                f'<div class="node-meta">'
                f'{status_chip}'
                f'<a class="top-link no-print" href="#top" onclick="event.stopPropagation()">↑ Top</a>'
                f'</div>'
                f'</summary>'
                f'<pre class="node-pre">{body_html}</pre>'
                f'</details>'
            )

        quick_nav_html = ""
        if nav_pills_html:
            quick_nav_html = (
                '<section class="card quick-nav no-print">'
                '<div class="quick-nav-label">Included Audit Sections</div>'
                f'<div class="quick-nav-pills">{"".join(nav_pills_html)}</div>'
                '</section>'
            )

        details_block_html = ""
        if detail_cards_html:
            details_block_html = (
                '<section class="details-stack">'
                '<div class="section-bar">'
                '<h2>Detailed Audit Modules</h2>'
                '<div class="section-actions no-print">'
                '<button type="button" class="ctl-btn" onclick="toggleAllDetails(true)">Expand All</button>'
                '<button type="button" class="ctl-btn" onclick="toggleAllDetails(false)">Collapse All</button>'
                '</div>'
                '</div>'
                f'{"".join(detail_cards_html)}'
                '</section>'
            )

        app_name_esc = html.escape(str(self.APP_NAME), quote=True)
        ver_esc = html.escape(str(self.CURRENT_VERSION), quote=True)
        fqdn_esc = html.escape(str(fqdn), quote=True)
        ts_esc = html.escape(ts_str, quote=True)
        dir_esc = html.escape(directory_label, quote=True)
        toggle_label = "Light Mode" if active_theme == "dark" else "Dark Mode"

        return f"""<!DOCTYPE html>
<html lang="en" data-theme="{active_theme}">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{app_name_esc} {ver_esc} — Security Report ({fqdn_esc})</title>
  <style>
    :root {{
      --teal: #00b2a9;
      --teal-bright: #00d1c1;
      --navy: #0b3954;
    }}
    :root[data-theme="dark"] {{
      --bg-page: #0d1117;
      --bg-card: #161b22;
      --bg-card-alt: #1b2028;
      --bg-pre: #11161d;
      --bg-hover: #1f2937;
      --bg-fail-row: rgba(248, 113, 113, 0.08);
      --border: #2e3746;
      --fg-primary: #e6edf3;
      --fg-muted: #9aa5b4;
      --fg-link: #60a5fa;
      --fg-pass: #4ade80;
      --bg-pass: rgba(74, 222, 128, 0.14);
      --border-pass: rgba(74, 222, 128, 0.35);
      --fg-fail: #f87171;
      --bg-fail: rgba(248, 113, 113, 0.15);
      --border-fail: rgba(248, 113, 113, 0.38);
      --fg-warn: #fbbf24;
      --fg-na: #94a3b8;
      --bg-na: rgba(148, 163, 184, 0.14);
      --border-na: rgba(148, 163, 184, 0.28);
      --header-bg: linear-gradient(135deg, #0d2233 0%, #0f3649 55%, #006663 100%);
      --ring-track: #263040;
      --shadow: 0 4px 20px rgba(0, 0, 0, 0.35);
    }}
    :root[data-theme="light"] {{
      --bg-page: #f1f5f9;
      --bg-card: #ffffff;
      --bg-card-alt: #f8fafc;
      --bg-pre: #f8fafc;
      --bg-hover: #f1f5f9;
      --bg-fail-row: rgba(225, 29, 72, 0.05);
      --border: #cbd5e1;
      --fg-primary: #0f172a;
      --fg-muted: #475569;
      --fg-link: #0369a1;
      --fg-pass: #15803d;
      --bg-pass: #dcfce7;
      --border-pass: #86efac;
      --fg-fail: #dc2626;
      --bg-fail: #ffe4e6;
      --border-fail: #fda4af;
      --fg-warn: #b45309;
      --fg-na: #475569;
      --bg-na: #e2e8f0;
      --border-na: #cbd5e1;
      --header-bg: linear-gradient(135deg, #0b3954 0%, #0e4d64 55%, #008c87 100%);
      --ring-track: #e2e8f0;
      --shadow: 0 2px 10px rgba(15, 23, 42, 0.08);
    }}
    * {{ box-sizing: border-box; }}
    html {{ scroll-behavior: smooth; }}
    body {{
      margin: 0;
      padding: 20px 16px 40px;
      background: var(--bg-page);
      color: var(--fg-primary);
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      font-size: 13px;
      line-height: 1.5;
    }}
    .wrap {{
      max-width: 1120px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }}
    .card {{
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: var(--shadow);
      overflow: hidden;
    }}
    .banner {{
      background: var(--header-bg);
      color: #ffffff;
      padding: 18px 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .logo-box {{
      width: 44px;
      height: 44px;
      border-radius: 10px;
      background: rgba(255, 255, 255, 0.14);
      border: 1px solid rgba(255, 255, 255, 0.25);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 18px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }}
    .brand-sub {{
      font-size: 12px;
      color: rgba(255, 255, 255, 0.82);
      margin-top: 2px;
    }}
    .banner-right {{
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 6px;
    }}
    .host-meta {{
      font-size: 12px;
      text-align: right;
      color: rgba(255, 255, 255, 0.9);
      line-height: 1.45;
    }}
    .host-meta span.lbl {{ color: rgba(255, 255, 255, 0.68); }}
    .mono {{ font-family: Consolas, "Cascadia Mono", ui-monospace, monospace; }}
    .banner-actions {{
      display: flex;
      gap: 8px;
      margin-top: 2px;
    }}
    .hdr-btn {{
      background: rgba(255, 255, 255, 0.16);
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.3);
      border-radius: 6px;
      padding: 4px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .hdr-btn:hover {{ background: rgba(255, 255, 255, 0.26); }}
    .kpi-strip {{
      padding: 16px 22px;
      background: var(--bg-card);
    }}
    .cov-head {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 8px;
      font-size: 12px;
    }}
    .cov-title {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--fg-muted);
      font-weight: 700;
    }}
    .cov-bar {{
      height: 10px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--ring-track);
      display: flex;
      gap: 2px;
      margin-bottom: 14px;
    }}
    .seg-pass {{ background: #22c55e; }}
    .seg-fail {{ background: #ef4444; }}
    .seg-na {{ background: #64748b; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(90px, 1fr));
      gap: 12px;
    }}
    .kpi-card {{
      border-radius: 9px;
      padding: 10px 12px;
      text-align: center;
      border: 1px solid var(--border);
      background: var(--bg-card-alt);
    }}
    .kpi-pass {{ background: var(--bg-pass); border-color: var(--border-pass); color: var(--fg-pass); }}
    .kpi-fail {{ background: var(--bg-fail); border-color: var(--border-fail); color: var(--fg-fail); }}
    .kpi-na {{ background: var(--bg-na); border-color: var(--border-na); color: var(--fg-na); }}
    .kpi-num {{ font-size: 20px; font-weight: 700; line-height: 1.15; }}
    .kpi-lbl {{ font-size: 11px; font-weight: 600; margin-top: 2px; opacity: 0.92; }}
    .card-head {{
      padding: 12px 18px;
      background: var(--bg-card-alt);
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}
    .card-head h2 {{ margin: 0; font-size: 14px; font-weight: 700; }}
    .filter-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }}
    .search-input {{
      background: var(--bg-pre);
      color: var(--fg-primary);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 12px;
      width: 210px;
    }}
    .search-input:focus {{ outline: none; border-color: var(--teal); }}
    .ctl-btn {{
      background: var(--bg-card);
      color: var(--fg-primary);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .ctl-btn:hover {{ background: var(--bg-hover); }}
    .ctl-btn.active {{
      background: var(--teal);
      border-color: var(--teal);
      color: #ffffff;
    }}
    .table-wrap {{ overflow-x: auto; }}
    .summary-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
    }}
    .summary-table th {{
      text-align: left;
      padding: 10px 14px;
      background: var(--bg-card-alt);
      color: var(--fg-muted);
      font-weight: 600;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }}
    .summary-table td {{
      padding: 9px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }}
    .summary-table tr:last-child td {{ border-bottom: none; }}
    .summary-table tbody tr:hover {{ background: var(--bg-hover); }}
    .summary-table tbody tr.row-fail {{ background: var(--bg-fail-row); }}
    .summary-table tbody tr.row-na {{ opacity: 0.78; }}
    .elem-name {{ font-weight: 600; }}
    .jump-link {{
      color: var(--fg-link);
      font-weight: 600;
      text-decoration: none;
    }}
    .jump-link:hover {{ text-decoration: underline; }}
    .status-fail {{ color: var(--fg-fail); font-weight: 600; }}
    .status-na, .muted {{ color: var(--fg-muted); }}
    .mitre-cell {{ font-family: Consolas, ui-monospace, monospace; font-size: 11.5px; }}
    .pill {{
      display: inline-block;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      white-space: nowrap;
      border: 1px solid transparent;
    }}
    .badge-pass {{ background: var(--bg-pass); color: var(--fg-pass); border-color: var(--border-pass); }}
    .badge-fail {{ background: var(--bg-fail); color: var(--fg-fail); border-color: var(--border-fail); }}
    .badge-na, .badge-neutral {{ background: var(--bg-na); color: var(--fg-na); border-color: var(--border-na); }}
    .quick-nav {{
      padding: 12px 18px;
    }}
    .quick-nav-label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--fg-muted);
      font-weight: 700;
      margin-bottom: 8px;
    }}
    .quick-nav-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
    }}
    .nav-pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--bg-card-alt);
      border: 1px solid var(--border);
      color: var(--fg-primary);
      text-decoration: none;
      font-size: 12px;
      font-weight: 500;
    }}
    .nav-pill:hover {{ border-color: var(--teal); color: var(--fg-link); }}
    .nav-dot {{ width: 7px; height: 7px; border-radius: 50%; display: inline-block; }}
    .nav-dot.alert {{ background: var(--fg-fail); }}
    .nav-dot.ok {{ background: var(--fg-pass); }}
    .details-stack {{
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .section-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 2px 4px;
    }}
    .section-bar h2 {{ margin: 0; font-size: 15px; font-weight: 700; }}
    .section-actions {{ display: flex; gap: 6px; }}
    .node-card > summary {{ list-style: none; }}
    .node-card > summary::-webkit-details-marker {{ display: none; }}
    .node-summary {{
      padding: 11px 16px;
      background: var(--bg-card-alt);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      cursor: pointer;
      user-select: none;
    }}
    .node-card:not([open]) .node-summary {{ border-bottom: none; }}
    .node-card:not([open]) .chev {{ transform: rotate(-90deg); }}
    .node-title-wrap {{ display: flex; align-items: center; gap: 8px; }}
    .chev {{
      display: inline-block;
      transition: transform 0.15s ease;
      color: var(--fg-muted);
      font-size: 12px;
    }}
    .node-title {{ font-size: 13.5px; font-weight: 700; }}
    .node-meta {{ display: flex; align-items: center; gap: 10px; }}
    .top-link {{
      color: var(--fg-muted);
      text-decoration: none;
      font-size: 11.5px;
      font-weight: 600;
    }}
    .top-link:hover {{ color: var(--fg-link); }}
    .node-pre {{
      margin: 0;
      padding: 14px 16px;
      background: var(--bg-pre);
      color: var(--fg-primary);
      font-family: Consolas, "Cascadia Mono", ui-monospace, monospace;
      font-size: 12px;
      line-height: 1.48;
      overflow-x: auto;
      white-space: pre;
    }}
    .alert-mark {{
      color: var(--fg-fail);
      font-weight: 700;
    }}
    .empty-note {{ padding: 14px 18px; margin: 0; }}
    footer {{
      text-align: center;
      font-size: 11.5px;
      color: var(--fg-muted);
      padding-top: 6px;
    }}
    @media (max-width: 720px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
      .banner-right {{ align-items: flex-start; }}
      .host-meta {{ text-align: left; }}
      .search-input {{ width: 100%; }}
    }}
    @media print {{
      :root, :root[data-theme="dark"], :root[data-theme="light"] {{
        --bg-page: #ffffff;
        --bg-card: #ffffff;
        --bg-card-alt: #f8fafc;
        --bg-pre: #f8fafc;
        --border: #cbd5e1;
        --fg-primary: #0f172a;
        --fg-muted: #475569;
        --fg-link: #0369a1;
        --fg-pass: #15803d;
        --bg-pass: #dcfce7;
        --border-pass: #86efac;
        --fg-fail: #dc2626;
        --bg-fail: #ffe4e6;
        --border-fail: #fda4af;
        --fg-na: #475569;
        --bg-na: #e2e8f0;
        --border-na: #cbd5e1;
        --shadow: none;
      }}
      body {{ padding: 0; background: #ffffff; }}
      .no-print {{ display: none !important; }}
      .card {{ break-inside: avoid; }}
      .node-pre {{ white-space: pre-wrap; word-break: break-word; font-size: 10.5px; }}
    }}
  </style>
</head>
<body>
  <div id="top" class="wrap">
    <header class="card">
      <div class="banner">
        <div class="brand">
          <div class="logo-box" aria-hidden="true">
            <svg viewBox="0 0 36 36" width="28" height="28" fill="none">
              <path d="M18 3L5 8.5V17.5C5 25.4 10.6 31.6 18 34C25.4 31.6 31 25.4 31 17.5V8.5L18 3Z" fill="#00c4bc" stroke="#ffffff" stroke-width="1.5"/>
              <rect x="13" y="16" width="10" height="8.5" rx="2" fill="#0b3954"/>
              <path d="M15 16V13.5C15 11.8 16.3 10.5 18 10.5C19.7 10.5 21 11.8 21 13.5V16" stroke="#0b3954" stroke-width="2.2" stroke-linecap="round"/>
              <circle cx="18" cy="19.8" r="1.3" fill="#ffffff"/>
            </svg>
          </div>
          <div>
            <h1>{app_name_esc} {ver_esc}</h1>
            <div class="brand-sub">Extended Security Audit Report</div>
          </div>
        </div>
        <div class="banner-right">
          <div class="host-meta">
            <div><span class="lbl">Device:</span> <strong class="mono">{fqdn_esc}</strong></div>
            <div><span class="lbl">Generated:</span> <span class="mono">{ts_esc}</span></div>
            <div><span class="lbl">Directory:</span> <span>{dir_esc}</span></div>
          </div>
          <div class="banner-actions no-print">
            <button type="button" id="theme-toggle-btn" class="hdr-btn" onclick="toggleTheme()">{toggle_label}</button>
            <button type="button" class="hdr-btn" onclick="window.print()">Print / PDF</button>
          </div>
        </div>
      </div>

      <div class="kpi-strip">
        <div class="cov-head">
          <span class="cov-title">Audit Results Breakdown</span>
          <span>{cov_summary_html}</span>
        </div>
        <div class="cov-bar" aria-label="Passed {pass_cnt}, Failed {fail_cnt}, N/A {na_cnt}">
          {f'<div class="seg-pass" style="width: {pass_w}%"></div>' if pass_cnt > 0 else ''}
          {f'<div class="seg-fail" style="width: {fail_w}%"></div>' if fail_cnt > 0 else ''}
          {f'<div class="seg-na" style="width: {na_w}%"></div>' if na_cnt > 0 else ''}
        </div>
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-num">{total_cnt}</div>
            <div class="kpi-lbl">Total Controls</div>
          </div>
          <div class="kpi-card kpi-pass">
            <div class="kpi-num">{pass_cnt}</div>
            <div class="kpi-lbl">Passed</div>
          </div>
          <div class="kpi-card kpi-fail">
            <div class="kpi-num">{fail_cnt}</div>
            <div class="kpi-lbl">Failed</div>
          </div>
          <div class="kpi-card kpi-na">
            <div class="kpi-num">{na_cnt}</div>
            <div class="kpi-lbl">N/A</div>
          </div>
        </div>
      </div>
    </header>

    <section class="card">
      <div class="card-head">
        <h2>Summary Report</h2>
        <div class="filter-bar no-print">
          <input id="summary-search" class="search-input" type="text" placeholder="Filter element, reference, MITRE..." oninput="applySummaryFilter()" />
          <button type="button" id="flt-all" class="ctl-btn active" onclick="setSummaryFilter('all')">All</button>
          <button type="button" id="flt-fail" class="ctl-btn" onclick="setSummaryFilter('fail')">Fail ({fail_cnt})</button>
          <button type="button" id="flt-pass" class="ctl-btn" onclick="setSummaryFilter('pass')">Pass ({pass_cnt})</button>
        </div>
      </div>
      {summary_section_html}
    </section>

    {quick_nav_html}
    {details_block_html}

    <footer>Generated offline by {app_name_esc} {ver_esc} for {fqdn_esc} on {ts_esc}</footer>
  </div>

  <script>
    var currentFilter = "all";
    function setSummaryFilter(mode) {{
      currentFilter = mode;
      ["all", "fail", "pass"].forEach(function(m) {{
        var btn = document.getElementById("flt-" + m);
        if (btn) btn.className = (m === mode) ? "ctl-btn active" : "ctl-btn";
      }});
      applySummaryFilter();
    }}
    function applySummaryFilter() {{
      var qEl = document.getElementById("summary-search");
      var q = qEl ? (qEl.value || "").toLowerCase() : "";
      var rows = document.querySelectorAll("#summary-tbody tr");
      rows.forEach(function(tr) {{
        var res = tr.getAttribute("data-res") || "";
        var modeOk = (currentFilter === "all") || (res === currentFilter);
        var textOk = !q || (tr.textContent || "").toLowerCase().indexOf(q) !== -1;
        tr.style.display = (modeOk && textOk) ? "" : "none";
      }});
    }}
    function toggleAllDetails(openState) {{
      document.querySelectorAll("details.node-card").forEach(function(d) {{
        d.open = !!openState;
      }});
    }}
    function toggleTheme() {{
      var root = document.documentElement;
      var next = (root.getAttribute("data-theme") === "dark") ? "light" : "dark";
      root.setAttribute("data-theme", next);
      var btn = document.getElementById("theme-toggle-btn");
      if (btn) btn.textContent = (next === "dark") ? "Light Mode" : "Dark Mode";
    }}
  </script>
</body>
</html>
"""

    def _export_html_report(self, selected_nodes):
        """Prompt for save location and write the self-contained colored HTML report."""
        hostname = getattr(self, "hostname", "Host") or "Host"
        safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", str(hostname)).strip("_") or "Host"
        ts_file = datetime.now().strftime("%Y%m%d_%H%M%S")

        output_path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=f"Secuditor_Report_{safe_host}_{ts_file}.html",
            filetypes=[("HTML Report", "*.html"), ("All Files", "*.*")],
            title="Export HTML Report",
        )
        if not output_path:
            return

        try:
            html_content = self._build_html_report(
                selected_nodes=selected_nodes,
                theme_mode=getattr(self, "_theme_mode", "dark"),
            )
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)

            open_now = messagebox.askyesno(
                "Export Report",
                f"HTML Report saved to:\n{output_path}\n\nOpen report in your default browser?",
                parent=self,
            )
            if open_now:
                webbrowser.open(Path(output_path).resolve().as_uri())
        except Exception as e:
            messagebox.showerror(
                "Export Report",
                f"Failed to save HTML report: {e}",
                parent=self,
            )

    # --- Generate the report (HTML or TXT) via Report Building modal ---
    def generate_full_txt_report(self, selected_nodes=None, report_format="html"):

        if selected_nodes is None:
            p = self._palette()
            win = tk.Toplevel(self, bg=p["bg_chrome"])
            win.withdraw()  # 👈 prevents ghost window

            # Keyboard shortcuts
            win.bind(
                "<Escape>",
                lambda e: win.destroy()
            )

            set_window_icon(win)

            win.title("Report Building")
            win.resizable(False, False)

            # Update main window dimensions
            self.update_idletasks()

            main_x = self.winfo_x()
            main_y = self.winfo_y()
            main_w = self.winfo_width()
            main_h = self.winfo_height()

            # Center over the main window
            panel_width = 280
            panel_height = max(360, main_h - 180)

            x = main_x + (main_w - panel_width) // 2
            y = main_y + (main_h - panel_height) // 2

            win.geometry(f"{panel_width}x{panel_height}+{x}+{y}")

            tk.Label(
                win,
                text="Select nodes to include:\n(Summary report included by default)",
                bg=p["bg_chrome"],
                fg=p["fg_primary"],
                font=("Segoe UI", 10, "bold")
            ).pack(pady=(10, 6))

            # --- Option B: Segmented Format Toggle (HTML / TXT) ---
            fmt_var = tk.StringVar(value="html")
            seg_wrap = tk.Frame(
                win,
                bg=p["bg_surface"],
                highlightthickness=1,
                highlightbackground=p["border"],
                bd=0,
            )
            seg_wrap.pack(fill="x", padx=12, pady=(0, 8))
            seg_wrap.grid_columnconfigure(0, weight=1, uniform="fmt_seg")
            seg_wrap.grid_columnconfigure(1, weight=1, uniform="fmt_seg")

            btn_fmt_html = tk.Button(
                seg_wrap,
                text="HTML (Colored)",
                relief="flat",
                bd=0,
                cursor="hand2",
                font=("Segoe UI", 9, "bold"),
                pady=4,
            )
            btn_fmt_txt = tk.Button(
                seg_wrap,
                text="TXT (Plain)",
                relief="flat",
                bd=0,
                cursor="hand2",
                font=("Segoe UI", 9),
                pady=4,
            )
            btn_fmt_html.grid(row=0, column=0, sticky="ew", padx=(2, 1), pady=2)
            btn_fmt_txt.grid(row=0, column=1, sticky="ew", padx=(1, 2), pady=2)

            vars_dict = {}

            container = tk.Frame(win, bg=p["bg_surface"])
            container.pack(fill="both", expand=True)

            canvas = tk.Canvas(container, bg=p["bg_surface"], highlightthickness=0, bd=0)
            scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview, style="Dark.Vertical.TScrollbar")
            scroll_frame = tk.Frame(canvas, bg=p["bg_surface"])

            scroll_frame.bind(
                "<Configure>",
                lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
            )

            canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
            canvas.configure(yscrollcommand=scrollbar.set)

            canvas.pack(side="left", fill="both", expand=True)
            scrollbar.pack(side="right", fill="y")

            for key in self.data_cache.keys():
                if key in ("last_report", "score_rows", "security_score", "report_timestamp", "Scan_Sensitive_Paths", "Scan_Suspicious_Activity", "Scan_Web_Browsers", "Security_Events", "Windows_Events"):
                    continue

                var = tk.BooleanVar(value=False)
                tk.Checkbutton(
                    scroll_frame,
                    text=key,
                    variable=var,
                    anchor="w",
                    bg=p["bg_surface"],
                    fg=p["fg_primary"],
                    selectcolor=p["bg_control"],
                    activebackground=p["bg_surface"],
                    activeforeground=p["fg_primary"],
                ).pack(
                    fill="x", padx=10, pady=2
                )
                vars_dict[key] = var

            bottom = tk.Frame(win, height=50, bg=p["bg_chrome"])
            bottom.pack(side="bottom", fill="x")

            def select_all():
                for var in vars_dict.values():
                    var.set(True)

            tk.Button(
                bottom,
                text="Select All",
                command=select_all,
                bg=p["dialog_btn_bg"],
                fg=p["fg_primary"],
                activebackground=p["dialog_btn_active_bg"],
                activeforeground=p["fg_primary"],
                relief=p["dialog_btn_relief"],
                bd=p["dialog_btn_bd"],
                font=("Segoe UI", 10)
            ).pack(side="left", padx=(10, 5), pady=10)

            def export():
                selected = [k for k, v in vars_dict.items() if v.get()]
                chosen_fmt = fmt_var.get()
                win.destroy()
                if chosen_fmt == "html":
                    self._export_html_report(selected)
                else:
                    self.generate_full_txt_report(selected, report_format="txt")

            save_btn = tk.Button(
                bottom,
                text="Save HTML",
                command=export,
                bg=p["dialog_btn_bg"],
                fg=p["fg_primary"],
                activebackground=p["dialog_btn_active_bg"],
                activeforeground=p["fg_primary"],
                relief=p["dialog_btn_relief"],
                bd=p["dialog_btn_bd"],
                font=("Segoe UI", 10)
            )
            save_btn.pack(side="right", padx=(5, 10), pady=10)

            def _apply_format_toggle(target_fmt):
                fmt_var.set(target_fmt)
                if target_fmt == "html":
                    btn_fmt_html.configure(
                        bg="#008C87",
                        fg="#FFFFFF",
                        activebackground="#007A76",
                        activeforeground="#FFFFFF",
                        font=("Segoe UI", 9, "bold"),
                    )
                    btn_fmt_txt.configure(
                        bg=p["bg_surface"],
                        fg=p["fg_muted"],
                        activebackground=p["bg_hover"],
                        activeforeground=p["fg_primary"],
                        font=("Segoe UI", 9),
                    )
                    save_btn.configure(text="Save HTML")
                else:
                    btn_fmt_txt.configure(
                        bg="#0078D7",
                        fg="#FFFFFF",
                        activebackground="#0066B8",
                        activeforeground="#FFFFFF",
                        font=("Segoe UI", 9, "bold"),
                    )
                    btn_fmt_html.configure(
                        bg=p["bg_surface"],
                        fg=p["fg_muted"],
                        activebackground=p["bg_hover"],
                        activeforeground=p["fg_primary"],
                        font=("Segoe UI", 9),
                    )
                    save_btn.configure(text="Save TXT")

            btn_fmt_html.configure(command=lambda: _apply_format_toggle("html"))
            btn_fmt_txt.configure(command=lambda: _apply_format_toggle("txt"))
            _apply_format_toggle("html")

            _apply_dark_titlebar(win, dark=(self._theme_mode == "dark"))
            attach_native_modal(self, win)  # 👈 show ONLY when fully ready

            return

        if report_format == "html":
            self._export_html_report(selected_nodes)
            return

        # REPORT GENERATION MODE
        hostname = getattr(self, "hostname", "Unknown Host")
        score = self.data_cache.get("security_score", None)
        report_text = self.data_cache.get("last_report", "")
        timestamp = self.data_cache.get("report_timestamp", datetime.now())

        if isinstance(timestamp, datetime):
            timestamp = timestamp.replace(microsecond=0)
        else:
            timestamp = datetime.now().replace(microsecond=0)

        lines = []

        # --- Header ---
        header_lines = [
            f"{self.APP_NAME} {self.CURRENT_VERSION}\n",
        ]
        if timestamp is not None:
            header_lines.append(
                f"Extended Security Report for Device {self.FQDN} on {timestamp}\n"
            )
        lines.extend(header_lines)

        # --- Summary table (single source of truth) ---
        score_rows = self.data_cache.get("score_rows")
        if isinstance(score_rows, list) and score_rows and score is not None:
            summary_block = self._build_summary_report(
                score_rows,
                hostname=hostname,
                timestamp=timestamp,
                include_banner=True,
            ).lstrip("\n")
            lines.extend(summary_block.splitlines())
        elif report_text:
            lines.extend(report_text.lstrip("\n").splitlines())

        lines.append("")

        # --- Formatting helper ---
        def format_vertical_uniform(data, indent=0):
            spacer = '  ' * indent
            if isinstance(data, dict):
                lines_v = []
                for k, v in data.items():
                    if isinstance(v, (dict, list)):
                        lines_v.append(f"{spacer}{k}:")
                        lines_v.append(format_vertical_uniform(v, indent + 1))
                    else:
                        lines_v.append(f"{spacer}{k}:")
                        lines_v.append(f"{spacer}        {v}")
                return "\n".join(lines_v)

            elif isinstance(data, list):
                lines_v = []
                for item in data:
                    if isinstance(item, (dict, list)):
                        lines_v.append(format_vertical_uniform(item, indent))
                    else:
                        lines_v.append(f"{spacer}- {item}")
                return "\n".join(lines_v)

            else:
                return f"{spacer}{data}"

        # --- FULL REPORT MODULES (FILTERED) ---
        for key, value in self.data_cache.items():

            if selected_nodes is not None and key not in selected_nodes:
                continue

            lines.append("")
            lines.append('–' * len(key))
            lines.append(key)
            lines.append('–' * len(key))
            lines.append(format_vertical_uniform(value))
            lines.append("")

        final_text = "\n".join(lines)

        # --- Save dialog ---
        output_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            title="Export Report"
        )

        if not output_path:
            return

        try:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(final_text)

            messagebox.showinfo(
                "Export Report",
                f"Extended Report Saved as {output_path}"
            )

        except Exception as e:
            messagebox.showerror(
                "Export Report",
                f"Failed to save TXT report: {e}"
            )

    # --- Check report availability ---
    def save_as_txt_clicked(self):
        """
        Save the entire audit report as TXT with hostname, score, verdict, 
        and all module results. Only allowed after security audit.
        """
        # Only allow if full audit has been run
        if not self.data_cache:
            messagebox.showwarning(
                "Attention",
                "No data available yet, please run Security Audit.",
                parent=self
            )
            
            return

        # Call the new full report generator
        self.generate_full_txt_report()

def _parse_standalone_tool_args(argv):
    """Parse optional --tool <name>, --parent-geom <WxH+X+Y>, and --theme <dark|light> CLI flags."""
    tool_name = None
    parent_geom = None
    theme_mode = _get_default_theme_mode()
    i = 0
    while i < len(argv):
        arg = str(argv[i])
        if arg == "--tool" and i + 1 < len(argv):
            tool_name = str(argv[i + 1]).strip().lower()
            i += 2
            continue
        if arg.startswith("--tool="):
            tool_name = arg.split("=", 1)[1].strip().lower()
            i += 1
            continue
        if arg == "--parent-geom" and i + 1 < len(argv):
            parent_geom = str(argv[i + 1]).strip()
            i += 2
            continue
        if arg.startswith("--parent-geom="):
            parent_geom = arg.split("=", 1)[1].strip()
            i += 1
            continue
        if arg == "--theme" and i + 1 < len(argv):
            theme_mode = str(argv[i + 1]).strip().lower()
            i += 2
            continue
        if arg.startswith("--theme="):
            theme_mode = arg.split("=", 1)[1].strip().lower()
            i += 1
            continue
        i += 1
    return tool_name, parent_geom, theme_mode


def _run_standalone_tool(tool_name, parent_geom=None, theme_mode="light"):
    """Run TrafficFlow or LanScanner in a standalone Tk process (no OpSecGUI root)."""
    set_theme_mode(theme_mode)
    if tool_name == "trafficflow":
        win = TrafficFlow(parent=None).run(parent_geom=parent_geom)
        start_tool_theme_listener(win)
        win.mainloop()
        return 0
    if tool_name == "ping":
        win = PingTool(parent=None).run(parent_geom=parent_geom)
        start_tool_theme_listener(win)
        win.mainloop()
        return 0
    if tool_name == "lanscanner":
        # Read-only load from local SQLite OUI cache (avoids concurrent DB writes with parent)
        load_oui_database()
        win = LanScanner(parent=None).run(parent_geom=parent_geom)
        start_tool_theme_listener(win)
        win.mainloop()
        return 0
    if tool_name == "wifiaudit":
        load_oui_database()
        win = WifiAuditor(parent=None).run(parent_geom=parent_geom)
        start_tool_theme_listener(win)
        win.mainloop()
        return 0
    if tool_name == "filecheck":
        win = FileChecker(parent=None).run(parent_geom=parent_geom)
        start_tool_theme_listener(win)
        win.mainloop()
        return 0
    return 2


# ===== MAIN =====
# --- Run Program ---
if __name__ == "__main__":
    _tool_name, _parent_geom, _theme_mode = _parse_standalone_tool_args(sys.argv[1:])
    if _tool_name is not None:
        sys.exit(_run_standalone_tool(_tool_name, parent_geom=_parent_geom, theme_mode=_theme_mode))
    app = OpSecGUI()
    app.mainloop()
