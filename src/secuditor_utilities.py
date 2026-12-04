# Secuditor Toolbar Utilities – Copyright (c) 2026 Menahem Levinski

# ===== THEME CONSTANTS & HELPERS (DARK / LIGHT) =====
DARK_BG_CHROME = "#1B2028"
DARK_BG_SURFACE = "#11161D"
DARK_BG_CONTROL = "#232A35"
DARK_BG_HOVER = "#2C3544"
DARK_BG_SELECT = "#24426B"
DARK_BORDER = "#2E3746"
DARK_FG_PRIMARY = "#E6EDF3"
DARK_FG_MUTED = "#9AA5B4"
DARK_FG_ACCENT = "#60A5FA"

THEMES = {
    "dark": {
        "bg_chrome": DARK_BG_CHROME,
        "bg_surface": DARK_BG_SURFACE,
        "bg_control": DARK_BG_CONTROL,
        "bg_hover": DARK_BG_HOVER,
        "bg_select": DARK_BG_SELECT,
        "bg_disabled": "#1D2430",
        "border": DARK_BORDER,
        "fg_primary": DARK_FG_PRIMARY,
        "fg_muted": DARK_FG_MUTED,
        "fg_disabled": "#5A6577",
        "fg_select": "#FFFFFF",
        "fg_accent": DARK_FG_ACCENT,
        "btn_relief": "flat",
        "dialog_btn_bg": DARK_BG_CONTROL,
        "dialog_btn_active_bg": DARK_BG_HOVER,
        "dialog_btn_relief": "flat",
        "dialog_btn_bd": 1,
    },
    "light": {
        "bg_chrome": "#F0F0F0",
        "bg_surface": "#FFFFFF",
        "bg_control": "#E6E6E6",
        "bg_hover": "#D3D3D3",
        "bg_select": "#0078D7",
        "bg_disabled": "#E8E8E8",
        "border": "#C8C8C8",
        "fg_primary": "#000000",
        "fg_muted": "#555555",
        "fg_disabled": "#888888",
        "fg_select": "#FFFFFF",
        "fg_accent": "#0078D7",
        "btn_relief": "groove",
        "dialog_btn_bg": "#F0F0F0",
        "dialog_btn_active_bg": "#F0F0F0",
        "dialog_btn_relief": "raised",
        "dialog_btn_bd": 2,
    },
}

_CURRENT_THEME_MODE = "light"


def set_theme_mode(mode: str):
    """Set active UI theme ('dark' or 'light') for utility windows and modals."""
    global _CURRENT_THEME_MODE
    _CURRENT_THEME_MODE = "light" if str(mode).strip().lower() == "light" else "dark"


def get_theme_mode() -> str:
    return _CURRENT_THEME_MODE


def _get_palette(mode=None):
    key = _CURRENT_THEME_MODE if mode is None else ("light" if str(mode).strip().lower() == "light" else "dark")
    return THEMES[key]


_WIN32_UI_DLLS = None


def _get_win32_ui_dlls():
    """Return private, explicitly-typed (user32, dwmapi) WinDLL instances safe on x64/ARM64."""
    global _WIN32_UI_DLLS
    if _WIN32_UI_DLLS is not None:
        return _WIN32_UI_DLLS
    import ctypes
    from ctypes import wintypes

    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    user32 = ctypes.WinDLL(os.path.join(sys32, "user32.dll"))
    dwmapi = ctypes.WinDLL(os.path.join(sys32, "dwmapi.dll"))

    user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetAncestor.restype = wintypes.HWND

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


def _apply_dark_titlebar(window, dark=None):
    """Apply Windows 10/11 dark or light title bar before first paint (with Win11 caption color & Win10 repaint)."""
    if sys.platform != "win32":
        return
    use_dark = (_CURRENT_THEME_MODE == "dark") if dark is None else bool(dark)
    try:
        import ctypes
        from ctypes import wintypes

        window.update_idletasks()
        user32, dwmapi = _get_win32_ui_dlls()
        raw_hwnd = int(window.winfo_id())
        hwnd = user32.GetAncestor(wintypes.HWND(raw_hwnd), 2) or raw_hwnd
        val_dark = ctypes.c_int(1 if use_dark else 0)
        for attr in (20, 19):
            res = dwmapi.DwmSetWindowAttribute(
                wintypes.HWND(hwnd),
                wintypes.DWORD(attr),
                ctypes.byref(val_dark),
                ctypes.sizeof(val_dark),
            )
            if res == 0:
                break
        if use_dark:
            # Windows 11 exact caption (#1B2028) & text (#E6EDF3) colors (COLORREF = 0x00BBGGRR)
            caption_bgr = ctypes.c_uint(0x0028201B)
            text_bgr = ctypes.c_uint(0x00F3EDE6)
        else:
            # DWMWA_COLOR_DEFAULT (0xFFFFFFFF) restores native Windows 11 light caption & text
            caption_bgr = ctypes.c_uint(0xFFFFFFFF)
            text_bgr = ctypes.c_uint(0xFFFFFFFF)
        dwmapi.DwmSetWindowAttribute(wintypes.HWND(hwnd), wintypes.DWORD(35), ctypes.byref(caption_bgr), 4)
        dwmapi.DwmSetWindowAttribute(wintypes.HWND(hwnd), wintypes.DWORD(36), ctypes.byref(text_bgr), 4)
        if window.winfo_ismapped():
            WM_NCACTIVATE = 0x0086
            SWP_FLAGS = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020
            user32.SendMessageW(wintypes.HWND(hwnd), WM_NCACTIVATE, 0, 0)
            user32.SendMessageW(wintypes.HWND(hwnd), WM_NCACTIVATE, 1, 0)
            user32.SetWindowPos(wintypes.HWND(hwnd), None, 0, 0, 0, 0, SWP_FLAGS)
    except Exception:
        pass


def _configure_dark_ttk_styles(window, mode=None):
    """Configure dark or light clam ttk styles for TrafficFlow, LanScanner, NAT Status, and SpeedTest."""
    p = _get_palette(mode)
    try:
        style = ttk.Style(window)
        style.theme_use("clam")
        style.configure("TFrame", background=p["bg_chrome"])
        style.configure("TLabel", background=p["bg_chrome"], foreground=p["fg_primary"], font=("Segoe UI", 9))
        style.configure(
            "TButton",
            background=p["bg_control"],
            foreground=p["fg_primary"],
            bordercolor=p["border"],
            lightcolor=p["bg_control"],
            darkcolor=p["bg_control"],
            focuscolor=p["bg_hover"],
            padding=(10, 4),
        )
        style.map(
            "TButton",
            background=[("disabled", p["bg_chrome"]), ("pressed", p["bg_select"]), ("active", p["bg_hover"])],
            foreground=[("disabled", p["fg_disabled"]), ("pressed", p["fg_select"])],
            bordercolor=[("active", p["fg_accent"])],
        )
        style.configure(
            "TEntry",
            fieldbackground=p["bg_surface"],
            foreground=p["fg_primary"],
            insertcolor=p["fg_primary"],
            bordercolor=p["border"],
            lightcolor=p["border"],
            darkcolor=p["border"],
        )
        style.map(
            "TEntry",
            fieldbackground=[("disabled", p["bg_disabled"])],
            foreground=[("disabled", p["fg_muted"])],
            bordercolor=[("focus", p["fg_accent"])],
        )
        style.configure("TSeparator", background=p["border"])
        style.configure(
            "Vertical.TScrollbar",
            background=p["bg_control"],
            troughcolor=p["bg_surface"],
            bordercolor=p["bg_surface"],
            arrowcolor=p["fg_muted"],
            lightcolor=p["bg_control"],
            darkcolor=p["bg_control"],
        )
        style.map(
            "Vertical.TScrollbar",
            background=[("active", p["bg_hover"]), ("pressed", p["bg_select"])],
        )
        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=p["bg_surface"],
            background=p["fg_accent"],
            bordercolor=p["border"],
            lightcolor=p["fg_accent"],
            darkcolor=p["fg_accent"],
        )
    except Exception:
        pass

import io
import os
import re
import sys
import time
import uuid
import socket
import logging
import platform
import queue
import ipaddress
import subprocess
import threading
import tkinter as tk
import concurrent.futures

from typing import List, Dict, Iterable, Optional
from tkinter import ttk, filedialog, messagebox

import psutil
import requests
import secuditor_loader
from secuditor_loader import load_app_config, get_config_value

# Sync initial theme mode from data/configuration.json (with safe 'light' fallback)
set_theme_mode(get_config_value("app", "default_theme", "light"))

# --- Speed Test ---
TEST_FILE_URL = "https://test.secuditor.com/speedtest.png"
THREADS = 4
REPEATS = 8

# ======= LAN scanning configs =======
# Default common ports to check quickly
COMMON_PORTS_TCP = [20, 21, 22, 23, 79, 80, 389, 443, 445, 636, 989, 990, 1080, 1433, 1434, 1521, 2222, 2375, 2376, 2049, 5601, 3306, 3389, 5432, 5060, 5061, 5900, 5985, 5986, 6379, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9001, 9042, 10000, 10443, 27017, 30015]

COMMON_PORTS_UDP = [53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 500, 514, 520, 1900, 3478, 4500, 5353, 5683, 11211, 27015]

# OS detection
IS_WINDOWS = platform.system().lower().startswith("win")

_oui_vendor_cache = None

# Windows-specific flags to hide console windows for subprocess children
if IS_WINDOWS:
    WINDOWS_CREATE_NO_WINDOW = 0x08000000
    try:
        STARTUPINFO = subprocess.STARTUPINFO()
        STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        STARTUPINFO.wShowWindow = subprocess.SW_HIDE
    except Exception:
        STARTUPINFO = None
else:
    WINDOWS_CREATE_NO_WINDOW = 0
    STARTUPINFO = None

# --- Data path ---
def resource_path(relative_path):
    """ Get absolute path to resource (works in .py and in PyInstaller EXE) """
    if hasattr(sys, '_MEIPASS'):  # PyInstaller sets this attr
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), relative_path)

# --- Set Tk window icon with fallback ---
def set_window_icon(window):
    try:
        # Preferred: use the bundled .ico
        ico_path = resource_path("icon.ico")
        if isinstance(window, tk.Tk):
            window.iconbitmap(default=ico_path)
        window.iconbitmap(ico_path)
    except Exception:
        # Fallback: use the PNG when running unbundled
        try:
            from tkinter import PhotoImage
            photo = PhotoImage(file=resource_path("secuditor_icon.png"))
            window._icon_photo = photo  # keep reference so Tk doesn't GC the image
            window.iconphoto(False, photo)
        except Exception:
            pass  # Silent fail if no icon found

# --- Native Windows modal helper (replaces Tk grab_set to prevent minimize/restore deadlocks) ---
def attach_native_modal(parent, dialog):
    """
    Make `dialog` modal over `parent` using native Win32 owner disabling
    (transient + EnableWindow on GA_ROOT) instead of Tk's grab_set(),
    preventing Windows minimize/restore (Win+D / taskbar) deadlocks.
    Falls back to grab_set() on non-Windows platforms.
    """
    try:
        dialog.transient(parent)
    except tk.TclError:
        pass

    try:
        dialog.update_idletasks()
        _apply_dark_titlebar(dialog)
        dialog.deiconify()
        dialog.lift()
        dialog.focus_force()
    except tk.TclError:
        return

    if not IS_WINDOWS:
        try:
            dialog.grab_set()
        except tk.TclError:
            pass
        return

    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL(_system_exe("user32.dll"), use_last_error=True)

        get_ancestor = user32.GetAncestor
        get_ancestor.argtypes = [wintypes.HWND, wintypes.UINT]
        get_ancestor.restype = wintypes.HWND

        enable_window = user32.EnableWindow
        enable_window.argtypes = [wintypes.HWND, wintypes.BOOL]
        enable_window.restype = wintypes.BOOL

        set_foreground = user32.SetForegroundWindow
        set_foreground.argtypes = [wintypes.HWND]
        set_foreground.restype = wintypes.BOOL

        parent.update_idletasks()
        GA_ROOT = 2
        parent_hwnd = get_ancestor(int(parent.winfo_id()), GA_ROOT) or int(parent.winfo_id())
    except Exception:
        try:
            dialog.grab_set()
        except tk.TclError:
            pass
        return

    # Ref-count per parent so nested modals cannot re-enable the parent prematurely
    parent._native_modal_count = getattr(parent, "_native_modal_count", 0) + 1
    released = [False]

    def _release_parent(restore_focus=True):
        if released[0]:
            return
        released[0] = True
        remaining = max(getattr(parent, "_native_modal_count", 1) - 1, 0)
        parent._native_modal_count = remaining
        if remaining == 0:
            try:
                enable_window(parent_hwnd, True)
            except Exception:
                pass
            if restore_focus:
                try:
                    if parent.winfo_exists() and parent.state() != "iconic":
                        parent.lift()
                        set_foreground(parent_hwnd)
                        parent.focus_force()
                except Exception:
                    pass

    # Wrap dialog.destroy so parent is re-enabled BEFORE the dialog HWND disappears
    # (prevents Windows from dropping foreground focus to a background window).
    orig_destroy = dialog.destroy

    def _safe_destroy():
        _release_parent(restore_focus=True)
        orig_destroy()

    dialog.destroy = _safe_destroy

    # Route default X-button close through _safe_destroy unless dialog already set a custom handler
    try:
        if not dialog.protocol("WM_DELETE_WINDOW"):
            dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
    except tk.TclError:
        pass

    # Failsafe if dialog is destroyed via any other path
    def _on_destroy(event):
        if event.widget is dialog:
            _release_parent(restore_focus=True)

    dialog.bind("<Destroy>", _on_destroy, add="+")

    # Disable parent only AFTER dialog is visible and cleanup hooks are armed
    try:
        enable_window(parent_hwnd, False)
    except Exception:
        _release_parent(restore_focus=False)

def _system_exe(name: str) -> str:
    """Resolve a Windows built-in executable or DLL from System32 to prevent CWD/PATH hijacking."""
    if not IS_WINDOWS or not name or os.path.isabs(name):
        return name
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    if name.lower() in ("powershell", "powershell.exe"):
        ps_path = os.path.join(sys32, "WindowsPowerShell", "v1.0", "powershell.exe")
        if os.path.isfile(ps_path):
            return ps_path
    base = os.path.basename(name)
    names_to_try = [name] if "." in base else [f"{name}.exe", f"{name}.cmd"]
    for directory in (sys32, os.path.join(sys32, "wbem")):
        for candidate_name in names_to_try:
            candidate = os.path.join(directory, candidate_name)
            if os.path.isfile(candidate):
                return candidate
    return name

def _safe_subproc_env(extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ)
    if IS_WINDOWS:
        env.setdefault("NoDefaultCurrentDirectoryInExePath", "1")
    if extra_env:
        env.update(extra_env)
    return env

def _subproc_kwargs_hide_window() -> dict:
    if IS_WINDOWS:
        kwargs = {"creationflags": WINDOWS_CREATE_NO_WINDOW}
        if STARTUPINFO is not None:
            kwargs["startupinfo"] = STARTUPINFO
        return kwargs
    return {}

def _run_check_output(cmd, shell=False, **kwargs) -> str:
    if isinstance(cmd, (list, tuple)) and cmd and not shell:
        cmd = [_system_exe(str(cmd[0])), *cmd[1:]]
    base_kwargs = {"text": True, "encoding": "utf-8", "errors": "ignore", "shell": shell}
    if "env" not in kwargs:
        base_kwargs["env"] = _safe_subproc_env()
    base_kwargs.update(_subproc_kwargs_hide_window())
    base_kwargs.update(kwargs)
    return subprocess.check_output(cmd, **base_kwargs)


def is_shadow_admin_profile() -> bool:
    """
    Read-only detection of Windows 11 26H Administrator Protection / isolated elevated profile.
    Returns True when the current process is elevated and either:
      1. TypeOfAdminApprovalMode == 2 (Windows Administrator Protection shadow-admin isolation), or
      2. The active interactive console session user differs from the current elevated process user.
    Strictly observational: never attempts token impersonation or profile-isolation bypass.
    """
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes
        import winreg

        shell32 = ctypes.WinDLL(_system_exe("shell32.dll"))
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        if not bool(shell32.IsUserAnAdmin()):
            return False

        # Signal 1: Windows 11 26H Administrator Protection policy (TypeOfAdminApprovalMode == 2)
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                mode_val, _ = winreg.QueryValueEx(key, "TypeOfAdminApprovalMode")
                if int(mode_val) == 2:
                    return True
        except (FileNotFoundError, OSError, ValueError, TypeError):
            pass

        # Signal 2: Active console session username differs from current elevated process username
        kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"))
        kernel32.WTSGetActiveConsoleSessionId.argtypes = []
        kernel32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD

        wtsapi32 = ctypes.WinDLL(_system_exe("wtsapi32.dll"))
        wtsapi32.WTSQuerySessionInformationW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(wintypes.DWORD),
        ]
        wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wtsapi32.WTSFreeMemory.restype = None

        session_id = kernel32.WTSGetActiveConsoleSessionId()
        if session_id != 0xFFFFFFFF:
            buf = wintypes.LPWSTR()
            bytes_ret = wintypes.DWORD(0)
            WTS_USER_NAME = 5
            if wtsapi32.WTSQuerySessionInformationW(
                None, session_id, WTS_USER_NAME, ctypes.byref(buf), ctypes.byref(bytes_ret)
            ):
                try:
                    console_user = (buf.value or "").strip()
                finally:
                    if buf:
                        wtsapi32.WTSFreeMemory(buf)
                proc_user = (os.environ.get("USERNAME") or "").strip()
                if console_user and proc_user and console_user.casefold() != proc_user.casefold():
                    return True
    except Exception:
        pass
    return False


def load_oui_database(force_reload: bool = False):
    """Load OUI vendor mappings from the local SQLite cache."""
    global _oui_vendor_cache

    if force_reload or _oui_vendor_cache is None:
        _oui_vendor_cache = secuditor_loader.load_oui_cache()

        if _oui_vendor_cache:
            logging.info(
                f"[+] OUI database loaded successfully "
                f"({len(_oui_vendor_cache):,} vendor mappings)."
            )
        else:
            logging.warning(
                "[!] OUI database is empty or unavailable."
            )

    return _oui_vendor_cache

def get_default_interface_and_ip():
    """Detect the default network interface name and its local IPv4 address."""
    interface = None
    local_ip = None

    try:
        interfaces = psutil.net_if_addrs()

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        except Exception:
            pass
        finally:
            s.close()

        if local_ip:
            for name, addrs in interfaces.items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address == local_ip:
                        interface = name
                        break
                if interface:
                    break
    except Exception:
        pass

    return interface, local_ip

VPN_INTERFACE_KEYWORDS = (
    "vpn",
    "ppp",
    "tap",
    "tun",
    "wireguard",
    "anyconnect",
    "forti",
    "globalprotect",
    "tailscale",
    "zerotier",
    "openvpn",
    "nordlynx",
    "protonvpn",
    "mullvad",
)


def _is_vpn_interface_name(
    name: Optional[str],
    keywords: Iterable[str] = VPN_INTERFACE_KEYWORDS,
) -> bool:
    """Return True if an interface name matches known VPN/tunnel adapter keywords."""
    if not name:
        return False
    lname = name.lower()
    return any(k in lname for k in keywords)


def get_ipv4_default_gateways() -> List[Dict[str, Optional[str]]]:
    """Return active IPv4 default gateway entries as {gateway, interface_ip, metric}."""
    entries: List[Dict[str, Optional[str]]] = []
    seen_gateways = set()

    def _add_entry(gw: str, iface_ip: Optional[str] = None, metric: Optional[int] = None):
        gw = gw.strip()
        try:
            ip_obj = ipaddress.IPv4Address(gw)
        except ValueError:
            return
        if ip_obj.is_unspecified or ip_obj.is_loopback:
            return
        gw_str = str(ip_obj)
        if gw_str in seen_gateways:
            return
        seen_gateways.add(gw_str)
        entries.append({"gateway": gw_str, "interface_ip": iface_ip, "metric": metric})

    if IS_WINDOWS:
        try:
            route_out = _run_check_output(["route", "print", "-4", "0.0.0.0"], shell=False)
            route_rows = []
            for line in route_out.splitlines():
                m = re.match(
                    r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$",
                    line,
                )
                if m:
                    gw, iface_ip, metric = m.group(1), m.group(2), int(m.group(3))
                    route_rows.append((metric, gw, iface_ip))
            for metric, gw, iface_ip in sorted(route_rows, key=lambda r: r[0]):
                _add_entry(gw, iface_ip=iface_ip, metric=metric)
        except Exception:
            pass

        if not entries:
            try:
                ipcfg_out = _run_check_output(["ipconfig"], shell=False)
                collecting = False
                for raw_line in ipcfg_out.splitlines():
                    line = raw_line.strip()
                    if "Default Gateway" in line and ":" in line:
                        collecting = True
                        _add_entry(line.split(":", 1)[-1])
                    elif collecting:
                        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", line):
                            _add_entry(line)
                        else:
                            collecting = False
            except Exception:
                pass
    else:
        try:
            route_out = _run_check_output(["ip", "-4", "route", "show", "default"], shell=False)
            for line in route_out.splitlines():
                m = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    _add_entry(m.group(1))
        except Exception:
            pass

    return entries


def guess_subnet(ip: Optional[str], mask_bits: int = 24, default=None):
    if not ip:
        return default
    try:
        return ipaddress.ip_network(f"{ip}/{mask_bits}", strict=False)
    except Exception:
        return default

def _bring_window_to_front(win) -> bool:
    if win is None:
        return False
    try:
        if win.winfo_exists():
            win.deiconify()
            win.lift()
            win.focus_force()
            return True
    except tk.TclError:
        pass
    return False

def _create_centered_tool_window(parent, title: str, width: int = 1024, height: int = 500, parent_geom: Optional[str] = None):
    p = _get_palette()
    if parent is None:
        win = tk.Tk()
    else:
        win = tk.Toplevel(parent)
    win.withdraw()
    win.configure(bg=p["bg_chrome"])
    _configure_dark_ttk_styles(win)
    set_window_icon(win)
    win.title(title)
    win.resizable(False, False)

    win.update_idletasks()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()

    if parent is not None:
        parent.update_idletasks()
        pw = parent.winfo_width()
        ph = parent.winfo_height()
        if pw > 0:
            width = min(pw, sw)
        x = parent.winfo_x()
        if hasattr(parent, "report_output") and parent.report_output.winfo_exists():
            y = parent.report_output.winfo_rooty() - 4
        else:
            y = parent.winfo_y() + (ph - height) // 2
    else:
        m = re.fullmatch(r"(\d{1,5})x(\d{1,5})([+-]\d{1,5})([+-]\d{1,5})", str(parent_geom or "").strip())
        if m:
            pw, ph, px, py = (int(m.group(i)) for i in range(1, 5))
            if pw > 0:
                width = min(pw, sw)
            if ph > 0:
                height = min(ph, sh)
            x = px
            y = py
        else:
            width = min(width, sw)
            x = (sw - width) // 2
            y = (sh - height) // 2

    x = max(0, min(x, max(0, sw - width)))
    y = max(0, min(y, max(0, sh - height)))

    win.geometry(f"{width}x{height}+{x}+{y}")
    return win

def _parse_log_cli_args():
    log_level = logging.DEBUG if "--debug" in sys.argv else logging.INFO
    log_file = None
    if "--log" in sys.argv:
        idx = sys.argv.index("--log")
        log_file = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "scan.log"
    return log_level, log_file

def apply_tool_window_theme(win, mode):
    """Apply 'dark' or 'light' theme live to an open TrafficFlow or LanScanner window."""
    set_theme_mode(mode)
    p = _get_palette()
    is_dark = get_theme_mode() == "dark"
    try:
        if not win.winfo_exists():
            return
        win.configure(bg=p["bg_chrome"])
        _configure_dark_ttk_styles(win)
        for parts in getattr(win, "_theme_log_parts", ()):
            outer, log_frame, txt, context_menu = parts
            try:
                outer.configure(
                    bg=p["border"],
                    highlightbackground=p["border"],
                    highlightcolor=p["border"],
                )
                log_frame.configure(bg=p["bg_surface"])
                txt.configure(
                    bg=p["bg_surface"],
                    fg=p["fg_primary"],
                    insertbackground=p["fg_primary"],
                    selectbackground=p["bg_select"],
                    selectforeground=p["fg_select"],
                )
                context_menu.configure(
                    bg=p["bg_control"],
                    fg=p["fg_primary"],
                    activebackground=p["bg_select"],
                    activeforeground=p["fg_select"],
                )
            except tk.TclError:
                pass
        _apply_dark_titlebar(win, dark=is_dark)
    except tk.TclError:
        pass


def start_tool_theme_listener(win):
    """Listen on stdin pipe for live 'THEME:<dark|light>' commands from the parent GUI."""
    stdin_obj = getattr(sys, "stdin", None)
    if stdin_obj is None:
        return
    try:
        if getattr(stdin_obj, "closed", False) or stdin_obj.isatty():
            return
    except Exception:
        return

    stream = getattr(stdin_obj, "buffer", stdin_obj)

    def _reader():
        while True:
            try:
                raw = stream.readline()
            except Exception:
                break
            if not raw:
                break
            try:
                line = raw.decode("ascii", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
                line = line.strip()
                if line.upper().startswith("THEME:"):
                    new_mode = line.split(":", 1)[1].strip().lower()
                    if new_mode in ("dark", "light"):
                        win.after(0, lambda m=new_mode: apply_tool_window_theme(win, m))
            except (tk.TclError, RuntimeError):
                break
            except Exception:
                continue

    threading.Thread(target=_reader, daemon=True, name="Tool-ThemeListener").start()


def _create_scrolled_log_text(parent) -> tk.Text:
    p = _get_palette()
    outer = tk.Frame(
        parent,
        bg=p["border"],
        bd=0,
        highlightthickness=1,
        highlightbackground=p["border"],
        highlightcolor=p["border"],
    )
    outer.pack(fill="both", expand=True, padx=10, pady=10)

    log_frame = tk.Frame(outer, bg=p["bg_surface"], bd=0)
    log_frame.pack(fill="both", expand=True)

    txt = tk.Text(
        log_frame,
        width=90,
        height=22,
        state="disabled",
        bg=p["bg_surface"],
        fg=p["fg_primary"],
        insertbackground=p["fg_primary"],
        selectbackground=p["bg_select"],
        selectforeground=p["fg_select"],
        bd=0,
        highlightthickness=0,
        padx=6,
        pady=4,
    )
    scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=txt.yview)
    txt.pack(side="left", fill="both", expand=True)
    scrollbar.pack_forget()

    def update_scrollbar(*args):
        scrollbar.set(*args)
        first, last = float(args[0]), float(args[1])
        if first <= 0.0 and last >= 1.0:
            scrollbar.pack_forget()
        elif not scrollbar.winfo_ismapped():
            scrollbar.pack(side="right", fill="y")

    txt.configure(yscrollcommand=update_scrollbar)

    context_menu = tk.Menu(
        txt,
        tearoff=0,
        bg=p["bg_control"],
        fg=p["fg_primary"],
        activebackground=p["bg_select"],
        activeforeground=p["fg_select"],
    )

    def copy_text():
        try:
            selected_text = txt.get("sel.first", "sel.last")
            txt.clipboard_clear()
            txt.clipboard_append(selected_text)
        except tk.TclError:
            pass

    def select_all_text():
        txt.configure(state="normal")
        txt.tag_add("sel", "1.0", "end")
        txt.configure(state="disabled")
        txt.focus_set()

    context_menu.add_command(label="Copy", command=copy_text)
    context_menu.add_command(label="Select All", command=select_all_text)

    def show_context_menu(event):
        try:
            context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            context_menu.grab_release()

    txt.bind("<Button-3>", show_context_menu)
    try:
        top = parent.winfo_toplevel()
        if not hasattr(top, "_theme_log_parts"):
            top._theme_log_parts = []
        top._theme_log_parts.append((outer, log_frame, txt, context_menu))
    except tk.TclError:
        pass
    return txt

class _ThreadSafeLogBuffer:
    """Thread-safe drop-in StringIO buffer for concurrent StreamHandler writes and UI exports."""
    def __init__(self):
        self._lock = threading.Lock()
        self._buf = io.StringIO()

    def write(self, s: str) -> int:
        with self._lock:
            return self._buf.write(s)

    def flush(self):
        with self._lock:
            self._buf.flush()

    def getvalue(self) -> str:
        with self._lock:
            return self._buf.getvalue()

    def clear(self):
        with self._lock:
            self._buf.seek(0)
            self._buf.truncate(0)

    def seek(self, pos: int, whence: int = 0) -> int:
        with self._lock:
            return self._buf.seek(pos, whence)

    def truncate(self, size: Optional[int] = None) -> int:
        with self._lock:
            return self._buf.truncate(size)

class _QueueTextLogHandler(logging.Handler):
    """Thread-safe logging handler that pushes formatted lines to a Queue (no Tk calls off-thread)."""
    def __init__(self, ui_queue: "queue.Queue"):
        super().__init__()
        self.ui_queue = ui_queue
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record):
        try:
            msg = self.format(record)
            self.ui_queue.put(("log", msg))
        except Exception:
            pass

class _TextWidgetLogHandler(logging.Handler):
    def __init__(self, txt: tk.Text):
        super().__init__()
        self.txt = txt
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record):
        msg = self.format(record)

        def append():
            try:
                if self.txt.winfo_exists():
                    self.txt.config(state="normal")
                    self.txt.insert("end", msg + "\n")
                    self.txt.see("end")
                    self.txt.config(state="disabled")
            except (tk.TclError, RuntimeError):
                pass

        try:
            if self.txt.winfo_exists():
                self.txt.after(0, append)
        except (tk.TclError, RuntimeError):
            pass

def _attach_text_log_handler(logger, txt: tk.Text, old_handler):
    if old_handler:
        logger.removeHandler(old_handler)
    handler = _TextWidgetLogHandler(txt)
    logger.addHandler(handler)
    return handler

def _close_logger_handlers(logger):
    if logger is None:
        return
    for handler in logger.handlers[:]:
        try:
            logger.removeHandler(handler)
            handler.close()
        except Exception:
            pass

def _export_log_buffer(parent_win, title: str, log_buffer, handle_errors: bool = False):
    filename = filedialog.asksaveasfilename(
        parent=parent_win,
        title=title,
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt")]
    )
    if not filename:
        return

    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(log_buffer.getvalue())
        messagebox.showinfo(
            "Export",
            f"Logs exported successfully.\n\n{filename}",
            parent=parent_win
        )
    except Exception as e:
        if handle_errors:
            messagebox.showerror("Export Error", str(e), parent=parent_win)
        else:
            raise

# ====== Logger Setup =======
def setup_logger(
    logger_name,
    level=logging.INFO,
    logfile: Optional[str] = None,
    log_buffer=None
):
    """Create and configure an isolated logger."""

    logger = logging.getLogger(logger_name)
    logger.setLevel(level)
    logger.propagate = False

    # Remove old handlers belonging to this logger only
    _close_logger_handlers(logger)

    if logfile:
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setFormatter(
            logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"
            )
        )
        logger.addHandler(fh)

    if log_buffer is not None:
        sh = logging.StreamHandler(log_buffer)
        sh.setFormatter(
            logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"
            )
        )
        logger.addHandler(sh)

    return logger

# ====== Windows Kernel ETW Network Capture (Microsoft-Windows-Kernel-Network) ======
class _EtwNetworkCapture:
    """
    Safe, read-only Windows Kernel ETW consumer for Microsoft-Windows-Kernel-Network
    ({7dd42a49-5329-4832-8dfd-43d979153a88}) using a dedicated private real-time session.
    Captures metadata only (PID, protocol, IPs, ports, byte size) — never packet payloads.
    Requires Administrator or Performance Log Users privileges; raises PermissionError otherwise.
    """

    # Event ID -> (proto, action, direction, is_ipv6)
    _EVENT_MAP = {
        10: ("TCP", "SEND", "OUT", False),
        11: ("TCP", "RECV", "IN", False),
        12: ("TCP", "CONNECT", "OUT", False),
        15: ("TCP", "ACCEPT", "IN", False),
        16: ("TCP", "RECONNECT", "OUT", False),
        18: ("TCP", "RECV", "IN", False),
        26: ("TCP", "SEND", "OUT", True),
        27: ("TCP", "RECV", "IN", True),
        28: ("TCP", "CONNECT", "OUT", True),
        31: ("TCP", "ACCEPT", "IN", True),
        32: ("TCP", "RECONNECT", "OUT", True),
        34: ("TCP", "RECV", "IN", True),
        42: ("UDP", "SEND", "OUT", False),
        43: ("UDP", "RECV", "IN", False),
        58: ("UDP", "SEND", "OUT", True),
        59: ("UDP", "RECV", "IN", True),
    }

    _STRUCTS = None

    @classmethod
    def _ensure_structs(cls):
        if cls._STRUCTS is not None:
            return cls._STRUCTS

        import ctypes
        from ctypes import wintypes

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_ulong),
                ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _WNODE_HEADER(ctypes.Structure):
            _fields_ = [
                ("BufferSize", ctypes.c_ulong),
                ("ProviderId", ctypes.c_ulong),
                ("HistoricalContext", ctypes.c_uint64),
                ("TimeStamp", ctypes.c_int64),
                ("Guid", _GUID),
                ("ClientContext", ctypes.c_ulong),
                ("Flags", ctypes.c_ulong),
            ]

        class _EVENT_TRACE_PROPERTIES(ctypes.Structure):
            _fields_ = [
                ("Wnode", _WNODE_HEADER),
                ("BufferSize", ctypes.c_ulong),
                ("MinimumBuffers", ctypes.c_ulong),
                ("MaximumBuffers", ctypes.c_ulong),
                ("MaximumFileSize", ctypes.c_ulong),
                ("LogFileMode", ctypes.c_ulong),
                ("FlushTimer", ctypes.c_ulong),
                ("EnableFlags", ctypes.c_ulong),
                ("AgeLimit", ctypes.c_long),
                ("NumberOfBuffers", ctypes.c_ulong),
                ("FreeBuffers", ctypes.c_ulong),
                ("EventsLost", ctypes.c_ulong),
                ("BuffersWritten", ctypes.c_ulong),
                ("LogBuffersLost", ctypes.c_ulong),
                ("RealTimeBuffersLost", ctypes.c_ulong),
                ("LoggerThreadId", wintypes.HANDLE),
                ("LogFileNameOffset", ctypes.c_ulong),
                ("LoggerNameOffset", ctypes.c_ulong),
            ]

        class _EVENT_DESCRIPTOR(ctypes.Structure):
            _fields_ = [
                ("Id", ctypes.c_ushort),
                ("Version", ctypes.c_ubyte),
                ("Channel", ctypes.c_ubyte),
                ("Level", ctypes.c_ubyte),
                ("Opcode", ctypes.c_ubyte),
                ("Task", ctypes.c_ushort),
                ("Keyword", ctypes.c_uint64),
            ]

        class _EVENT_HEADER(ctypes.Structure):
            _fields_ = [
                ("Size", ctypes.c_ushort),
                ("HeaderType", ctypes.c_ushort),
                ("Flags", ctypes.c_ushort),
                ("EventProperty", ctypes.c_ushort),
                ("ThreadId", ctypes.c_ulong),
                ("ProcessId", ctypes.c_ulong),
                ("TimeStamp", ctypes.c_int64),
                ("ProviderId", _GUID),
                ("EventDescriptor", _EVENT_DESCRIPTOR),
                ("ProcessorTime", ctypes.c_uint64),
                ("ActivityId", _GUID),
            ]

        class _ETW_BUFFER_CONTEXT(ctypes.Structure):
            _fields_ = [
                ("ProcessorNumber", ctypes.c_ubyte),
                ("Alignment", ctypes.c_ubyte),
                ("LoggerId", ctypes.c_ushort),
            ]

        class _EVENT_RECORD(ctypes.Structure):
            _fields_ = [
                ("EventHeader", _EVENT_HEADER),
                ("BufferContext", _ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", ctypes.c_ushort),
                ("UserDataLength", ctypes.c_ushort),
                ("ExtendedData", ctypes.c_void_p),
                ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p),
            ]

        class _EVENT_TRACE_HEADER(ctypes.Structure):
            _fields_ = [
                ("Size", ctypes.c_ushort),
                ("FieldTypeFlags", ctypes.c_ushort),
                ("Version", ctypes.c_ulong),
                ("ThreadId", ctypes.c_ulong),
                ("ProcessId", ctypes.c_ulong),
                ("TimeStamp", ctypes.c_int64),
                ("Guid", _GUID),
                ("ProcessorTime", ctypes.c_uint64),
            ]

        class _EVENT_TRACE(ctypes.Structure):
            _fields_ = [
                ("Header", _EVENT_TRACE_HEADER),
                ("InstanceId", ctypes.c_ulong),
                ("ParentInstanceId", ctypes.c_ulong),
                ("ParentGuid", _GUID),
                ("MofData", ctypes.c_void_p),
                ("MofLength", ctypes.c_ulong),
                ("BufferContext", _ETW_BUFFER_CONTEXT),
            ]

        class _TIME_ZONE_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Bias", ctypes.c_long),
                ("StandardName", ctypes.c_wchar * 32),
                ("StandardDate", ctypes.c_ushort * 8),
                ("StandardBias", ctypes.c_long),
                ("DaylightName", ctypes.c_wchar * 32),
                ("DaylightDate", ctypes.c_ushort * 8),
                ("DaylightBias", ctypes.c_long),
            ]

        class _TRACE_LOGFILE_HEADER(ctypes.Structure):
            _fields_ = [
                ("BufferSize", ctypes.c_ulong),
                ("Version", ctypes.c_ulong),
                ("ProviderVersion", ctypes.c_ulong),
                ("NumberOfProcessors", ctypes.c_ulong),
                ("EndTime", ctypes.c_int64),
                ("TimerResolution", ctypes.c_ulong),
                ("MaximumFileSize", ctypes.c_ulong),
                ("LogFileMode", ctypes.c_ulong),
                ("BuffersWritten", ctypes.c_ulong),
                ("LogInstanceGuid", _GUID),
                ("LoggerName", wintypes.LPWSTR),
                ("LogFileName", wintypes.LPWSTR),
                ("TimeZone", _TIME_ZONE_INFORMATION),
                ("BootTime", ctypes.c_int64),
                ("PerfFreq", ctypes.c_int64),
                ("StartTime", ctypes.c_int64),
                ("ReservedFlags", ctypes.c_ulong),
                ("BuffersLost", ctypes.c_ulong),
            ]

        EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EVENT_RECORD))
        BUFFER_CALLBACK = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)

        class _EVENT_TRACE_LOGFILEW(ctypes.Structure):
            _fields_ = [
                ("LogFileName", wintypes.LPWSTR),
                ("LoggerName", wintypes.LPWSTR),
                ("CurrentTime", ctypes.c_int64),
                ("BuffersRead", ctypes.c_ulong),
                ("ProcessTraceMode", ctypes.c_ulong),
                ("CurrentEvent", _EVENT_TRACE),
                ("LogfileHeader", _TRACE_LOGFILE_HEADER),
                ("BufferCallback", BUFFER_CALLBACK),
                ("BufferSize", ctypes.c_ulong),
                ("Filled", ctypes.c_ulong),
                ("EventsLost", ctypes.c_ulong),
                ("EventRecordCallback", EVENT_RECORD_CALLBACK),
                ("IsKernelTrace", ctypes.c_ulong),
                ("Context", ctypes.c_void_p),
            ]

        advapi32 = ctypes.WinDLL(_system_exe("advapi32.dll"), use_last_error=True)

        advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR, ctypes.c_void_p]
        advapi32.StartTraceW.restype = ctypes.c_ulong

        advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_ulong]
        advapi32.ControlTraceW.restype = ctypes.c_ulong

        advapi32.EnableTraceEx2.argtypes = [
            ctypes.c_uint64,
            ctypes.POINTER(_GUID),
            ctypes.c_ulong,
            ctypes.c_ubyte,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ]
        advapi32.EnableTraceEx2.restype = ctypes.c_ulong

        advapi32.OpenTraceW.argtypes = [ctypes.POINTER(_EVENT_TRACE_LOGFILEW)]
        advapi32.OpenTraceW.restype = ctypes.c_uint64

        advapi32.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.ProcessTrace.restype = ctypes.c_ulong

        advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
        advapi32.CloseTrace.restype = ctypes.c_ulong

        cls._STRUCTS = {
            "ctypes": ctypes,
            "advapi32": advapi32,
            "GUID": _GUID,
            "EVENT_TRACE_PROPERTIES": _EVENT_TRACE_PROPERTIES,
            "EVENT_RECORD": _EVENT_RECORD,
            "EVENT_TRACE_LOGFILEW": _EVENT_TRACE_LOGFILEW,
            "EVENT_RECORD_CALLBACK": EVENT_RECORD_CALLBACK,
            "BUFFER_CALLBACK": BUFFER_CALLBACK,
        }
        return cls._STRUCTS

    @classmethod
    def parse_user_data(cls, event_id: int, raw: bytes) -> Optional[dict]:
        """Parse fixed binary payload of Microsoft-Windows-Kernel-Network IPv4/IPv6 events."""
        import struct

        meta = cls._EVENT_MAP.get(event_id)
        if meta is None:
            return None
        proto, action, direction, is_ipv6 = meta
        try:
            if is_ipv6:
                if len(raw) < 44:
                    return None
                pid, size, daddr_b, saddr_b = struct.unpack_from("<II16s16s", raw, 0)
                dport, sport = struct.unpack_from(">HH", raw, 40)
                r_ip = socket.inet_ntop(socket.AF_INET6, daddr_b)
                l_ip = socket.inet_ntop(socket.AF_INET6, saddr_b)
            else:
                if len(raw) < 20:
                    return None
                pid, size, daddr_b, saddr_b = struct.unpack_from("<II4s4s", raw, 0)
                dport, sport = struct.unpack_from(">HH", raw, 16)
                r_ip = socket.inet_ntop(socket.AF_INET, daddr_b)
                l_ip = socket.inet_ntop(socket.AF_INET, saddr_b)
        except Exception:
            return None

        return {
            "pid": int(pid),
            "proto": proto,
            "action": action,
            "direction": direction,
            "size": int(size),
            "l_ip": l_ip,
            "l_port": int(sport),
            "r_ip": r_ip,
            "r_port": int(dport),
        }

    def __init__(self, on_event, stop_event: Optional[threading.Event] = None, session_name: Optional[str] = None):
        self._on_event = on_event
        self._stop_event = stop_event
        self._session_name = session_name or f"SecuditorLite-NetFlow-{os.getpid()}"
        self._lock = threading.Lock()
        self._session_handle = 0
        self._trace_handle = 0
        self._stopped = False
        self._event_cb = None
        self._buffer_cb = None
        self._logfile = None
        self._atexit_registered = False

    def _alloc_properties_buf(self):
        st = self._ensure_structs()
        ctypes = st["ctypes"]
        props_cls = st["EVENT_TRACE_PROPERTIES"]
        props_size = ctypes.sizeof(props_cls)
        total_size = props_size + 1024
        buf = ctypes.create_string_buffer(total_size)
        props = ctypes.cast(buf, ctypes.POINTER(props_cls)).contents
        props.Wnode.BufferSize = total_size
        props.Wnode.Flags = 0x00020000  # WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 1   # QPC clock
        props.LogFileMode = 0x00000100  # EVENT_TRACE_REAL_TIME_MODE
        props.BufferSize = 64           # 64 KB buffers
        props.MinimumBuffers = 4
        props.MaximumBuffers = 32
        props.FlushTimer = 1            # 1s real-time flush
        props.LoggerNameOffset = props_size
        props.LogFileNameOffset = 0
        return buf, props

    def _stop_named_session(self):
        st = self._ensure_structs()
        buf, _ = self._alloc_properties_buf()
        # EVENT_TRACE_CONTROL_STOP = 1
        st["advapi32"].ControlTraceW(0, self._session_name, buf, 1)

    def start(self):
        """Start the private kernel network ETW session and open the real-time trace handle."""
        if not IS_WINDOWS:
            raise OSError("ETW capture is only supported on Windows")

        import atexit

        st = self._ensure_structs()
        ctypes = st["ctypes"]
        advapi32 = st["advapi32"]

        # Clean up any orphaned session with the same name before starting
        self._stop_named_session()

        buf, _ = self._alloc_properties_buf()
        sess_handle = ctypes.c_uint64(0)
        rc = advapi32.StartTraceW(ctypes.byref(sess_handle), self._session_name, buf)
        if rc == 5:  # ERROR_ACCESS_DENIED
            raise PermissionError("Administrator or Performance Log Users privilege required for Kernel ETW")
        if rc != 0:
            raise OSError(f"StartTraceW failed with error {rc}")

        self._session_handle = int(sess_handle.value)
        self._stopped = False

        if not self._atexit_registered:
            atexit.register(self.stop)
            self._atexit_registered = True

        # Enable Microsoft-Windows-Kernel-Network ({7dd42a49-5329-4832-8dfd-43d979153a88})
        # MatchAnyKeyword = 0x30 (IPv4 0x10 | IPv6 0x20), Level = 4 (Informational)
        guid = st["GUID"](
            0x7DD42A49,
            0x5329,
            0x4832,
            (ctypes.c_ubyte * 8)(0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88),
        )
        rc = advapi32.EnableTraceEx2(
            ctypes.c_uint64(self._session_handle),
            ctypes.byref(guid),
            1,     # EVENT_CONTROL_CODE_ENABLE_PROVIDER
            4,     # TRACE_LEVEL_INFORMATION
            0x30,  # IPv4 | IPv6
            0,
            0,
            None,
        )
        if rc != 0:
            self.stop()
            if rc == 5:
                raise PermissionError("Access denied enabling Microsoft-Windows-Kernel-Network")
            raise OSError(f"EnableTraceEx2 failed with error {rc}")

        def _on_etw_record(rec_ptr):
            if self._stop_event is not None and self._stop_event.is_set():
                return
            try:
                rec = rec_ptr.contents
                eid = int(rec.EventHeader.EventDescriptor.Id)
                if eid not in self._EVENT_MAP:
                    return
                ud_len = int(rec.UserDataLength)
                ud_ptr = rec.UserData
                if not ud_ptr or ud_len < 20:
                    return
                raw = ctypes.string_at(ud_ptr, min(ud_len, 64))
                parsed = self.parse_user_data(eid, raw)
                if parsed is not None:
                    if parsed["pid"] == 0:
                        hdr_pid = int(rec.EventHeader.ProcessId)
                        if hdr_pid and hdr_pid != 0xFFFFFFFF:
                            parsed["pid"] = hdr_pid
                    self._on_event(parsed)
            except Exception:
                pass

        def _on_etw_buffer(_logfile_ptr):
            if self._stop_event is not None and self._stop_event.is_set():
                return 0  # Stop ProcessTrace promptly
            return 1

        # Keep strong references to callbacks & logfile struct for the lifetime of ProcessTrace
        self._event_cb = st["EVENT_RECORD_CALLBACK"](_on_etw_record)
        self._buffer_cb = st["BUFFER_CALLBACK"](_on_etw_buffer)

        logfile = st["EVENT_TRACE_LOGFILEW"]()
        logfile.LoggerName = self._session_name
        # PROCESS_TRACE_MODE_REAL_TIME (0x00000100) | PROCESS_TRACE_MODE_EVENT_RECORD (0x10000000)
        logfile.ProcessTraceMode = 0x10000100
        logfile.EventRecordCallback = self._event_cb
        logfile.BufferCallback = self._buffer_cb
        self._logfile = logfile

        invalid_handle = (1 << 64) - 1  # INVALID_PROCESSTRACE_HANDLE
        th = int(advapi32.OpenTraceW(ctypes.byref(logfile)))
        if th == 0 or th == invalid_handle:
            err = ctypes.get_last_error()
            self.stop()
            raise OSError(f"OpenTraceW failed with error {err}")

        self._trace_handle = th

    def process(self):
        """Block in ProcessTrace until stop() is called or stop_event is set."""
        if not self._trace_handle:
            return
        st = self._ensure_structs()
        ctypes = st["ctypes"]
        handle_arr = (ctypes.c_uint64 * 1)(self._trace_handle)
        st["advapi32"].ProcessTrace(handle_arr, 1, None, None)

    def stop(self):
        """Idempotently close the trace consumer and stop the ETW session."""
        with self._lock:
            if self._stopped and not self._trace_handle and not self._session_handle:
                return
            self._stopped = True
            th = self._trace_handle
            sh = self._session_handle
            self._trace_handle = 0
            self._session_handle = 0

        try:
            st = self._ensure_structs()
            advapi32 = st["advapi32"]
            if th:
                advapi32.CloseTrace(th)
            if sh:
                buf, _ = self._alloc_properties_buf()
                advapi32.ControlTraceW(sh, None, buf, 1)
            else:
                self._stop_named_session()
        except Exception:
            pass


# ====== Traffic Flow =======
class TrafficFlow:
    def __init__(self, parent=None):
        self.parent = parent

        self.traflow_win = None

        self.log_buffer = io.StringIO()

        self.logger = None
        self.text_handler = None

        self.stop_event = None
        self.flow_thread = None
        self.seen = set()

        self.NOISE_PORTS = {
            5353,
            1900,
            123,
            137,
            138,
            139
        }

    # Helpers
    def _get_process_name(self, pid):
        if pid is None:
            return "N/A"
        try:
            return psutil.Process(pid).name()
        except Exception:
            return "N/A"

    def _detect_direction(
        self,
        laddr_ip: str,
        raddr_ip: str,
        local_port: int = None,
        listening_ports=None,
        local_subnet=None
    ) -> str:
        try:
            l_ip = ipaddress.ip_address(laddr_ip)
            r_ip = ipaddress.ip_address(raddr_ip)

            # A connection using a local listening port is
            # likely an accepted inbound connection.
            if listening_ports and local_port in listening_ports:
                return "IN"

            # Distinguish local-network traffic from Internet traffic.
            if local_subnet and r_ip in local_subnet:
                return "LAN"

            # A local endpoint communicating with a remote endpoint.
            return "OUT"

        except (ValueError, TypeError):
            return "UNKNOWN"

    # Traffic Flow
    def _is_noise_traffic(self, conn):
        is_udp = conn.type == socket.SOCK_DGRAM

        allowed_statuses = (
            "ESTABLISHED",
            "CLOSE_WAIT",
            "SYN_SENT",
            "LISTEN",
        )

        # UDP sockets commonly have no TCP-style connection status.
        if is_udp:
            if conn.status not in ("NONE", ""):
                return True
        elif conn.status not in allowed_statuses:
            return True

        if conn.raddr:
            remote_ip = conn.raddr.ip

            if remote_ip.startswith("fe80:"):
                return True

            if remote_ip in ("::", "::1"):
                return True

            if remote_ip.startswith("127."):
                return True

            if remote_ip.startswith("169.254."):
                return True

        if conn.laddr and conn.laddr.port in self.NOISE_PORTS:
            return True

        if conn.raddr and conn.raddr.port in self.NOISE_PORTS:
            return True

        # Ignore UDP sockets without a remote endpoint.
        if is_udp and not conn.raddr:
            return True

        return False

    def _is_noise_ip_or_port(self, r_ip, l_port, r_port):
        if r_ip:
            if r_ip.startswith("fe80:") or r_ip in ("::", "::1", "0.0.0.0"):
                return True
            if r_ip.startswith("127.") or r_ip.startswith("169.254."):
                return True
        if l_port in self.NOISE_PORTS or r_port in self.NOISE_PORTS:
            return True
        return False

    def _inspect_connections_etw(
        self,
        ports=None,
        timeout: int = 0,
        stop_event: Optional[threading.Event] = None,
        logger: Optional[logging.Logger] = None,
        local_subnet=None,
    ) -> bool:
        """
        Attempt real-time Windows Kernel ETW capture (Microsoft-Windows-Kernel-Network).
        Returns True if ETW ran cleanly, or False if unavailable (triggering psutil fallback).
        """
        if not IS_WINDOWS:
            return False

        active_stop = stop_event if stop_event is not None else self.stop_event
        active_logger = logger if logger is not None else self.logger
        ports_set = set(ports) if ports else None
        seen = set()
        proc_name_cache = {}
        proc_cache_ts = {}

        def _cached_proc_name(pid):
            if not pid:
                return "System"
            now_m = time.monotonic()
            if pid in proc_name_cache and (now_m - proc_cache_ts.get(pid, 0.0)) < 5.0:
                return proc_name_cache[pid]
            name = self._get_process_name(pid)
            if len(proc_name_cache) > 2048:
                proc_name_cache.clear()
                proc_cache_ts.clear()
            proc_name_cache[pid] = name
            proc_cache_ts[pid] = now_m
            return name

        def _handle_event(evt):
            if active_stop is not None and active_stop.is_set():
                return

            proto = evt["proto"]
            action = evt["action"]
            direction = evt["direction"]
            pid = evt["pid"]
            l_ip = evt["l_ip"]
            l_port = evt["l_port"]
            r_ip = evt["r_ip"]
            r_port = evt["r_port"]
            size = evt["size"]

            # Port filter
            if ports_set and (l_port not in ports_set and r_port not in ports_set):
                return

            # Noise filter
            if self._is_noise_ip_or_port(r_ip, l_port, r_port):
                return

            # Distinguish LAN vs OUT/IN
            try:
                r_obj = ipaddress.ip_address(r_ip)
                if local_subnet is not None and r_obj.version == 4 and r_obj in local_subnet:
                    disp_dir = "LAN"
                else:
                    disp_dir = direction
            except ValueError:
                disp_dir = direction

            # Deduplicate per 5-tuple + direction so high-rate streams don't flood the UI
            key = (pid, proto, disp_dir, l_ip, l_port, r_ip, r_port)
            if key in seen:
                return
            seen.add(key)
            if len(seen) > 5000:
                seen.clear()

            proc_name = _cached_proc_name(pid)
            src = f"{l_ip}:{l_port}"
            dst = f"{r_ip}:{r_port}"
            if disp_dir == "IN":
                src, dst = dst, src

            detail = f"{action}, {size}B" if size > 0 else action
            active_logger.info(
                f"[FLOW] {proto} {disp_dir} {proc_name} {src} → {dst} ({detail})"
            )

        capture = _EtwNetworkCapture(on_event=_handle_event, stop_event=active_stop)
        try:
            capture.start()
        except PermissionError:
            return False
        except Exception as e:
            logging.debug("[TrafficFlow ETW] Fallback to user-mode polling: %s", e)
            return False

        active_logger.info("")
        active_logger.info(
            f"=== Traffic Flow started [Kernel ETW] "
            f"(ports: {ports if ports else 'all'}) ==="
        )

        # Watcher thread enforces timeout and prompt stop_event shutdown
        proc_done = threading.Event()

        def _watcher():
            start_t = time.monotonic()
            while not proc_done.is_set():
                if active_stop is not None and active_stop.is_set():
                    capture.stop()
                    return
                if timeout > 0 and (time.monotonic() - start_t) >= timeout:
                    active_logger.info("Traffic flow timeout reached.")
                    if active_stop is not None:
                        active_stop.set()
                    capture.stop()
                    return
                proc_done.wait(0.25)

        watcher = threading.Thread(target=_watcher, daemon=True, name="TrafficFlow-ETW-Watcher")
        watcher.start()
        try:
            capture.process()
        except Exception as e:
            active_logger.error(f"[Kernel ETW Error] {e}")
        finally:
            proc_done.set()
            capture.stop()
            active_logger.info("=== Traffic flow stopped ===")

        return True

    def _inspect_connections(
        self,
        interval: float = 1.0,
        ports=None,
        timeout: int = 0,
        skip_time_wait: bool = True,
        stop_event: Optional[threading.Event] = None,
        logger: Optional[logging.Logger] = None,
    ):

        active_stop = stop_event if stop_event is not None else self.stop_event
        active_logger = logger if logger is not None else self.logger
        ports_set = set(ports) if ports else None
        seen = set()

        _, local_ip = get_default_interface_and_ip()
        local_ip = local_ip or "0.0.0.0"
        local_subnet = guess_subnet(local_ip, 24)

        # Try Kernel ETW first on Windows (instant, captures short-lived flows & stateless UDP)
        if self._inspect_connections_etw(
            ports=ports,
            timeout=timeout,
            stop_event=active_stop,
            logger=active_logger,
            local_subnet=local_subnet,
        ):
            return

        active_logger.info("")
        if IS_WINDOWS:
            active_logger.info(
                "[Mode: User-mode polling — run as Administrator for Kernel ETW capture]"
            )
        active_logger.info(
            f"=== Traffic Flow started "
            f"(ports: {ports if ports else 'all'}) ==="
        )

        start_time = time.time()

        while active_stop is None or not active_stop.is_set():

            now = time.time()

            try:

                connections = psutil.net_connections(kind="inet")

                listening_ports = {
                    conn.laddr.port
                    for conn in connections
                    if conn.laddr and conn.status == "LISTEN"
                }

                for conn in connections:

                    if active_stop is not None and active_stop.is_set():
                        break

                    # Must have local address
                    if not conn.laddr:
                        continue

                    proto = (
                        "UDP"
                        if conn.type == socket.SOCK_DGRAM
                        else "TCP"
                    )

                    l_ip = conn.laddr.ip
                    l_port = conn.laddr.port

                    r_ip = (
                        conn.raddr.ip
                        if conn.raddr
                        else None
                    )

                    r_port = (
                        conn.raddr.port
                        if conn.raddr
                        else None
                    )

                    # TIME_WAIT filter
                    if (
                        skip_time_wait
                        and proto == "TCP"
                        and conn.status == "TIME_WAIT"
                    ):
                        continue

                    # Port filter
                    if ports_set:

                        if (
                            l_port not in ports_set
                            and (
                                r_port not in ports_set
                                if r_port
                                else True
                            )
                        ):
                            continue

                    # Noise filter
                    if self._is_noise_traffic(conn):
                        continue

                    # LISTEN cleanup
                    if conn.status == "LISTEN":

                        if l_ip in (
                            "127.0.0.1",
                            "::1",
                            "0.0.0.0",
                            "::"
                        ):
                            continue

                        if l_port in self.NOISE_PORTS:
                            continue

                    # Deduplicate
                    key = (
                        conn.pid,
                        l_ip,
                        l_port,
                        r_ip,
                        r_port,
                        conn.status
                    )

                    if key in seen:
                        continue

                    seen.add(key)

                    # Process
                    proc_name = self._get_process_name(
                        conn.pid
                    )

                    # Direction
                    if conn.status == "LISTEN":

                        direction = "LISTEN"
                        src = f"{l_ip}:{l_port}"
                        dst = "*:*"

                    elif r_ip:

                        direction = self._detect_direction(
                            l_ip,
                            r_ip,
                            local_port=l_port,
                            listening_ports=listening_ports,
                            local_subnet=local_subnet
                        )

                        src = f"{l_ip}:{l_port}"
                        dst = f"{r_ip}:{r_port}"

                        # Reverse endpoints for incoming connections
                        if direction == "IN":
                            src, dst = dst, src

                    else:

                        direction = "LOCAL"
                        src = f"{l_ip}:{l_port}"
                        dst = "*:*"

                    # Log
                    active_logger.info(
                        f"[FLOW] {proto} {direction} "
                        f"{proc_name} {src} → {dst} "
                        f"({conn.status})"
                    )

                # Memory cleanup
                if len(seen) > 5000:
                    seen.clear()

            except Exception as e:

                active_logger.error(
                    f"[Inspector Error] {e}"
                )

            # Timeout
            if (
                timeout > 0
                and (now - start_time) >= timeout
            ):
                active_logger.info(
                    "Traffic flow timeout reached."
                )
                if active_stop is not None:
                    active_stop.set()
                break

            if active_stop is not None:
                active_stop.wait(interval)
            else:
                time.sleep(interval)

        active_logger.info(
            "=== Traffic flow stopped ==="
        )

    # Run
    def run(self, parent_geom=None):

        if _bring_window_to_front(self.traflow_win):
            return self.traflow_win
        self.traflow_win = _create_centered_tool_window(self.parent, "Traffic Flow", parent_geom=parent_geom)
        traflow_win = self.traflow_win

        # Signal any previous window's worker to stop without blocking the new session
        if self.stop_event is not None:
            self.stop_event.set()

        # Per-window isolated session state (queue, logger, buffer, thread, run_id)
        session_id = uuid.uuid4().hex[:8]
        log_level, log_file = _parse_log_cli_args()
        win_log_buffer = _ThreadSafeLogBuffer()
        self.log_buffer = win_log_buffer

        win_logger = setup_logger(
            f"secuditor.trafficflow.{session_id}",
            level=log_level,
            logfile=log_file,
            log_buffer=win_log_buffer,
        )
        self.logger = win_logger

        ui_queue: "queue.Queue" = queue.Queue()
        win_text_handler = _QueueTextLogHandler(ui_queue)
        win_logger.addHandler(win_text_handler)
        self.text_handler = win_text_handler

        win_stop_event = threading.Event()
        self.stop_event = win_stop_event
        self.seen = set()

        win_state = {
            "thread": None,
            "run_stop_event": None,
            "run_id": 0,
            "closed": False,
            "poll_job": None,
        }

        # Status
        status_var = tk.StringVar(value="Ready")

        ttk.Label(
            traflow_win,
            textvariable=status_var
        ).pack(pady=(10, 5))

        # Log window
        txt = _create_scrolled_log_text(traflow_win)

        win_logger.info(
            "Secuditor Traffic Flow Log"
        )

        # Port filter
        port_frame = ttk.Frame(traflow_win)
        port_frame.pack(
            pady=(0, 5)
        )

        ttk.Label(
            port_frame,
            text="Ports:"
        ).pack(
            side="left",
            padx=(0, 5)
        )

        port_var = tk.StringVar()

        port_entry = ttk.Entry(
            port_frame,
            textvariable=port_var,
            width=30
        )

        port_entry.pack(
            side="left"
        )

        ttk.Label(
            port_frame,
            text="(e.g. 443, 80, 22 | default: All Ports)"
        ).pack(
            side="left",
            padx=(5, 0)
        )

        # Start / Stop / Export
        def parse_ports():

            value = port_var.get().strip()

            if not value:
                return None

            ports = set()

            for item in value.split(","):

                item = item.strip()

                if not item:
                    continue

                try:

                    port = int(item)

                except ValueError:

                    messagebox.showerror(
                        "Invalid Port",
                        f"Invalid port value:\n\n{item}",
                        parent=traflow_win
                    )

                    return False

                if not 1 <= port <= 65535:

                    messagebox.showerror(
                        "Invalid Port",
                        f"Port must be between 1 and 65535:\n\n{port}",
                        parent=traflow_win
                    )

                    return False

                ports.add(port)

            if not ports:

                return None

            return sorted(ports)

        def flow_worker(ports, run_stop_event, run_id):

            start_time = time.time()

            try:

                interface, local = (
                    get_default_interface_and_ip()
                )

                win_logger.info("")

                win_logger.info(
                    f"Interface: {interface or 'N/A'}"
                )

                win_logger.info(
                    f"Local IP: {local or 'N/A'}"
                )

                if local:

                    try:

                        subnet = guess_subnet(
                            local,
                            24
                        )

                        win_logger.info(
                            f"Detected subnet: {subnet}"
                        )

                    except Exception:

                        subnet = None

                else:

                    subnet = None

                if ports:

                    win_logger.info(
                        f"Port filter: "
                        f"{', '.join(map(str, ports))}"
                    )

                else:

                    win_logger.info(
                        "Port filter: All"
                    )

                win_logger.info("")

                if run_stop_event.is_set():
                    return

                self._inspect_connections(
                    interval=0.2,
                    ports=ports,
                    timeout=0,
                    skip_time_wait=True,
                    stop_event=run_stop_event,
                    logger=win_logger,
                )

            finally:

                elapsed = (
                    time.time()
                    - start_time
                )

                win_logger.info("")

                win_logger.info(
                    f"Traffic Flow finished in "
                    f"{elapsed:.1f} seconds"
                )

                ui_queue.put(("done", (run_id, run_stop_event.is_set())))

        def start_flow():

            if (
                win_state["thread"]
                and win_state["thread"].is_alive()
            ):
                return

            ports = parse_ports()

            if ports is False:
                return

            txt.config(state="normal")
            txt.delete("1.0", "end")
            txt.config(state="disabled")

            win_log_buffer.clear()

            run_stop_event = threading.Event()
            win_state["run_stop_event"] = run_stop_event
            win_state["run_id"] += 1
            current_run_id = win_state["run_id"]
            self.stop_event = run_stop_event
            self.seen.clear()

            btn_start["state"] = "disabled"
            btn_stop["state"] = "normal"
            port_entry["state"] = "disabled"

            status_var.set(
                "Traffic flow running..."
            )

            t = threading.Thread(
                target=flow_worker,
                args=(ports, run_stop_event, current_run_id),
                daemon=True
            )
            win_state["thread"] = t
            self.flow_thread = t

            t.start()

        def stop_flow():

            if (
                win_state["thread"]
                and win_state["thread"].is_alive()
            ):

                if win_state["run_stop_event"] is not None:
                    win_state["run_stop_event"].set()

                try:
                    if traflow_win.winfo_exists():
                        status_var.set("Stopping...")
                        btn_stop["state"] = "disabled"
                except tk.TclError:
                    pass

                win_logger.warning(
                    "Stop requested..."
                )

        def export_logs():
            _export_log_buffer(
                traflow_win,
                "Export Traffic Flow Log",
                win_log_buffer,
                handle_errors=True
            )

        # Buttons
        buttons = ttk.Frame(
            traflow_win
        )

        buttons.pack(
            pady=10
        )

        btn_start = ttk.Button(
            buttons,
            text="Start",
            command=start_flow
        )

        btn_start.grid(
            row=0,
            column=0,
            padx=5
        )

        btn_stop = ttk.Button(
            buttons,
            text="Stop",
            command=stop_flow,
            state="disabled"
        )

        btn_stop.grid(
            row=0,
            column=1,
            padx=5
        )

        btn_export = ttk.Button(
            buttons,
            text="Export Logs",
            command=export_logs
        )

        btn_export.grid(
            row=0,
            column=2,
            padx=5
        )

        # Main-thread UI queue poller (drains logs FIFO before applying done state)
        def drain_ui_queue():
            if win_state["closed"]:
                return
            try:
                if not traflow_win.winfo_exists():
                    win_state["closed"] = True
                    return

                log_batch = []
                done_payload = None
                while True:
                    try:
                        kind, payload = ui_queue.get_nowait()
                    except queue.Empty:
                        break
                    if kind == "log":
                        log_batch.append(payload)
                    elif kind == "done":
                        done_payload = payload

                if log_batch:
                    txt.config(state="normal")
                    txt.insert("end", "\n".join(log_batch) + "\n")
                    txt.see("end")
                    txt.config(state="disabled")

                if done_payload is not None:
                    finished_run_id, was_stopped = done_payload
                    if finished_run_id == win_state["run_id"]:
                        status_var.set("Stopped" if was_stopped else "Finished")
                        btn_start["state"] = "normal"
                        btn_stop["state"] = "disabled"
                        port_entry["state"] = "normal"

                win_state["poll_job"] = traflow_win.after(40, drain_ui_queue)
            except (tk.TclError, RuntimeError):
                win_state["closed"] = True

        # Close
        def on_close():
            if win_state["closed"]:
                return
            win_state["closed"] = True

            if win_state["poll_job"] is not None:
                try:
                    traflow_win.after_cancel(win_state["poll_job"])
                except (tk.TclError, RuntimeError):
                    pass
                win_state["poll_job"] = None

            win_stop_event.set()
            if win_state["run_stop_event"] is not None:
                win_state["run_stop_event"].set()

            _close_logger_handlers(win_logger)
            if self.text_handler is win_text_handler:
                self.text_handler = None

            if self.traflow_win is traflow_win:
                self.traflow_win = None

            try:
                if traflow_win.winfo_exists():
                    traflow_win.destroy()
            except (tk.TclError, RuntimeError):
                pass

        traflow_win.protocol(
            "WM_DELETE_WINDOW",
            on_close
        )
        traflow_win.bind("<Destroy>", lambda e: on_close() if e.widget is traflow_win else None)

        win_state["poll_job"] = traflow_win.after(40, drain_ui_queue)

        # Show window
        _apply_dark_titlebar(traflow_win)
        traflow_win.deiconify()
        traflow_win.lift()
        traflow_win.focus_force()

        return traflow_win

# ===== CLASS LAN Scanning =====
class LanScanner:
    MAX_SUBNET_HOSTS = 512

    UDP_PROBES: Dict[int, bytes] = {
        53: b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
        69: b"\x00\x01test\x00octet\x00",
        123: b"\x1b" + 47 * b"\0",
        137: b"\x80\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00!\x00\x01",
        161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
        162: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
        520: b"\x01\x01\x00\x00" + 20 * b"\x00",
        1434: b"\x02",
        1900: b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n',
        5353: b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
        5683: b"\x40\x01\x12\x34",
        11211: b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
        27015: b"\xff\xff\xff\xffTSource Engine Query\x00",
    }

    _TABLE_HEADERS = ["IP Address", "Vendor", "MAC", "Alive", "Open Ports"]
    _TABLE_COL_WIDTHS = [15, 26, 20, 10, 42]

    def __init__(self, parent=None):
        self.parent = parent

        self.lan_win = None

        self.log_buffer = io.StringIO()

        self.logger = logging.getLogger("secuditor.lanscan")
        self.text_handler = None
        self.stop_event = threading.Event()
        self.scan_thread = None
        self.scan_results = []

    def _scan_stopped(self, stop_event: Optional[threading.Event] = None) -> bool:
        ev = stop_event if stop_event is not None else getattr(self, "stop_event", None)
        return bool(ev and ev.is_set())

    def _lookup_vendor(self, mac: Optional[str]) -> str:
        """Lookup vendor from MAC address."""

        if not mac:
            return "Unknown"

        mac_key = mac.strip().upper()

        # Normalize MAC separators to match oui.csv
        oui = mac_key[:8].replace(":", "-")

        oui_database = load_oui_database()

        return oui_database.get(oui, "Unknown")

    def _ping(self, ip: str, timeout_ms: int = 300) -> bool:
        system = platform.system().lower()

        if system == "windows":
            cmd = [_system_exe("ping"), "-n", "1", "-w", str(timeout_ms), ip]
        else:
            # Linux / macOS
            timeout_sec = max(1, timeout_ms // 1000)
            cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip]

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="ignore",
                env=_safe_subproc_env(),
                **_subproc_kwargs_hide_window()
            )
        except Exception:
            return False

        if result.returncode != 0 or not result.stdout:
            return False

        # Windows ping.exe exits 0 on ICMP error replies (e.g. "Destination host unreachable",
        # "TTL expired in transit"); require an actual echo reply line for `ip` with `TTL=<n>`.
        ip_pattern = re.compile(rf"(?<!\d){re.escape(ip)}(?!\d)")
        ttl_pattern = re.compile(r"\bttl\s*=\s*\d+", re.IGNORECASE)
        return any(
            ip_pattern.search(line) and ttl_pattern.search(line)
            for line in result.stdout.splitlines()
        )

    def _parse_arp_table(self) -> Dict[str, str]:
        ip_to_mac = {}
        try:
            out = _run_check_output(["arp", "-a"], shell=False)
            if IS_WINDOWS:
                for line in out.splitlines():
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{14,17})", line)
                    if m:
                        ip, mac = m.group(1), m.group(2).replace("-", ":").lower()
                        ip_to_mac[ip] = mac
            else:
                for line in out.splitlines():
                    m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})", line)
                    if m:
                        ip, mac = m.group(1), m.group(2).lower()
                        ip_to_mac[ip] = mac
        except Exception:
            pass
        return ip_to_mac

    def _scan_ports(
        self,
        ip: str,
        ports: Iterable[int],
        timeout: float = 0.5,
        max_workers: int = 100,
        on_port_found=None,
        stop_event: Optional[threading.Event] = None
    ) -> List[int]:

        open_ports = []
        ports_list = list(ports)

        if not ports_list or self._scan_stopped(stop_event):
            return []

        def _try_port(port: int) -> Optional[int]:
            if self._scan_stopped(stop_event):
                return None

            if port in COMMON_PORTS_UDP or port in self.UDP_PROBES:
                try:
                    probe = self.UDP_PROBES.get(port, b"\x00")
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(timeout)
                        s.sendto(probe, (ip, port))
                        data, _ = s.recvfrom(1024)
                        if data:
                            return port
                except Exception:
                    pass

            if self._scan_stopped(stop_event):
                return None

            if port not in COMMON_PORTS_UDP or port in COMMON_PORTS_TCP:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(timeout)
                        if s.connect_ex((ip, port)) == 0:
                            return port
                except Exception:
                    pass

            return None

        worker_count = min(max_workers, len(ports_list))
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count)
        futures = {ex.submit(_try_port, port): port for port in ports_list}
        try:
            for fut in concurrent.futures.as_completed(futures):
                if self._scan_stopped(stop_event):
                    for pending in futures:
                        pending.cancel()
                    break

                try:
                    res = fut.result()
                except Exception:
                    continue

                if res is not None:
                    open_ports.append(res)

                    # Report immediately
                    if on_port_found:
                        try:
                            on_port_found(res)
                        except Exception:
                            pass
        finally:
            stopped = self._scan_stopped(stop_event)
            ex.shutdown(wait=not stopped, cancel_futures=stopped)

        return sorted(open_ports)

    def _clamp_subnet(
        self,
        subnet: Optional[ipaddress.IPv4Network],
        local_ip: Optional[str] = None,
        action: str = "scan",
    ) -> Optional[ipaddress.IPv4Network]:
        """Clamp oversized subnets to /24 around local_ip, or return None if unbounded."""
        if subnet is None or subnet.num_addresses <= self.MAX_SUBNET_HOSTS:
            return subnet
        if local_ip:
            self.logger.warning(
                f"Subnet {subnet} is too large ({subnet.num_addresses} addresses). "
                f"Restricting {action} to /24 around {local_ip} to prevent system freeze."
            )
            return guess_subnet(local_ip, 24)
        self.logger.error(
            f"Subnet {subnet} is too large ({subnet.num_addresses} addresses; max is {self.MAX_SUBNET_HOSTS}). "
            f"Aborting {action} to prevent system freeze."
        )
        return None

    def _scan_ips_incremental(
        self,
        ips: List[str],
        subnet: Optional[ipaddress.IPv4Network] = None,
        local_ip: Optional[str] = None,
        do_port_scan: bool = False,
        ports: Optional[Iterable[int]] = None,
        on_device=None,
        include_arp_only: bool = True,
        check_arp_fallback: bool = False,
        tcp_timeout: float = 0.3,
        port_timeout: float = 0.6,
        stop_event: Optional[threading.Event] = None,
    ) -> List[dict]:
        """
        Incrementally probe each IP in parallel and invoke `on_device(device)`
        as soon as each host finishes discovery and port scanning.
        Returns the full sorted list of discovered devices.
        """
        if not ips or self._scan_stopped(stop_event):
            return []

        if ports is None:
            ports = COMMON_PORTS_TCP + COMMON_PORTS_UDP
        else:
            ports = list(ports)

        # Warm OUI cache before spawning worker threads
        load_oui_database()

        ip_mac = self._parse_arp_table()
        arp_lock = threading.Lock()
        last_arp_refresh = [time.monotonic()]
        ping_sem = threading.Semaphore(64)
        port_scan_sem = threading.Semaphore(6)

        emitted_ips = set()
        emitted_lock = threading.Lock()
        callback_lock = threading.Lock()
        devices: List[dict] = []

        def _emit(device: dict):
            with emitted_lock:
                if self._scan_stopped(stop_event):
                    return
                if device["ip"] in emitted_ips:
                    return
                emitted_ips.add(device["ip"])
                devices.append(device)
            if on_device:
                with callback_lock:
                    if not self._scan_stopped(stop_event):
                        on_device(device)

        def _get_mac(ip: str) -> Optional[str]:
            with arp_lock:
                mac = ip_mac.get(ip)
                if mac:
                    return mac
                now_mono = time.monotonic()
                if now_mono - last_arp_refresh[0] >= 0.25:
                    ip_mac.update(self._parse_arp_table())
                    last_arp_refresh[0] = now_mono
                    return ip_mac.get(ip)
            return None

        def _probe_host(ip: str):
            if self._scan_stopped(stop_event):
                return
            if local_ip and ip == local_ip:
                return

            tcp_alive = False
            for port in (22, 53, 80, 139, 443, 445):
                if self._scan_stopped(stop_event):
                    return
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(tcp_timeout)
                        if s.connect_ex((ip, port)) == 0:
                            tcp_alive = True
                            break
                except Exception:
                    pass

            ping_alive = False
            if not tcp_alive and not self._scan_stopped(stop_event):
                with ping_sem:
                    if not self._scan_stopped(stop_event):
                        ping_alive = self._ping(ip, timeout_ms=300)

            in_arp = False
            if not tcp_alive and not ping_alive and check_arp_fallback:
                with arp_lock:
                    in_arp = ip in ip_mac

            if self._scan_stopped(stop_event):
                return

            if not tcp_alive and not ping_alive and not in_arp:
                return

            alive = tcp_alive or ping_alive

            open_ports = []
            if do_port_scan:
                with port_scan_sem:
                    if not self._scan_stopped(stop_event):
                        open_ports = self._scan_ports(ip, ports, port_timeout, 32, stop_event=stop_event)
            if self._scan_stopped(stop_event):
                return

            mac = _get_mac(ip)
            vendor = self._lookup_vendor(mac)

            _emit({
                "ip": ip,
                "vendor": vendor,
                "mac": mac,
                "alive": alive,
                "open_ports": open_ports,
            })

        worker_count = min(100, len(ips))
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count)
        futures = [ex.submit(_probe_host, ip) for ip in ips]
        try:
            for fut in concurrent.futures.as_completed(futures):
                if self._scan_stopped(stop_event):
                    for pending in futures:
                        pending.cancel()
                    break
                try:
                    fut.result()
                except Exception:
                    pass
        finally:
            stopped = self._scan_stopped(stop_event)
            ex.shutdown(wait=not stopped, cancel_futures=stopped)

        if self._scan_stopped(stop_event):
            with emitted_lock:
                snapshot = list(devices)
            return sorted(snapshot, key=lambda x: socket.inet_aton(x["ip"]))

        # ---- Include ARP-only hosts (TCP/ICMP-blocked / firewalled) ----
        if include_arp_only and subnet is not None:
            fresh_arp = self._parse_arp_table()
            with emitted_lock:
                already = set(emitted_ips)
            arp_only = []
            for ip, mac in fresh_arp.items():
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if ip_obj not in subnet:
                        continue
                    if ip == str(subnet.broadcast_address):
                        continue
                    if local_ip and ip == local_ip:
                        continue
                    if ip in already:
                        continue
                    if not mac or mac.lower().replace("-", ":").startswith("ff:ff"):
                        continue
                    arp_only.append((ip, mac))
                except ValueError:
                    continue

            if arp_only:
                def _finish_arp_only(ip_mac_pair):
                    if self._scan_stopped(stop_event):
                        return
                    ip, mac = ip_mac_pair
                    vendor = self._lookup_vendor(mac)
                    _emit({
                        "ip": ip,
                        "vendor": vendor,
                        "mac": mac,
                        "alive": False,
                        "open_ports": [],
                    })

                arp_ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(50, len(arp_only)))
                arp_futures = [arp_ex.submit(_finish_arp_only, item) for item in arp_only]
                try:
                    for fut in concurrent.futures.as_completed(arp_futures):
                        if self._scan_stopped(stop_event):
                            for pending in arp_futures:
                                pending.cancel()
                            break
                        try:
                            fut.result()
                        except Exception:
                            pass
                finally:
                    stopped = self._scan_stopped(stop_event)
                    arp_ex.shutdown(wait=not stopped, cancel_futures=stopped)

        with emitted_lock:
            snapshot = list(devices)
        return sorted(snapshot, key=lambda x: socket.inet_aton(x["ip"]))

    def discover_network(
        self,
        subnet,
        local_ip=None,
        do_port_scan=False,
        ports=None,
        on_device=None,
        stop_event=None,
        extra_ips=None,
    ):
        """
        Discover hosts on a subnet incrementally. Works for Ethernet and Wi-Fi.
        - Uses TCP ports + ICMP ping + ARP table to detect hosts.
        - Emits each discovered host immediately via `on_device(device)` if provided.
        - Scans any explicit `extra_ips` (such as Default Gateways) even when `subnet` is None.
        """
        extra_list: List[str] = []
        seen_extra = set()
        for raw_ip in (extra_ips or ()):
            try:
                ip_str = str(ipaddress.IPv4Address(str(raw_ip).strip()))
            except ValueError:
                continue
            if local_ip and ip_str == local_ip:
                continue
            if ip_str not in seen_extra:
                seen_extra.add(ip_str)
                extra_list.append(ip_str)

        if subnet is None and local_ip and not extra_list:
            subnet = guess_subnet(local_ip, 24)

        if subnet is not None:
            subnet = self._clamp_subnet(subnet, local_ip=local_ip, action="LAN scan")

        if not subnet and not extra_list:
            self.logger.warning("No subnet provided, skipping scan.")
            return []

        ips = [str(ip) for ip in subnet.hosts()] if subnet else []
        ip_set = set(ips)
        for ip_str in extra_list:
            if ip_str not in ip_set:
                ips.append(ip_str)
                ip_set.add(ip_str)

        return self._scan_ips_incremental(
            ips=ips,
            subnet=subnet,
            local_ip=local_ip,
            do_port_scan=do_port_scan,
            ports=ports,
            on_device=on_device,
            include_arp_only=True,
            check_arp_fallback=bool(extra_list),
            stop_event=stop_event,
        )

    def _primary_mac(self) -> Optional[str]:
        """Return primary system MAC address (best-effort, cross-platform)."""
        try:
            mac = uuid.getnode()
            return ":".join(f"{(mac >> i) & 0xff:02x}" for i in range(40, -1, -8))
        except Exception:
            return None

    # ======= Print Setup =======
    @staticmethod
    def _trim_col(s: str, w: int) -> str:
        return (s[: w - 3] + "...") if len(s) > w else s

    def _print_table_header(self, logger: Optional[logging.Logger] = None) -> str:
        active_logger = logger if logger is not None else self.logger
        header_line = "  ".join(
            h.center(w) for h, w in zip(self._TABLE_HEADERS, self._TABLE_COL_WIDTHS)
        )
        sep_line = "–" * len(header_line)
        active_logger.info(sep_line)
        active_logger.info(header_line)
        active_logger.info(sep_line)
        return sep_line

    def _format_device_row(self, d: dict) -> str:
        ip = d["ip"]
        vendor = self._trim_col(d.get("vendor") or "Unknown", self._TABLE_COL_WIDTHS[1])
        mac = self._trim_col(d.get("mac") or "N/A", self._TABLE_COL_WIDTHS[2])
        alive = str(d["alive"])
        ports_str = (
            ", ".join(map(str, d["open_ports"]))
            if d.get("open_ports")
            else "N/A"
        )
        ports_str = self._trim_col(ports_str, self._TABLE_COL_WIDTHS[4])
        return (
            f"{ip.ljust(self._TABLE_COL_WIDTHS[0])}  {vendor.center(self._TABLE_COL_WIDTHS[1])}  "
            f"{mac.center(self._TABLE_COL_WIDTHS[2])}  {alive.center(self._TABLE_COL_WIDTHS[3])}  "
            f"{ports_str.center(self._TABLE_COL_WIDTHS[4])}"
        )

    def test_print(
        self,
        subnet: Optional[ipaddress.IPv4Network] = None,
        local_ip: Optional[str] = None,
        do_port_scan: bool = True,
        ports: Optional[Iterable[int]] = None,
        silent: bool = False,
        on_device=None,
        stop_event: Optional[threading.Event] = None,
        extra_ips: Optional[Iterable[str]] = None,
        logger: Optional[logging.Logger] = None,
    ) -> list:

        active_logger = logger if logger is not None else self.logger
        extra_list = list(extra_ips) if extra_ips else None

        if subnet is None and local_ip and not extra_list:
            subnet = guess_subnet(local_ip, 24)

        if silent:
            return self.discover_network(
                subnet=subnet,
                local_ip=local_ip,
                do_port_scan=do_port_scan,
                ports=ports,
                on_device=on_device,
                stop_event=stop_event,
                extra_ips=extra_list,
            )

        active_logger.info("")
        active_logger.info(f"Scanning local network...")
        active_logger.info("")
        sep_line = self._print_table_header(logger=active_logger)

        seen_ips = set()
        print_lock = threading.Lock()

        def _stream_device(d: dict):
            ip = d["ip"]
            with print_lock:
                if self._scan_stopped(stop_event):
                    return
                if ip in seen_ips:
                    return
                seen_ips.add(ip)
                active_logger.info(self._format_device_row(d))
            if on_device:
                on_device(d)

        devices = []
        try:
            devices = self.discover_network(
                subnet=subnet,
                local_ip=local_ip,
                do_port_scan=do_port_scan,
                ports=ports,
                on_device=_stream_device,
                stop_event=stop_event,
                extra_ips=extra_list,
            )
        finally:
            active_logger.info(sep_line)
            if self._scan_stopped(stop_event):
                active_logger.info("Scan stopped.")
            active_logger.info(f"Found {len(seen_ips)} devices")

        return devices

    # --- Define private IP check ---
    def is_private_ip(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    @staticmethod
    def _get_interface_ipv4_subnet(
        interface: Optional[str],
        local_ip: Optional[str],
        addrs: dict,
    ) -> Optional[ipaddress.IPv4Network]:
        if not interface or not local_ip:
            return None
        for addr in addrs.get(interface, []):
            if addr.family == socket.AF_INET and addr.address == local_ip and addr.netmask:
                try:
                    return ipaddress.ip_network(f"{local_ip}/{addr.netmask}", strict=False)
                except ValueError:
                    return None
        return None

    @staticmethod
    def _find_physical_lan_fallback(gw_entries: list, addrs: dict, stats: dict):
        """Find an active non-VPN IPv4 interface/subnet, prioritizing interfaces with a default gateway."""
        candidates = []
        for if_name, if_addrs in addrs.items():
            if _is_vpn_interface_name(if_name):
                continue
            if stats and if_name in stats and not stats[if_name].isup:
                continue
            for addr in if_addrs:
                if addr.family != socket.AF_INET or not addr.netmask:
                    continue
                try:
                    ip_obj = ipaddress.IPv4Address(addr.address)
                    net = ipaddress.ip_network(f"{addr.address}/{addr.netmask}", strict=False)
                except ValueError:
                    continue
                if ip_obj.is_loopback or addr.address.startswith("169.254.") or net.prefixlen >= 32:
                    continue
                candidates.append((if_name, addr.address, net))

        for entry in gw_entries:
            if_ip = entry.get("interface_ip")
            if if_ip:
                for cand in candidates:
                    if cand[1] == if_ip:
                        return cand

        for entry in gw_entries:
            try:
                gw_obj = ipaddress.IPv4Address(entry["gateway"])
            except (KeyError, TypeError, ValueError):
                continue
            for cand in candidates:
                if gw_obj in cand[2]:
                    return cand

        virtual_hints = (
            "vmnet", "virtualbox", "vbox", "docker",
            "vethernet", "hyper-v", "wsl", "default switch",
        )
        for cand in candidates:
            lname = cand[0].lower()
            if not any(h in lname for h in virtual_hints):
                return cand

        return candidates[0] if candidates else None

    def _resolve_scan_target(self) -> dict:
        """Resolve local interface, subnet, VPN state, and fallback Default Gateway targets."""
        interface, local = get_default_interface_and_ip()
        mac = self._primary_mac()
        vpn_status = NetStatus().get_vpn_connection()
        gw_entries = get_ipv4_default_gateways()
        gw_ips = [e["gateway"] for e in gw_entries]

        try:
            addrs = psutil.net_if_addrs()
        except Exception:
            addrs = {}
        try:
            stats = psutil.net_if_stats()
        except Exception:
            stats = {}

        is_vpn_iface = _is_vpn_interface_name(interface)
        vpn_active = (vpn_status == "Enabled (connected)") or is_vpn_iface
        raw_subnet = self._get_interface_ipv4_subnet(interface, local, addrs)

        apipa = isinstance(local, str) and local.startswith("169.254.") and not vpn_active
        needs_fallback = (not apipa) and (
            is_vpn_iface or raw_subnet is None or raw_subnet.prefixlen >= 32
        )

        fell_back_iface = False
        if needs_fallback:
            fallback = self._find_physical_lan_fallback(gw_entries, addrs, stats)
            if fallback:
                interface, local, raw_subnet = fallback
                fell_back_iface = True
            elif is_vpn_iface or (raw_subnet is not None and raw_subnet.prefixlen >= 32):
                raw_subnet = None

        subnet = None
        if not apipa and raw_subnet is not None and raw_subnet.prefixlen < 32:
            subnet = self._clamp_subnet(raw_subnet, local_ip=local, action="LAN scan")

        extra_ips = gw_ips if (vpn_active or subnet is None) and gw_ips else []

        return {
            "interface": interface,
            "local_ip": local,
            "mac": mac,
            "subnet": subnet,
            "extra_ips": extra_ips,
            "gw_ips": gw_ips,
            "vpn_active": vpn_active,
            "vpn_status": vpn_status,
            "fell_back_iface": fell_back_iface,
            "apipa": apipa,
        }

    def run(self, parent_geom=None):

        # If the window is already open, bring it to the front
        if _bring_window_to_front(self.lan_win):
            return self.lan_win

        # Create hidden window
        self.lan_win = _create_centered_tool_window(self.parent, "LAN Discovery", parent_geom=parent_geom)
        lanscan_win = self.lan_win

        # Signal any previous window's scan to stop without blocking the new session
        if self.stop_event is not None:
            self.stop_event.set()

        # Per-window isolated session state (queue, logger, buffer, thread, run_id)
        session_id = uuid.uuid4().hex[:8]
        log_level, log_file = _parse_log_cli_args()

        win_log_buffer = _ThreadSafeLogBuffer()
        self.log_buffer = win_log_buffer

        win_logger = setup_logger(
            f"secuditor.lanscan.{session_id}",
            level=log_level,
            logfile=log_file,
            log_buffer=win_log_buffer,
        )
        self.logger = win_logger

        ui_queue: "queue.Queue" = queue.Queue()
        win_text_handler = _QueueTextLogHandler(ui_queue)
        win_logger.addHandler(win_text_handler)
        self.text_handler = win_text_handler

        win_stop_event = threading.Event()
        self.stop_event = win_stop_event
        self.scan_results = []

        win_state = {
            "thread": None,
            "run_stop_event": None,
            "run_id": 0,
            "closed": False,
            "poll_job": None,
        }

        # Status
        status_var = tk.StringVar(value="Ready")

        ttk.Label(
            lanscan_win,
            textvariable=status_var
        ).pack(pady=(10, 5))

        # Spinner
        progress = ttk.Progressbar(
            lanscan_win,
            mode="indeterminate",
            length=300
        )
        progress.pack(pady=5)

        # --- Read-only Log window ---
        txt = _create_scrolled_log_text(lanscan_win)

        win_logger.info("Secuditor Network Discovery Log")

        # Worker
        def scan_worker(run_stop_event, run_id):

            start_time = time.time()

            try:

                target = self._resolve_scan_target()
                interface = target["interface"]
                local = target["local_ip"]
                mac = target["mac"]
                subnet = target["subnet"]
                extra_ips = target["extra_ips"]
                gw_ips = target["gw_ips"]

                win_logger.info("")
                win_logger.info(f"Interface: {interface or 'N/A'}")
                win_logger.info(f"Local MAC: {mac or 'N/A'}")
                win_logger.info(f"Local Adapter IP: {local or 'N/A'}")
                if gw_ips:
                    win_logger.info(f"Default Gateway(s): {', '.join(gw_ips)}")

                if target["vpn_active"]:
                    if target["fell_back_iface"] and subnet is not None:
                        win_logger.warning(
                            "VPN connection detected — switched from tunnel interface to physical LAN adapter and Default Gateway."
                        )
                    elif subnet is not None:
                        win_logger.warning(
                            "VPN connection detected — LAN discovery may be restricted by VPN routing. Scanning available local network and Default Gateway."
                        )
                    elif extra_ips:
                        win_logger.warning(
                            "VPN connection detected — unable to determine physical LAN subnet. Scanning Default Gateway only."
                        )
                    else:
                        win_logger.warning(
                            "VPN connection detected — no scannable local LAN subnet or Default Gateway found."
                        )

                if target["apipa"]:
                    win_logger.warning("APIPA detected (169.254.x.x). No DHCP lease — LAN scan disabled.")
                elif subnet is not None:
                    win_logger.info(f"Detected Subnet: {subnet}")
                elif not target["vpn_active"]:
                    if extra_ips:
                        win_logger.warning(
                            "Unable to determine local subnet mask — scanning Default Gateway only."
                        )
                    elif isinstance(local, str) and "." in local:
                        win_logger.warning("Unable to determine network mask — LAN scan disabled.")
                    else:
                        win_logger.warning("Subnet detection skipped (IPv6 or no IP)")

                if (not subnet and not extra_ips) or run_stop_event.is_set():
                    return

                results = self.test_print(
                    subnet=subnet,
                    local_ip=local,
                    do_port_scan=True,
                    stop_event=run_stop_event,
                    extra_ips=extra_ips,
                    logger=win_logger,
                )

                if self.lan_win is lanscan_win:
                    self.scan_results = results

            finally:

                elapsed = time.time() - start_time

                win_logger.info("")
                win_logger.info(f"LAN scan finished in {elapsed:.1f}s")

                ui_queue.put(("done", (run_id, run_stop_event.is_set())))

        # Buttons
        def start_scan():

            if win_state["thread"] and win_state["thread"].is_alive():
                return

            txt.config(state="normal")
            txt.delete("1.0", "end")
            txt.config(state="disabled")

            win_log_buffer.clear()

            run_stop_event = threading.Event()
            win_state["run_stop_event"] = run_stop_event
            win_state["run_id"] += 1
            current_run_id = win_state["run_id"]
            self.stop_event = run_stop_event

            btn_start["state"] = "disabled"
            btn_stop["state"] = "normal"

            status_var.set("Scanning...")

            progress.start(15)

            t = threading.Thread(
                target=scan_worker,
                args=(run_stop_event, current_run_id),
                daemon=True
            )
            win_state["thread"] = t
            self.scan_thread = t

            t.start()

        def stop_scan():

            if win_state["run_stop_event"] is not None:
                win_state["run_stop_event"].set()

            try:
                if lanscan_win.winfo_exists():
                    status_var.set("Stopping...")
                    btn_stop["state"] = "disabled"

            except tk.TclError:
                pass

            win_logger.warning("Stop requested...")

        def export_logs():
            _export_log_buffer(
                lanscan_win,
                "Export Network Discovery Log",
                win_log_buffer,
                handle_errors=True
            )

        # Buttons Frame
        buttons = ttk.Frame(lanscan_win)
        buttons.pack(pady=10)

        btn_start = ttk.Button(
            buttons,
            text="Start Scan",
            command=start_scan
        )
        btn_start.grid(row=0, column=0, padx=5)

        btn_stop = ttk.Button(
            buttons,
            text="Stop",
            command=stop_scan,
            state="disabled"
        )
        btn_stop.grid(row=0, column=1, padx=5)

        btn_export = ttk.Button(
            buttons,
            text="Export Logs",
            command=export_logs
        )
        btn_export.grid(row=0, column=2, padx=5)

        # Main-thread UI queue poller (drains logs FIFO before applying done state)
        def drain_ui_queue():
            if win_state["closed"]:
                return
            try:
                if not lanscan_win.winfo_exists():
                    win_state["closed"] = True
                    return

                log_batch = []
                done_payload = None
                while True:
                    try:
                        kind, payload = ui_queue.get_nowait()
                    except queue.Empty:
                        break
                    if kind == "log":
                        log_batch.append(payload)
                    elif kind == "done":
                        done_payload = payload

                if log_batch:
                    txt.config(state="normal")
                    txt.insert("end", "\n".join(log_batch) + "\n")
                    txt.see("end")
                    txt.config(state="disabled")

                if done_payload is not None:
                    finished_run_id, was_stopped = done_payload
                    if finished_run_id == win_state["run_id"]:
                        progress.stop()
                        status_var.set("Stopped" if was_stopped else "Finished")
                        btn_start["state"] = "normal"
                        btn_stop["state"] = "disabled"

                win_state["poll_job"] = lanscan_win.after(40, drain_ui_queue)
            except (tk.TclError, RuntimeError):
                win_state["closed"] = True

        def on_close():
            if win_state["closed"]:
                return
            win_state["closed"] = True

            if win_state["poll_job"] is not None:
                try:
                    lanscan_win.after_cancel(win_state["poll_job"])
                except (tk.TclError, RuntimeError):
                    pass
                win_state["poll_job"] = None

            win_stop_event.set()
            if win_state["run_stop_event"] is not None:
                win_state["run_stop_event"].set()

            _close_logger_handlers(win_logger)
            if self.text_handler is win_text_handler:
                self.text_handler = None

            if self.lan_win is lanscan_win:
                self.lan_win = None

            try:
                if lanscan_win.winfo_exists():
                    lanscan_win.destroy()
            except (tk.TclError, RuntimeError):
                pass

        lanscan_win.protocol("WM_DELETE_WINDOW", on_close)
        lanscan_win.bind("<Destroy>", lambda e: on_close() if e.widget is lanscan_win else None)

        win_state["poll_job"] = lanscan_win.after(40, drain_ui_queue)

        # Show the window ONLY after the entire UI has been created.
        _apply_dark_titlebar(lanscan_win)
        lanscan_win.deiconify()
        lanscan_win.lift()
        lanscan_win.focus_force()

        return lanscan_win


# ===== CLASS Wi-Fi Security Analyzer =====
class WifiAuditor:
    """Read-only Wi-Fi Security Analyzer using Windows native wlanapi.dll."""

    RESCAN_COOLDOWN_SEC = 6.0

    # DOT11_AUTH_ALGORITHM
    _AUTH_NAMES = {
        1: "Open",
        2: "Shared Key (WEP)",
        3: "WPA-Enterprise",
        4: "WPA-Personal",
        5: "WPA-None",
        6: "WPA2-Enterprise",
        7: "WPA2-Personal",
        8: "WPA3-Enterprise (192-bit)",
        9: "WPA3-Personal (SAE)",
        10: "Enhanced Open (OWE)",
        11: "WPA3-Enterprise",
    }

    # DOT11_CIPHER_ALGORITHM
    _CIPHER_NAMES = {
        0: "None",
        1: "WEP-40",
        2: "TKIP",
        4: "AES-CCMP",
        5: "WEP-104",
        6: "BIP",
        8: "GCMP-128",
        9: "GCMP-256",
        10: "CCMP-256",
        256: "WPA-Group",
        257: "WEP",
    }

    # DOT11_PHY_TYPE
    _PHY_NAMES = {
        1: "FHSS",
        2: "DSSS",
        3: "IR",
        4: "802.11a",
        5: "802.11b",
        6: "802.11g",
        7: "802.11n (Wi-Fi 4)",
        8: "802.11ac (Wi-Fi 5)",
        9: "802.11ad",
        10: "802.11ax (Wi-Fi 6/6E)",
        11: "802.11be (Wi-Fi 7)",
    }

    # WLAN_INTERFACE_STATE
    _IFACE_STATE_NAMES = {
        0: "Not Ready",
        1: "Connected",
        2: "Ad-Hoc Formed",
        3: "Disconnecting",
        4: "Disconnected",
        5: "Associating",
        6: "Discovering",
        7: "Authenticating",
    }

    # RSN (IEEE 802.11) OUI 00:0F:AC cipher & AKM suites
    _RSN_CIPHER_SUITES = {
        1: "WEP-40",
        2: "TKIP",
        4: "AES-CCMP",
        5: "WEP-104",
        8: "GCMP-128",
        9: "GCMP-256",
        10: "CCMP-256",
    }
    _RSN_AKM_SUITES = {
        1: "WPA2-Enterprise",
        2: "WPA2-Personal",
        3: "WPA2-Enterprise (FT)",
        4: "WPA2-Personal (FT)",
        5: "WPA2-Enterprise",
        6: "WPA2-Personal",
        8: "WPA3-Personal (SAE)",
        9: "WPA3-Personal (FT-SAE)",
        12: "WPA3-Enterprise (192-bit)",
        18: "Enhanced Open (OWE)",
        24: "WPA3-Personal (SAE-EXT)",
    }

    def __init__(self, parent=None):
        self.parent = parent
        self.wifi_win = None
        self.stop_event: Optional[threading.Event] = None
        self.scan_thread: Optional[threading.Thread] = None
        self.log_buffer = None
        self.logger = None
        self.text_handler = None

    @staticmethod
    def _sanitize_ssid(raw_bytes: bytes) -> str:
        """Decode untrusted SSID bytes safely, stripping control and BiDi override characters."""
        if not raw_bytes:
            return "<Hidden SSID>"
        text = raw_bytes.decode("utf-8", errors="replace")
        cleaned_chars = []
        for ch in text:
            cp = ord(ch)
            # Strip C0/C1 control characters and Unicode BiDi override/isolate characters
            if cp < 0x20 or (0x7F <= cp <= 0x9F):
                continue
            if cp in (0x200E, 0x200F, 0x061C) or (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
                continue
            cleaned_chars.append(ch)
        cleaned = "".join(cleaned_chars).strip()
        if not cleaned:
            return "<Hidden SSID>"
        return cleaned[:48]

    @staticmethod
    def _format_bssid(mac_bytes) -> str:
        return ":".join(f"{int(b):02X}" for b in mac_bytes)

    @staticmethod
    def _lookup_bssid_vendor(bssid: str, oui_db: Dict[str, str]) -> str:
        if not bssid or len(bssid) < 8:
            return "Unknown"
        mac_key = bssid.strip().upper()
        # Normalize MAC separators to match oui.csv cache format (e.g., "00-00-0C")
        oui = mac_key[:8].replace(":", "-")
        vendor = oui_db.get(oui)
        if vendor:
            return vendor
        try:
            first_octet = int(mac_key[:2], 16)
            if first_octet & 0x02:
                return "Randomized MAC"
        except ValueError:
            pass
        return "Unknown"

    @staticmethod
    def _freq_khz_to_band_channel(freq_khz: int):
        """Convert WLAN center frequency in kHz to (band_str, channel_str)."""
        if not freq_khz:
            return "Unknown", "?"
        mhz = int(round(freq_khz / 1000.0))
        if mhz == 2484:
            return "2.4 GHz", "14"
        if 2412 <= mhz <= 2472:
            return "2.4 GHz", str((mhz - 2407) // 5)
        if 5160 <= mhz <= 5895:
            return "5 GHz", str((mhz - 5000) // 5)
        if 5955 <= mhz <= 7115:
            return "6 GHz", str((mhz - 5950) // 5)
        return f"{mhz} MHz", "?"

    @staticmethod
    def _grade_security(auth: str, cipher: str):
        """Return (grade_label, risk_level) where risk_level in ('Strong', 'Good', 'Medium', 'High', 'Unknown')."""
        auth_u = (auth or "").upper()
        cipher_u = (cipher or "").upper()

        if "WEP" in auth_u or "WEP" in cipher_u:
            return "WEP [High Risk]", "High"
        if "OWE" in auth_u or "ENHANCED OPEN" in auth_u:
            return "Enhanced Open (OWE) [Good]", "Good"
        if auth_u == "OPEN" or (cipher_u == "NONE" and "WPA" not in auth_u):
            return "Open / Unencrypted [High Risk]", "High"
        if "TKIP" in cipher_u:
            return f"{auth} (TKIP) [Weak / Medium Risk]", "Medium"
        if auth_u.startswith("WPA-") or auth_u == "WPA":
            return f"{auth} [Weak / Medium Risk]", "Medium"
        if "WPA3" in auth_u:
            return f"{auth} [Strong]", "Strong"
        if "WPA2" in auth_u:
            return f"{auth} [Good]", "Good"
        return f"{auth or 'Unknown'}", "Unknown"

    @classmethod
    def _parse_bss_security_from_ies(cls, ie_bytes: bytes, capability_info: int):
        """Parse 802.11 Information Elements (RSN IE 48 & WPA IE 221) for per-BSSID security."""
        import struct

        rsn_akms = []
        rsn_ciphers = []
        pmf_state = ""
        wpa1_ciphers = []
        wpa1_akms = []

        pos = 0
        total = len(ie_bytes)
        while pos + 2 <= total:
            ie_id = ie_bytes[pos]
            ie_len = ie_bytes[pos + 1]
            data_start = pos + 2
            data_end = data_start + ie_len
            if data_end > total:
                break
            body = ie_bytes[data_start:data_end]
            pos = data_end

            # IE 48: RSN (WPA2 / WPA3 / OWE)
            if ie_id == 48 and len(body) >= 8:
                try:
                    # version (2), group cipher (4), pairwise count (2)
                    off = 6
                    pw_count = struct.unpack_from("<H", body, off)[0]
                    off += 2
                    for _ in range(pw_count):
                        if off + 4 > len(body):
                            break
                        if body[off:off + 3] == b"\x00\x0f\xac":
                            cname = cls._RSN_CIPHER_SUITES.get(body[off + 3])
                            if cname and cname not in rsn_ciphers:
                                rsn_ciphers.append(cname)
                        off += 4
                    if off + 2 <= len(body):
                        akm_count = struct.unpack_from("<H", body, off)[0]
                        off += 2
                        for _ in range(akm_count):
                            if off + 4 > len(body):
                                break
                            if body[off:off + 3] == b"\x00\x0f\xac":
                                aname = cls._RSN_AKM_SUITES.get(body[off + 3])
                                if aname and aname not in rsn_akms:
                                    rsn_akms.append(aname)
                            off += 4
                    if off + 2 <= len(body):
                        rsn_caps = struct.unpack_from("<H", body, off)[0]
                        mfpr = bool(rsn_caps & 0x0040)
                        mfpc = bool(rsn_caps & 0x0080)
                        if mfpr:
                            pmf_state = "PMF Required"
                        elif mfpc:
                            pmf_state = "PMF Capable"
                except struct.error:
                    pass

            # IE 221: Vendor-specific WPA1 (OUI 00:50:F2, type 01)
            elif ie_id == 221 and len(body) >= 12 and body[:4] == b"\x00\x50\xf2\x01":
                try:
                    off = 10  # OUI(3)+type(1)+ver(2)+multicast(4)
                    pw_count = struct.unpack_from("<H", body, off)[0]
                    off += 2
                    for _ in range(pw_count):
                        if off + 4 > len(body):
                            break
                        if body[off:off + 3] == b"\x00\x50\xf2":
                            ctype = body[off + 3]
                            cname = {2: "TKIP", 4: "AES-CCMP"}.get(ctype)
                            if cname and cname not in wpa1_ciphers:
                                wpa1_ciphers.append(cname)
                        off += 4
                    if off + 2 <= len(body):
                        akm_count = struct.unpack_from("<H", body, off)[0]
                        off += 2
                        for _ in range(akm_count):
                            if off + 4 > len(body):
                                break
                            if body[off:off + 3] == b"\x00\x50\xf2":
                                atype = body[off + 3]
                                aname = {1: "WPA-Enterprise", 2: "WPA-Personal"}.get(atype)
                                if aname and aname not in wpa1_akms:
                                    wpa1_akms.append(aname)
                            off += 4
                except struct.error:
                    pass

        if rsn_akms:
            # Prefer strongest advertised AKM while preserving WPA2/WPA3 transition note
            has_wpa3 = any("WPA3" in a for a in rsn_akms)
            has_wpa2 = any("WPA2" in a for a in rsn_akms)
            has_owe = any("OWE" in a for a in rsn_akms)
            if has_wpa3 and has_wpa2:
                auth = "WPA2/WPA3-Personal" if any("Personal" in a for a in rsn_akms) else "WPA2/WPA3-Enterprise"
            elif has_wpa3:
                auth = next(a for a in rsn_akms if "WPA3" in a)
            elif has_owe:
                auth = "Enhanced Open (OWE)"
            else:
                auth = rsn_akms[0]
            cipher = "/".join(rsn_ciphers) if rsn_ciphers else "AES-CCMP"
            return auth, cipher, pmf_state

        if wpa1_akms:
            auth = wpa1_akms[0]
            cipher = "/".join(wpa1_ciphers) if wpa1_ciphers else "TKIP"
            return auth, cipher, ""

        # No RSN or WPA IE — check 802.11 Privacy capability bit (bit 4 = 0x0010)
        if capability_info & 0x0010:
            return "WEP", "WEP", ""
        return "Open", "None", ""

    @classmethod
    def _analyze_anomalies(cls, current_connections: List[dict], bss_entries: List[dict]) -> List[dict]:
        """Identify genuine Wi-Fi security risks and Evil-Twin indicators without mesh false positives."""
        warnings: List[dict] = []

        # 1. Active connection security checks
        for conn in current_connections:
            ssid = conn.get("ssid", "<Hidden SSID>")
            auth = conn.get("auth", "Unknown")
            cipher = conn.get("cipher", "Unknown")
            _, risk = cls._grade_security(auth, cipher)
            if risk == "High":
                warnings.append({
                    "severity": "HIGH",
                    "title": f"Active connection '{ssid}' uses insecure encryption ({auth} / {cipher})",
                    "detail": "Traffic on this wireless link can be intercepted locally. Avoid sensitive logins or use a trusted VPN.",
                })
            elif risk == "Medium":
                warnings.append({
                    "severity": "MEDIUM",
                    "title": f"Active connection '{ssid}' uses deprecated security ({auth} / {cipher})",
                    "detail": "Legacy WPA/TKIP is vulnerable to downgrade and cryptanalytic attacks. Prefer WPA2-AES or WPA3.",
                })

        # 2. Group visible BSSIDs by non-hidden SSID for Evil-Twin / downgrade analysis
        by_ssid: Dict[str, List[dict]] = {}
        for entry in bss_entries:
            ssid = entry.get("ssid", "")
            if not ssid or ssid == "<Hidden SSID>":
                continue
            by_ssid.setdefault(ssid, []).append(entry)

        for ssid, aps in sorted(by_ssid.items(), key=lambda kv: kv[0].lower()):
            if len(aps) < 2:
                continue

            has_encrypted = any(ap.get("risk") in ("Strong", "Good") for ap in aps)
            has_open_or_wep = any(ap.get("risk") == "High" for ap in aps)

            if has_encrypted and has_open_or_wep:
                open_bssids = ", ".join(ap["bssid"] for ap in aps if ap.get("risk") == "High")[:80]
                enc_modes = ", ".join(sorted({ap["auth"] for ap in aps if ap.get("risk") in ("Strong", "Good")}))
                warnings.append({
                    "severity": "HIGH",
                    "title": f"Potential Evil Twin / Security Downgrade on SSID '{ssid}'",
                    "detail": f"Broadcast simultaneously as {enc_modes} AND unencrypted/WEP (BSSID: {open_bssids}).",
                })

            # Mixed vendor OUI check (only when 2+ distinct non-Unknown vendors appear for the same SSID)
            vendors = sorted({
                ap.get("vendor", "Unknown")
                for ap in aps
                if ap.get("vendor") and ap.get("vendor") != "Unknown"
            })
            if len(vendors) >= 2:
                warnings.append({
                    "severity": "ADVISORY",
                    "title": f"Mixed AP hardware vendors detected for SSID '{ssid}' ({len(aps)} APs)",
                    "detail": f"Vendors seen: {', '.join(v[:15] for v in vendors[:4])}. Common with range extenders, but verify if unexpected on a corporate/home network.",
                })

        return warnings

    @classmethod
    def collect_wifi_audit(cls, active_rescan: bool = False, stop_event: Optional[threading.Event] = None) -> dict:
        """
        Read-only Wi-Fi audit via Windows native wlanapi.dll.
        Never reads saved Wi-Fi profiles or passwords; never modifies connection state.
        """
        result = {
            "status": "ok",
            "message": "",
            "location_blocked": False,
            "interfaces": [],
            "current_connections": [],
            "networks": [],
            "warnings": [],
        }

        if not IS_WINDOWS:
            result["status"] = "unsupported"
            result["message"] = "Wi-Fi security analysis is only supported on Windows."
            return result

        import ctypes
        from ctypes import wintypes

        try:
            wlan_dll = _system_exe("wlanapi.dll")
            if not os.path.isabs(wlan_dll) or not os.path.isfile(wlan_dll):
                raise OSError("wlanapi.dll not present in System32")
            wlan = ctypes.WinDLL(wlan_dll, use_last_error=True)
        except OSError:
            result["status"] = "unavailable"
            result["message"] = "Windows WLAN API (wlanapi.dll) is not available on this system."
            return result

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _DOT11_SSID(ctypes.Structure):
            _fields_ = [
                ("uSSIDLength", ctypes.c_ulong),
                ("ucSSID", ctypes.c_ubyte * 32),
            ]

        class _WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ("InterfaceGuid", _GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_uint),
            ]

        class _WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("dot11Ssid", _DOT11_SSID),
                ("dot11BssType", ctypes.c_uint),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11PhyType", ctypes.c_uint),
                ("uDot11PhyIndex", ctypes.c_ulong),
                ("wlanSignalQuality", ctypes.c_ulong),
                ("ulRxRate", ctypes.c_ulong),
                ("ulTxRate", ctypes.c_ulong),
            ]

        class _WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("bSecurityEnabled", wintypes.BOOL),
                ("bOneXEnabled", wintypes.BOOL),
                ("dot11AuthAlgorithm", ctypes.c_uint),
                ("dot11CipherAlgorithm", ctypes.c_uint),
            ]

        class _WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("isState", ctypes.c_uint),
                ("wlanConnectionMode", ctypes.c_uint),
                ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", _WLAN_ASSOCIATION_ATTRIBUTES),
                ("wlanSecurityAttributes", _WLAN_SECURITY_ATTRIBUTES),
            ]

        class _WLAN_AVAILABLE_NETWORK(ctypes.Structure):
            _fields_ = [
                ("strProfileName", ctypes.c_wchar * 256),
                ("dot11Ssid", _DOT11_SSID),
                ("dot11BssType", ctypes.c_uint),
                ("uNumberOfBssids", ctypes.c_ulong),
                ("bNetworkConnectable", wintypes.BOOL),
                ("wlanNotConnectableReason", wintypes.DWORD),
                ("uNumberOfPhyTypes", ctypes.c_ulong),
                ("dot11PhyTypes", ctypes.c_uint * 8),
                ("bMorePhyTypes", wintypes.BOOL),
                ("wlanSignalQuality", ctypes.c_ulong),
                ("bSecurityEnabled", wintypes.BOOL),
                ("dot11DefaultAuthAlgorithm", ctypes.c_uint),
                ("dot11DefaultCipherAlgorithm", ctypes.c_uint),
                ("dwFlags", wintypes.DWORD),
                ("dwReserved", wintypes.DWORD),
            ]

        class _WLAN_RATE_SET(ctypes.Structure):
            _fields_ = [
                ("uRateSetLength", ctypes.c_ulong),
                ("usRateSet", ctypes.c_ushort * 126),
            ]

        class _WLAN_BSS_ENTRY(ctypes.Structure):
            _fields_ = [
                ("dot11Ssid", _DOT11_SSID),
                ("uPhyId", ctypes.c_ulong),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11BssType", ctypes.c_uint),
                ("dot11BssPhyType", ctypes.c_uint),
                ("lRssi", ctypes.c_long),
                ("uLinkQuality", ctypes.c_ulong),
                ("bInRegDomain", ctypes.c_ubyte),
                ("usBeaconPeriod", ctypes.c_ushort),
                ("ullTimestamp", ctypes.c_ulonglong),
                ("ullHostTimestamp", ctypes.c_ulonglong),
                ("usCapabilityInformation", ctypes.c_ushort),
                ("ulChCenterFrequency", ctypes.c_ulong),
                ("wlanRateSet", _WLAN_RATE_SET),
                ("ulIeOffset", ctypes.c_ulong),
                ("ulIeSize", ctypes.c_ulong),
            ]

        wlan.WlanOpenHandle.argtypes = [wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE)]
        wlan.WlanOpenHandle.restype = wintypes.DWORD
        wlan.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        wlan.WlanCloseHandle.restype = wintypes.DWORD
        wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        wlan.WlanFreeMemory.restype = None
        wlan.WlanEnumInterfaces.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        wlan.WlanEnumInterfaces.restype = wintypes.DWORD
        wlan.WlanQueryInterface.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.c_uint,
            ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
        ]
        wlan.WlanQueryInterface.restype = wintypes.DWORD
        wlan.WlanGetAvailableNetworkList.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), wintypes.DWORD,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        wlan.WlanGetAvailableNetworkList.restype = wintypes.DWORD
        wlan.WlanGetNetworkBssList.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.c_void_p,
            ctypes.c_uint, wintypes.BOOL, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        wlan.WlanGetNetworkBssList.restype = wintypes.DWORD
        wlan.WlanScan.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        wlan.WlanScan.restype = wintypes.DWORD

        oui_db = load_oui_database() or {}
        neg_ver = wintypes.DWORD(0)
        h_client = wintypes.HANDLE()
        rc = wlan.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(h_client))
        if rc == 1062:  # ERROR_SERVICE_NOT_ACTIVE
            result["status"] = "service_stopped"
            result["message"] = "WLAN AutoConfig service (WlanSvc) is not running."
            return result
        if rc == 5:  # ERROR_ACCESS_DENIED
            result["status"] = "access_denied"
            result["message"] = "Access denied opening Windows WLAN service."
            return result
        if rc != 0:
            result["status"] = "error"
            result["message"] = f"Unable to open Windows WLAN API (error {rc})."
            return result

        try:
            p_if_list = ctypes.c_void_p()
            rc = wlan.WlanEnumInterfaces(h_client, None, ctypes.byref(p_if_list))
            if rc != 0 or not p_if_list.value:
                result["status"] = "error"
                result["message"] = f"Failed to enumerate wireless interfaces (error {rc})."
                return result

            iface_records = []
            try:
                num_ifaces = ctypes.c_uint.from_address(p_if_list.value).value
                base_addr = p_if_list.value + 8
                stride = ctypes.sizeof(_WLAN_INTERFACE_INFO)
                for idx in range(num_ifaces):
                    info = _WLAN_INTERFACE_INFO.from_address(base_addr + idx * stride)
                    guid_copy = _GUID()
                    ctypes.memmove(ctypes.byref(guid_copy), ctypes.byref(info.InterfaceGuid), ctypes.sizeof(_GUID))
                    state_name = cls._IFACE_STATE_NAMES.get(info.isState, f"State({info.isState})")
                    iface_records.append((guid_copy, info.strInterfaceDescription, info.isState, state_name))
                    result["interfaces"].append({
                        "description": info.strInterfaceDescription,
                        "state": state_name,
                    })
            finally:
                wlan.WlanFreeMemory(p_if_list)

            if not iface_records:
                result["status"] = "no_adapter"
                result["message"] = "No wireless network adapter detected on this machine."
                return result

            # Optional throttled active rescan
            if active_rescan:
                for guid_copy, _, _, _ in iface_records:
                    if stop_event and stop_event.is_set():
                        return result
                    try:
                        wlan.WlanScan(h_client, ctypes.byref(guid_copy), None, None, None)
                    except Exception:
                        pass
                # Brief cancellable wait for driver BSS cache refresh
                for _ in range(15):
                    if stop_event and stop_event.is_set():
                        return result
                    time.sleep(0.1)

            seen_bssids = set()
            for guid_copy, desc, state_code, state_name in iface_records:
                if stop_event and stop_event.is_set():
                    break

                # 1. Query active connection (wlan_intf_opcode_current_connection = 7)
                if state_code == 1:
                    data_size = wintypes.DWORD(0)
                    p_conn = ctypes.c_void_p()
                    q_rc = wlan.WlanQueryInterface(
                        h_client, ctypes.byref(guid_copy), 7, None,
                        ctypes.byref(data_size), ctypes.byref(p_conn), None,
                    )
                    if q_rc == 0 and p_conn.value and data_size.value >= ctypes.sizeof(_WLAN_CONNECTION_ATTRIBUTES):
                        try:
                            conn = _WLAN_CONNECTION_ATTRIBUTES.from_address(p_conn.value)
                            assoc = conn.wlanAssociationAttributes
                            sec = conn.wlanSecurityAttributes
                            ssid_len = min(int(assoc.dot11Ssid.uSSIDLength), 32)
                            ssid = cls._sanitize_ssid(bytes(assoc.dot11Ssid.ucSSID[:ssid_len]))
                            bssid = cls._format_bssid(assoc.dot11Bssid)
                            auth = cls._AUTH_NAMES.get(sec.dot11AuthAlgorithm, f"Auth({sec.dot11AuthAlgorithm})")
                            cipher = cls._CIPHER_NAMES.get(sec.dot11CipherAlgorithm, f"Cipher({sec.dot11CipherAlgorithm})")
                            phy = cls._PHY_NAMES.get(assoc.dot11PhyType, f"PHY({assoc.dot11PhyType})")
                            grade, risk = cls._grade_security(auth, cipher)
                            result["current_connections"].append({
                                "adapter": desc,
                                "ssid": ssid,
                                "bssid": bssid,
                                "vendor": cls._lookup_bssid_vendor(bssid, oui_db),
                                "auth": auth,
                                "cipher": cipher,
                                "grade": grade,
                                "risk": risk,
                                "signal_pct": int(assoc.wlanSignalQuality),
                                "phy": phy,
                                "rx_mbps": round(assoc.ulRxRate / 1000.0, 1),
                                "tx_mbps": round(assoc.ulTxRate / 1000.0, 1),
                            })
                        finally:
                            wlan.WlanFreeMemory(p_conn)
                    elif q_rc == 5:
                        result["location_blocked"] = True

                # 2. Available network list (fallback auth/cipher map by SSID)
                avail_map: Dict[str, tuple] = {}
                p_avail = ctypes.c_void_p()
                av_rc = wlan.WlanGetAvailableNetworkList(
                    h_client, ctypes.byref(guid_copy), 0x00000003, None, ctypes.byref(p_avail)
                )
                if av_rc == 0 and p_avail.value:
                    try:
                        n_avail = ctypes.c_uint.from_address(p_avail.value).value
                        a_base = p_avail.value + 8
                        a_stride = ctypes.sizeof(_WLAN_AVAILABLE_NETWORK)
                        for idx in range(n_avail):
                            net = _WLAN_AVAILABLE_NETWORK.from_address(a_base + idx * a_stride)
                            slen = min(int(net.dot11Ssid.uSSIDLength), 32)
                            ssid = cls._sanitize_ssid(bytes(net.dot11Ssid.ucSSID[:slen]))
                            auth = cls._AUTH_NAMES.get(net.dot11DefaultAuthAlgorithm, "Unknown")
                            cipher = cls._CIPHER_NAMES.get(net.dot11DefaultCipherAlgorithm, "Unknown")
                            avail_map.setdefault(ssid, (auth, cipher, int(net.wlanSignalQuality)))
                    finally:
                        wlan.WlanFreeMemory(p_avail)
                elif av_rc == 5:
                    result["location_blocked"] = True

                # 3. Per-BSSID list (exact BSSID, RSSI, frequency/channel, and raw RSN/WPA IEs)
                p_bss = ctypes.c_void_p()
                bss_rc = wlan.WlanGetNetworkBssList(
                    h_client, ctypes.byref(guid_copy), None, 3, False, None, ctypes.byref(p_bss)
                )
                if bss_rc == 5:
                    result["location_blocked"] = True
                elif bss_rc == 0 and p_bss.value:
                    try:
                        total_size = ctypes.c_uint.from_address(p_bss.value).value
                        n_bss = ctypes.c_uint.from_address(p_bss.value + 4).value
                        b_base = p_bss.value + 8
                        b_stride = ctypes.sizeof(_WLAN_BSS_ENTRY)
                        for idx in range(n_bss):
                            entry_addr = b_base + idx * b_stride
                            if (entry_addr - p_bss.value) + b_stride > total_size:
                                break
                            bss = _WLAN_BSS_ENTRY.from_address(entry_addr)
                            slen = min(int(bss.dot11Ssid.uSSIDLength), 32)
                            ssid = cls._sanitize_ssid(bytes(bss.dot11Ssid.ucSSID[:slen]))
                            bssid = cls._format_bssid(bss.dot11Bssid)
                            dedup_key = (ssid, bssid)
                            if dedup_key in seen_bssids:
                                continue
                            seen_bssids.add(dedup_key)

                            ie_bytes = b""
                            if bss.ulIeOffset > 0 and bss.ulIeSize > 0:
                                ie_start = entry_addr + bss.ulIeOffset
                                ie_rel_end = (ie_start - p_bss.value) + bss.ulIeSize
                                if ie_rel_end <= total_size and bss.ulIeSize <= 65536:
                                    ie_bytes = ctypes.string_at(ie_start, bss.ulIeSize)

                            if ie_bytes:
                                auth, cipher, pmf = cls._parse_bss_security_from_ies(
                                    ie_bytes, int(bss.usCapabilityInformation)
                                )
                            elif ssid in avail_map:
                                auth, cipher, _ = avail_map[ssid]
                                pmf = ""
                            else:
                                auth = "WEP" if (bss.usCapabilityInformation & 0x0010) else "Open"
                                cipher = "WEP" if auth == "WEP" else "None"
                                pmf = ""

                            grade, risk = cls._grade_security(auth, cipher)
                            band, channel = cls._freq_khz_to_band_channel(int(bss.ulChCenterFrequency))
                            vendor = cls._lookup_bssid_vendor(bssid, oui_db)
                            result["networks"].append({
                                "ssid": ssid,
                                "bssid": bssid,
                                "vendor": vendor,
                                "auth": auth,
                                "cipher": cipher,
                                "pmf": pmf,
                                "grade": grade,
                                "risk": risk,
                                "signal_pct": int(bss.uLinkQuality),
                                "rssi_dbm": int(bss.lRssi),
                                "band": band,
                                "channel": channel,
                                "phy": cls._PHY_NAMES.get(bss.dot11BssPhyType, ""),
                            })
                    finally:
                        wlan.WlanFreeMemory(p_bss)

            # Sort nearby networks by signal strength descending
            result["networks"].sort(key=lambda n: (n["signal_pct"], n["rssi_dbm"]), reverse=True)
            result["warnings"] = cls._analyze_anomalies(result["current_connections"], result["networks"])
            return result
        finally:
            wlan.WlanCloseHandle(h_client, None)

    @classmethod
    def format_audit_report(cls, audit: dict) -> List[str]:
        """Format structured Wi-Fi audit data into clean, readable report lines."""
        lines: List[str] = []
        status = audit.get("status", "ok")

        if status != "ok":
            lines.append(f"Status: {audit.get('message') or status}")
            return lines

        # 1. Wireless Adapters
        lines.append("Wireless Adapters:")
        for iface in audit.get("interfaces", []):
            lines.append(f"  - {iface['description']} ({iface['state']})")
        lines.append("")

        # 2. Current Connection Summary
        conns = audit.get("current_connections", [])
        lines.append("Active Wi-Fi Connection:")
        if not conns:
            lines.append("  Not currently connected to a Wi-Fi network.")
        else:
            for c in conns:
                lines.append(f"  SSID:       {c['ssid']}")
                lines.append(f"  Security:   {c['grade']} | Cipher: {c['cipher']}")
                lines.append(f"  BSSID:      {c['bssid']} ({c['vendor'][:15]})")
                lines.append(
                    f"  Link:       Signal {c['signal_pct']}% | PHY: {c['phy']} | "
                    f"Rx {c['rx_mbps']} Mbps / Tx {c['tx_mbps']} Mbps"
                )
        lines.append("")

        # 3. Security Warnings
        warnings = audit.get("warnings", [])
        lines.append(f"Security Findings & Warnings ({len(warnings)}):")
        if not warnings:
            lines.append("  No active Wi-Fi security anomalies or Evil-Twin conflicts detected.")
        else:
            for w in warnings:
                lines.append(f"  [{w['severity']}] {w['title']}")
                lines.append(f"         -> {w['detail']}")
        lines.append("")

        # 4. Location privacy notice if applicable
        if audit.get("location_blocked"):
            lines.append(
                "[!] Nearby BSSID scan was restricted by Windows Location privacy settings."
            )
            lines.append(
                "    Enable Settings -> Privacy & security -> Location to inspect nearby Wi-Fi networks."
            )
            lines.append("")

        # 5. Nearby Networks Table
        nets = audit.get("networks", [])
        high_cnt = sum(1 for n in nets if n.get("risk") == "High")
        med_cnt = sum(1 for n in nets if n.get("risk") == "Medium")
        summary_note = ""
        if nets:
            summary_note = f"  (Open/WEP: {high_cnt} | Legacy WPA/TKIP: {med_cnt})"
        lines.append(f"Nearby Wi-Fi Access Points Detected: {len(nets)}{summary_note}")
        if not nets:
            if not audit.get("location_blocked"):
                lines.append("  No nearby Wi-Fi access points found in WLAN cache. Click 'Rescan' to probe.")
        else:
            lines.append("-" * 121)
            lines.append(
                f"{'SSID':<24} {'Security':<23} {'Cipher':<10} {'Band/Ch':<12} {' Signal':<12} {' BSSID':<18} {' Vendor'}"
            )
            lines.append("-" * 121)
            for n in nets:
                ssid_disp = n["ssid"][:23]
                sec_disp = n["auth"]
                if n.get("risk") == "High":
                    sec_disp = f"{sec_disp} [!]"
                elif n.get("risk") == "Medium":
                    sec_disp = f"{sec_disp} [~]"
                elif n.get("pmf") == "PMF Required":
                    sec_disp = f"{sec_disp} (PMF)"
                sec_disp = sec_disp[:22]
                cipher_disp = n["cipher"][:9]
                band_ch = f"{n['band']} Ch{n['channel']}"
                sig_disp = f"{n['signal_pct']:>3}% ({n['rssi_dbm']}dBm)"
                vendor_disp = n["vendor"][:15]
                lines.append(
                    f"{ssid_disp:<24} {sec_disp:<23} {cipher_disp:<10} {band_ch:<12} {sig_disp:<12} {n['bssid']:<18} {vendor_disp}"
                )

        return lines

    def run(self, parent_geom=None):
        """Open the standalone read-only Wi-Fi Security Analysis tool window."""
        if _bring_window_to_front(self.wifi_win):
            return self.wifi_win

        self.wifi_win = _create_centered_tool_window(
            self.parent, "Wi-Fi Security Analyzer", width=1020, height=580, parent_geom=parent_geom
        )
        wifi_win = self.wifi_win

        if self.stop_event is not None:
            self.stop_event.set()

        session_id = uuid.uuid4().hex[:8]
        log_level, log_file = _parse_log_cli_args()

        win_log_buffer = _ThreadSafeLogBuffer()
        self.log_buffer = win_log_buffer

        win_logger = setup_logger(
            f"secuditor.wifiaudit.{session_id}",
            level=log_level,
            logfile=log_file,
            log_buffer=win_log_buffer,
        )
        self.logger = win_logger

        ui_queue: "queue.Queue" = queue.Queue()
        win_text_handler = _QueueTextLogHandler(ui_queue)
        win_logger.addHandler(win_text_handler)
        self.text_handler = win_text_handler

        win_stop_event = threading.Event()
        self.stop_event = win_stop_event

        win_state = {
            "thread": None,
            "run_stop_event": None,
            "run_id": 0,
            "closed": False,
            "poll_job": None,
            "last_rescan_ts": 0.0,
        }

        status_var = tk.StringVar(value="Ready")
        ttk.Label(wifi_win, textvariable=status_var).pack(pady=(10, 5))

        progress = ttk.Progressbar(wifi_win, mode="indeterminate", length=300)
        progress.pack(pady=5)

        txt = _create_scrolled_log_text(wifi_win)

        def scan_worker(run_stop_event, run_id, active_rescan):
            start_time = time.time()
            try:
                mode_label = "Active Wi-Fi Rescan" if active_rescan else "Passive Wi-Fi Audit"
                win_logger.info(f"Secuditor Wi-Fi Security Analyzer ({mode_label})")
                win_logger.info("")

                audit = self.collect_wifi_audit(active_rescan=active_rescan, stop_event=run_stop_event)
                if run_stop_event.is_set():
                    return

                for line in self.format_audit_report(audit):
                    win_logger.info(line)
            except Exception as e:
                win_logger.error(f"Wi-Fi audit error: {e}")
            finally:
                elapsed = time.time() - start_time
                win_logger.info("")
                win_logger.info(f"Wi-Fi audit completed in {elapsed:.1f}s")
                ui_queue.put(("done", (run_id, run_stop_event.is_set())))

        def start_audit(active_rescan=False):
            if win_state["thread"] and win_state["thread"].is_alive():
                return

            if active_rescan:
                now = time.monotonic()
                remaining = self.RESCAN_COOLDOWN_SEC - (now - win_state["last_rescan_ts"])
                if remaining > 0.2:
                    status_var.set(f"Rescan cooldown ({remaining:.0f}s remaining)...")
                    return
                win_state["last_rescan_ts"] = now

            txt.config(state="normal")
            txt.delete("1.0", "end")
            txt.config(state="disabled")
            win_log_buffer.clear()

            run_stop_event = threading.Event()
            win_state["run_stop_event"] = run_stop_event
            win_state["run_id"] += 1
            current_run_id = win_state["run_id"]
            self.stop_event = run_stop_event

            btn_scan["state"] = "disabled"
            btn_rescan["state"] = "disabled"
            status_var.set("Rescanning Wi-Fi..." if active_rescan else "Auditing Wi-Fi...")
            progress.start(15)

            t = threading.Thread(
                target=scan_worker,
                args=(run_stop_event, current_run_id, active_rescan),
                daemon=True,
                name="WifiAudit-Worker",
            )
            win_state["thread"] = t
            self.scan_thread = t
            t.start()

        def export_logs():
            _export_log_buffer(
                wifi_win,
                "Export Wi-Fi Security Analyzer Log",
                win_log_buffer,
                handle_errors=True,
            )

        buttons = ttk.Frame(wifi_win)
        buttons.pack(pady=10)

        btn_scan = ttk.Button(
            buttons,
            text="Refresh",
            command=lambda: start_audit(active_rescan=False),
        )
        btn_scan.grid(row=0, column=0, padx=5)

        btn_rescan = ttk.Button(
            buttons,
            text="Rescan",
            command=lambda: start_audit(active_rescan=True),
        )
        btn_rescan.grid(row=0, column=1, padx=5)

        btn_export = ttk.Button(
            buttons,
            text="Export Logs",
            command=export_logs,
        )
        btn_export.grid(row=0, column=2, padx=5)

        def drain_ui_queue():
            if win_state["closed"]:
                return
            try:
                if not wifi_win.winfo_exists():
                    win_state["closed"] = True
                    return

                log_batch = []
                done_payload = None
                while True:
                    try:
                        kind, payload = ui_queue.get_nowait()
                    except queue.Empty:
                        break
                    if kind == "log":
                        log_batch.append(payload)
                    elif kind == "done":
                        done_payload = payload

                if log_batch:
                    txt.config(state="normal")
                    txt.insert("end", "\n".join(log_batch) + "\n")
                    txt.see("1.0")
                    txt.config(state="disabled")

                if done_payload is not None:
                    finished_run_id, was_stopped = done_payload
                    if finished_run_id == win_state["run_id"]:
                        progress.stop()
                        status_var.set("Stopped" if was_stopped else "Finished")
                        btn_scan["state"] = "normal"
                        btn_rescan["state"] = "normal"

                win_state["poll_job"] = wifi_win.after(40, drain_ui_queue)
            except (tk.TclError, RuntimeError):
                win_state["closed"] = True

        def on_close():
            if win_state["closed"]:
                return
            win_state["closed"] = True

            if win_state["poll_job"] is not None:
                try:
                    wifi_win.after_cancel(win_state["poll_job"])
                except (tk.TclError, RuntimeError):
                    pass
                win_state["poll_job"] = None

            win_stop_event.set()
            if win_state["run_stop_event"] is not None:
                win_state["run_stop_event"].set()

            _close_logger_handlers(win_logger)
            if self.text_handler is win_text_handler:
                self.text_handler = None

            if self.wifi_win is wifi_win:
                self.wifi_win = None

            try:
                if wifi_win.winfo_exists():
                    wifi_win.destroy()
            except (tk.TclError, RuntimeError):
                pass

        wifi_win.protocol("WM_DELETE_WINDOW", on_close)
        wifi_win.bind("<Destroy>", lambda e: on_close() if e.widget is wifi_win else None)

        win_state["poll_job"] = wifi_win.after(40, drain_ui_queue)

        _apply_dark_titlebar(wifi_win)
        wifi_win.deiconify()
        wifi_win.lift()
        wifi_win.focus_force()

        # Run passive audit immediately on open
        wifi_win.after(50, lambda: start_audit(active_rescan=False))

        return wifi_win


# ===== CLASS File Integrity & Signature Inspector (Filescan) =====
class FileChecker:
    """Strictly read-only File Hash, Authenticode/Catalog Signature, PE Static & Entropy Inspector."""

    CHUNK_SIZE = 1024 * 1024  # 1 MB streaming chunks
    MAX_SECTION_ENTROPY_BYTES = 64 * 1024 * 1024  # Cap per-section entropy read at 64 MB

    _PACKER_SECTION_NAMES = {
        "upx0", "upx1", "upx2", ".upx",
        ".aspack", ".adata", ".vmp0", ".vmp1", ".vmp2",
        ".themida", ".winlice", ".enigma1", ".enigma2",
        ".mpress1", ".mpress2", ".petite", ".nsp0", ".nsp1",
        ".packed", ".fsg", ".mew",
    }

    _PE_MACHINES = {
        0x014C: "x86 (32-bit)",
        0x8664: "x64 (64-bit)",
        0xAA64: "ARM64",
        0x01C0: "ARM",
        0x01C4: "ARMv7 Thumb-2",
        0x0200: "IA64 (Itanium)",
    }

    _PE_SUBSYSTEMS = {
        1: "Native / Driver",
        2: "Windows GUI",
        3: "Windows Console (CUI)",
        5: "OS/2 CUI",
        7: "POSIX CUI",
        9: "Windows CE GUI",
        10: "EFI Application",
        11: "EFI Boot Service Driver",
        12: "EFI Runtime Driver",
        14: "Xbox",
        16: "Windows Boot Application",
    }

    _WVT_ERROR_LABELS = {
        0x00000000: ("Valid", "Trusted digital signature verified"),
        0x800B0100: ("Unsigned", "No digital signature found"),
        0x800B0003: ("Unsigned (Non-SIP Format)", "File format does not carry an embedded Authenticode signature"),
        0x800B0004: ("Not Trusted", "Subject is not trusted for the specified action (TRUST_E_SUBJECT_NOT_TRUSTED)"),
        0x80096010: ("Tampered / Hash Mismatch", "File content was modified after signing (TRUST_E_BAD_DIGEST)"),
        0x800B0109: ("Untrusted Root", "Certificate chains to an untrusted root CA (CERT_E_UNTRUSTEDROOT)"),
        0x800B010A: ("Untrusted Chain", "Certificate chain could not be built to a trusted root"),
        0x800B0101: ("Expired", "Certificate is expired without a valid countersignature timestamp"),
        0x800B010C: ("Revoked", "Signing certificate has been revoked (CERT_E_REVOKED)"),
        0x800B010E: ("Revocation Check Failed", "Certificate revocation status could not be verified"),
        0x800B0111: ("Explicitly Distrusted", "Signing certificate is in the Windows Disallowed store"),
        0x800B010B: ("Invalid Purpose", "Certificate is not valid for code signing"),
        0x80092026: ("Policy Rejected", "Cryptographic trust policy rejected this file"),
    }

    def __init__(self, parent=None):
        self.parent = parent
        self.file_win = None
        self.stop_event: Optional[threading.Event] = None
        self.scan_thread: Optional[threading.Thread] = None
        self.log_buffer = None
        self.logger = None
        self.text_handler = None

    @staticmethod
    def _format_size(num_bytes: int) -> str:
        units = ("B", "KB", "MB", "GB", "TB")
        size = float(num_bytes)
        for unit in units:
            if size < 1024.0 or unit == units[-1]:
                if unit == "B":
                    return f"{int(size):,} B"
                return f"{size:.2f} {unit} ({num_bytes:,} B)"
            size /= 1024.0
        return f"{num_bytes:,} B"

    @staticmethod
    def _shannon_entropy_from_counts(counts: List[int], total: int) -> float:
        import math
        if total <= 0:
            return 0.0
        ent = 0.0
        inv_total = 1.0 / float(total)
        for c in counts:
            if c > 0:
                p = c * inv_total
                ent -= p * math.log2(p)
        return round(ent, 4)

    @staticmethod
    def _classify_entropy(entropy: float) -> str:
        if entropy <= 0.0:
            return "Empty / Zero"
        if entropy < 5.0:
            return "Low (plaintext / sparse data)"
        if entropy < 6.8:
            return "Normal (standard code / structured data)"
        if entropy < 7.2:
            return "Elevated (partially compressed / dense binary)"
        return "High (compressed, encrypted, or packed)"

    @staticmethod
    def _detect_magic_type(header: bytes, file_path: str) -> str:
        ext = os.path.splitext(file_path)[1].lower()
        if header.startswith(b"MZ"):
            return "Windows PE Binary (EXE/DLL/SYS)"
        if header.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
            return "Microsoft Compound Document (MSI / OLE)"
        if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            if ext in (".msix", ".appx"):
                return "Windows App Package (MSIX / APPX)"
            if ext in (".docx", ".xlsx", ".pptx"):
                return f"Office Open XML ({ext.upper().lstrip('.')})"
            if ext == ".jar":
                return "Java Archive (JAR)"
            return "ZIP Archive"
        if header.startswith(b"%PDF-"):
            return "PDF Document"
        if header.startswith(b"7z\xBC\xAF\x27\x1C"):
            return "7-Zip Archive"
        if header.startswith(b"Rar!\x1A\x07"):
            return "RAR Archive"
        if header.startswith(b"\x1F\x8B"):
            return "GZIP Compressed Data"
        if header.startswith(b"MSCF"):
            return "Microsoft Cabinet (CAB)"
        if header.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
            return "Windows Shortcut (LNK)"
        if header.startswith(b"\x7FELF"):
            return "ELF Binary (Linux/Unix)"
        if ext in (".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".js", ".py", ".sh", ".reg", ".inf"):
            return f"Script / Text ({ext.upper().lstrip('.')})"
        # Check if printable UTF-8 text
        if header and all((32 <= b <= 126) or b in (9, 10, 13) for b in header[:256]):
            return "Plaintext / ASCII"
        return f"Binary / Data ({ext.upper().lstrip('.') or 'unknown'})"

    @classmethod
    def _parse_pe_info(cls, file_path: str, file_size: int) -> Optional[dict]:
        """Safely inspect PE headers and per-section entropy using pure-Python struct reads (never loads code)."""
        import struct
        import datetime

        if file_size < 64:
            return None

        try:
            with open(file_path, "rb") as f:
                dos = f.read(64)
                if len(dos) < 64 or dos[:2] != b"MZ":
                    return None
                e_lfanew = struct.unpack_from("<I", dos, 60)[0]
                if e_lfanew < 64 or e_lfanew + 24 > file_size:
                    return None

                f.seek(e_lfanew)
                pe_hdr = f.read(24)
                if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
                    return None

                machine, num_sections, time_date_stamp, _, _, size_opt, characteristics = struct.unpack_from(
                    "<HHIIIHH", pe_hdr, 4
                )
                opt_bytes = f.read(min(size_opt, 4096))
                subsystem_name = "Unknown"
                is_pe32_plus = False
                if len(opt_bytes) >= 2:
                    magic = struct.unpack_from("<H", opt_bytes, 0)[0]
                    is_pe32_plus = (magic == 0x20B)
                    if len(opt_bytes) >= 70:
                        subsystem = struct.unpack_from("<H", opt_bytes, 68)[0]
                        subsystem_name = cls._PE_SUBSYSTEMS.get(subsystem, f"Subsystem({subsystem})")

                is_dll = bool(characteristics & 0x2000)
                if subsystem_name.startswith("Native"):
                    image_type = "Driver / Native (SYS)"
                elif is_dll:
                    image_type = "Dynamic Link Library (DLL)"
                else:
                    image_type = "Executable (EXE)"

                arch = cls._PE_MACHINES.get(machine, f"0x{machine:04X}")

                # Compile timestamp analysis
                now_ts = int(time.time())
                ts_note = ""
                if time_date_stamp == 0:
                    compile_str = "0 (Unset / Stripped)"
                else:
                    try:
                        dt = datetime.datetime.fromtimestamp(time_date_stamp, datetime.timezone.utc)
                        compile_str = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                        if time_date_stamp > now_ts + 86400:
                            ts_note = "Future/deterministic build hash timestamp"
                        elif dt.year < 1995:
                            ts_note = "Anomalous/reproducible build timestamp"
                    except (OSError, OverflowError, ValueError):
                        compile_str = f"0x{time_date_stamp:08X} (Non-standard)"

                # Section table (cap at 64 sections for safety against malformed headers)
                sec_offset = e_lfanew + 24 + size_opt
                sections = []
                packer_hits = []
                rwx_sections = []
                max_sections = min(num_sections, 64)
                if sec_offset + max_sections * 40 <= file_size:
                    f.seek(sec_offset)
                    sec_table = f.read(max_sections * 40)
                    for i in range(max_sections):
                        off = i * 40
                        if off + 40 > len(sec_table):
                            break
                        raw_name = sec_table[off:off + 8].split(b"\x00", 1)[0]
                        sec_name = raw_name.decode("ascii", errors="replace").strip() or f"sec_{i}"
                        virt_size, _, raw_size, raw_ptr = struct.unpack_from("<IIII", sec_table, off + 8)
                        sec_chars = struct.unpack_from("<I", sec_table, off + 36)[0]

                        r_flag = "R" if (sec_chars & 0x40000000) else "-"
                        w_flag = "W" if (sec_chars & 0x80000000) else "-"
                        x_flag = "X" if (sec_chars & 0x20000000) else "-"
                        flags = f"{r_flag}{w_flag}{x_flag}"

                        if flags == "RWX":
                            rwx_sections.append(sec_name)
                        if sec_name.lower() in cls._PACKER_SECTION_NAMES:
                            packer_hits.append(sec_name)

                        sec_entropy = 0.0
                        if raw_size > 0 and raw_ptr < file_size:
                            readable = min(raw_size, file_size - raw_ptr, cls.MAX_SECTION_ENTROPY_BYTES)
                            counts = [0] * 256
                            f.seek(raw_ptr)
                            remaining = readable
                            while remaining > 0:
                                chunk = f.read(min(cls.CHUNK_SIZE, remaining))
                                if not chunk:
                                    break
                                for b in chunk:
                                    counts[b] += 1
                                remaining -= len(chunk)
                            sec_entropy = cls._shannon_entropy_from_counts(counts, readable - remaining)

                        sections.append({
                            "name": sec_name,
                            "raw_size": raw_size,
                            "virt_size": virt_size,
                            "entropy": sec_entropy,
                            "flags": flags,
                        })

                return {
                    "arch": arch,
                    "pe_format": "PE32+" if is_pe32_plus else "PE32",
                    "image_type": image_type,
                    "subsystem": subsystem_name,
                    "compile_time": compile_str,
                    "timestamp_note": ts_note,
                    "sections": sections,
                    "packer_hits": packer_hits,
                    "rwx_sections": rwx_sections,
                }
        except (OSError, ValueError, struct.error):
            return None

    @classmethod
    def _verify_signature_native(cls, file_path: str) -> dict:
        """
        Verify Embedded Authenticode, Windows CatRoot catalog, or MSIX CodeIntegrity.cat
        via native wintrust.dll + crypt32.dll (zero PowerShell subprocesses).
        """
        import ctypes
        import datetime
        import hashlib
        from ctypes import wintypes

        sig_info = {
            "status": "Unknown",
            "status_detail": "",
            "status_code": None,
            "method": "None",
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "valid_from": "",
            "valid_to": "",
            "timestamp": "",
        }

        if not IS_WINDOWS:
            sig_info["status"] = "Unsupported"
            sig_info["status_detail"] = "Authenticode verification requires Windows."
            return sig_info

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _FILETIME(ctypes.Structure):
            _fields_ = [
                ("dwLowDateTime", wintypes.DWORD),
                ("dwHighDateTime", wintypes.DWORD),
            ]

        class _WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.c_void_p),
            ]

        class _WINTRUST_CATALOG_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("dwCatalogVersion", wintypes.DWORD),
                ("pcwszCatalogFilePath", wintypes.LPCWSTR),
                ("pcwszMemberTag", wintypes.LPCWSTR),
                ("pcwszMemberFilePath", wintypes.LPCWSTR),
                ("hMemberFile", wintypes.HANDLE),
                ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
                ("cbCalculatedFileHash", wintypes.DWORD),
                ("pcCatalogContext", ctypes.c_void_p),
                ("hCatAdmin", wintypes.HANDLE),
            ]

        class _WTD_UNION(ctypes.Union):
            _fields_ = [
                ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
                ("pCatalog", ctypes.POINTER(_WINTRUST_CATALOG_INFO)),
            ]

        class _WINTRUST_DATA(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD),
                ("dwUnionChoice", wintypes.DWORD),
                ("u", _WTD_UNION),
                ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPCWSTR),
                ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p),
            ]

        class _CATALOG_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("wszCatalogFile", ctypes.c_wchar * 260),
            ]

        class _CRYPT_PROVIDER_CERT(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pCert", ctypes.c_void_p),
            ]

        class _CRYPT_PROVIDER_SGNR(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("sftVerifyAsOf", _FILETIME),
                ("csCertChain", wintypes.DWORD),
                ("pasCertChain", ctypes.c_void_p),
                ("dwSignerType", wintypes.DWORD),
                ("psSigner", ctypes.c_void_p),
                ("dwError", wintypes.DWORD),
                ("csCounterSigners", wintypes.DWORD),
                ("pasCounterSigners", ctypes.c_void_p),
                ("pChainContext", ctypes.c_void_p),
            ]

        class _CERT_CONTEXT(ctypes.Structure):
            _fields_ = [
                ("dwCertEncodingType", wintypes.DWORD),
                ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
                ("cbCertEncoded", wintypes.DWORD),
                ("pCertInfo", ctypes.c_void_p),
                ("hCertStore", ctypes.c_void_p),
            ]

        action_guid = _GUID(
            0x00AAC56B, 0xCD44, 0x11D0,
            (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
        )

        try:
            wintrust = ctypes.WinDLL(_system_exe("wintrust.dll"), use_last_error=True)
            crypt32 = ctypes.WinDLL(_system_exe("crypt32.dll"), use_last_error=True)
            kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)
        except OSError as e:
            sig_info["status"] = "Unavailable"
            sig_info["status_detail"] = f"WinTrust API unavailable: {e}"
            return sig_info

        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
        wintrust.WinVerifyTrust.restype = ctypes.c_long
        wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
        wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
        wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(_CRYPT_PROVIDER_SGNR)
        wintrust.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        wintrust.WTHelperGetProvCertFromChain.restype = ctypes.POINTER(_CRYPT_PROVIDER_CERT)
        wintrust.CryptCATAdminAcquireContext2.argtypes = [
            ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p,
            wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD,
        ]
        wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
        wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
            wintypes.HANDLE, wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.DWORD,
        ]
        wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
        wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        ]
        wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
        wintrust.CryptCATCatalogInfoFromContext.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_CATALOG_INFO), wintypes.DWORD,
        ]
        wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
        wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
        wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
        wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
            ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD,
        ]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD

        def _ft_to_utc(ft) -> str:
            val = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
            if val <= 116444736000000000:
                return ""
            try:
                ts = (val - 116444736000000000) / 10_000_000.0
                return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            except (OSError, OverflowError, ValueError):
                return ""

        def _extract_signer_details(h_state) -> dict:
            out = {}
            if not h_state:
                return out
            try:
                prov_data = wintrust.WTHelperProvDataFromStateData(h_state)
                if not prov_data:
                    return out
                sgnr_p = wintrust.WTHelperGetProvSignerFromChain(prov_data, 0, False, 0)
                if not sgnr_p:
                    return out
                sgnr = sgnr_p.contents
                cert_p = wintrust.WTHelperGetProvCertFromChain(sgnr_p, 0)
                if not cert_p or not cert_p.contents.pCert:
                    return out
                p_cert = cert_p.contents.pCert

                subj_buf = ctypes.create_unicode_buffer(256)
                crypt32.CertGetNameStringW(p_cert, 4, 0, None, subj_buf, 256)
                iss_buf = ctypes.create_unicode_buffer(256)
                crypt32.CertGetNameStringW(p_cert, 4, 1, None, iss_buf, 256)

                out["signer"] = subj_buf.value
                out["issuer"] = iss_buf.value
                if sgnr.csCounterSigners > 0:
                    out["timestamp"] = _ft_to_utc(sgnr.sftVerifyAsOf)

                ctx = _CERT_CONTEXT.from_address(p_cert)
                if ctx.pbCertEncoded and 0 < ctx.cbCertEncoded <= 65536:
                    der = ctypes.string_at(ctx.pbCertEncoded, ctx.cbCertEncoded)
                    out["thumbprint"] = hashlib.sha1(der).hexdigest().upper()
                    try:
                        from cryptography import x509
                        cert_obj = x509.load_der_x509_certificate(der)
                        nb = getattr(cert_obj, "not_valid_before_utc", None) or cert_obj.not_valid_before
                        na = getattr(cert_obj, "not_valid_after_utc", None) or cert_obj.not_valid_after
                        out["valid_from"] = nb.strftime("%Y-%m-%d")
                        out["valid_to"] = na.strftime("%Y-%m-%d")
                    except Exception:
                        pass
            except Exception:
                pass
            return out

        _OFFLINE_REVOCATION_CODES = (0x800B010E, 0x80092012, 0x80092013)

        def _apply_result(code_u32: int, method: str, details: dict, revocation_offline: bool = False):
            label, detail_msg = cls._WVT_ERROR_LABELS.get(
                code_u32, ("Invalid / Unverified", f"WinVerifyTrust returned 0x{code_u32:08X}")
            )
            if code_u32 == 0 and revocation_offline:
                detail_msg = "Valid signature (revocation check skipped: offline/uncached CRL)"
            sig_info["status"] = label
            sig_info["status_detail"] = detail_msg
            sig_info["status_code"] = code_u32
            sig_info["method"] = method if (code_u32 not in (0x800B0100, 0x800B0003)) else "None"
            sig_info["revocation_offline"] = bool(revocation_offline)
            sig_info.update(details)

        def _run_wvt_embedded(revoke_checks: int):
            wtd = _WINTRUST_DATA()
            wtd.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
            wtd.dwUIChoice = 2            # WTD_UI_NONE
            wtd.fdwRevocationChecks = revoke_checks
            wtd.dwUnionChoice = 1         # WTD_CHOICE_FILE
            wtd.u.pFile = ctypes.pointer(fi)
            wtd.dwStateAction = 1         # WTD_STATEACTION_VERIFY
            wtd.dwProvFlags = 0x00001000  # WTD_CACHE_ONLY_URL_RETRIEVAL
            try:
                code = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wtd)) & 0xFFFFFFFF
                det = _extract_signer_details(wtd.hWVTStateData)
            finally:
                wtd.dwStateAction = 2     # WTD_STATEACTION_CLOSE
                wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wtd))
            return code, det

        # 1. Embedded Authenticode check (WTD_CHOICE_FILE)
        fi = _WINTRUST_FILE_INFO()
        fi.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
        fi.pcwszFilePath = file_path

        res_u32, details = _run_wvt_embedded(1)  # WTD_REVOKE_WHOLECHAIN
        rev_offline = False
        if res_u32 in _OFFLINE_REVOCATION_CODES:
            retry_u32, retry_details = _run_wvt_embedded(0)  # WTD_REVOKE_NONE
            if retry_u32 == 0:
                res_u32, details, rev_offline = retry_u32, (retry_details or details), True

        if res_u32 not in (0x800B0100, 0x800B0003):  # Found an embedded signature (valid or invalid)
            _apply_result(res_u32, "Embedded Authenticode", details, revocation_offline=rev_offline)
            return sig_info

        # 2. Catalog verification fallback (Windows CatRoot + MSIX CodeIntegrity.cat)
        invalid_handle = wintypes.HANDLE(-1).value
        h_file = kernel32.CreateFileW(file_path, 0x80000000, 0x00000007, None, 3, 0, None)
        if not h_file or h_file == invalid_handle:
            _apply_result(res_u32, "None", {})
            return sig_info

        h_cat_admin = wintypes.HANDLE()
        try:
            if not wintrust.CryptCATAdminAcquireContext2(
                ctypes.byref(h_cat_admin), None, "SHA256", None, 0
            ):
                _apply_result(res_u32, "None", {})
                return sig_info

            hash_len = wintypes.DWORD(0)
            wintrust.CryptCATAdminCalcHashFromFileHandle2(
                h_cat_admin, h_file, ctypes.byref(hash_len), None, 0
            )
            if hash_len.value == 0 or hash_len.value > 128:
                _apply_result(res_u32, "None", {})
                return sig_info

            hash_buf = (ctypes.c_ubyte * hash_len.value)()
            if not wintrust.CryptCATAdminCalcHashFromFileHandle2(
                h_cat_admin, h_file, ctypes.byref(hash_len), hash_buf, 0
            ):
                _apply_result(res_u32, "None", {})
                return sig_info

            member_tag = "".join(f"{b:02X}" for b in hash_buf)

            def _verify_catalog_file(cat_file_path: str, method_label: str) -> bool:
                wci = _WINTRUST_CATALOG_INFO()
                wci.cbStruct = ctypes.sizeof(_WINTRUST_CATALOG_INFO)
                wci.pcwszCatalogFilePath = cat_file_path
                wci.pcwszMemberTag = member_tag
                wci.pcwszMemberFilePath = file_path
                wci.hMemberFile = h_file
                wci.pbCalculatedFileHash = hash_buf
                wci.cbCalculatedFileHash = hash_len.value
                wci.hCatAdmin = h_cat_admin

                def _run_wvt_cat(revoke_checks: int):
                    wtd_cat = _WINTRUST_DATA()
                    wtd_cat.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
                    wtd_cat.dwUIChoice = 2
                    wtd_cat.fdwRevocationChecks = revoke_checks
                    wtd_cat.dwUnionChoice = 2  # WTD_CHOICE_CATALOG
                    wtd_cat.u.pCatalog = ctypes.pointer(wci)
                    wtd_cat.dwStateAction = 1
                    wtd_cat.dwProvFlags = 0x00001000
                    try:
                        code = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wtd_cat)) & 0xFFFFFFFF
                        det = _extract_signer_details(wtd_cat.hWVTStateData)
                    finally:
                        wtd_cat.dwStateAction = 2
                        wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wtd_cat))
                    return code, det

                c_res, c_details = _run_wvt_cat(1)
                c_rev_offline = False
                if c_res in _OFFLINE_REVOCATION_CODES:
                    r_res, r_details = _run_wvt_cat(0)
                    if r_res == 0:
                        c_res, c_details, c_rev_offline = r_res, (r_details or c_details), True

                if c_res != 0x800B0100:
                    _apply_result(c_res, method_label, c_details, revocation_offline=c_rev_offline)
                    return True
                return False

            # 2a. System CatRoot catalog lookup
            h_cat_info = wintrust.CryptCATAdminEnumCatalogFromHash(
                h_cat_admin, hash_buf, hash_len.value, 0, None
            )
            if h_cat_info:
                try:
                    ci_struct = _CATALOG_INFO()
                    ci_struct.cbStruct = ctypes.sizeof(_CATALOG_INFO)
                    if wintrust.CryptCATCatalogInfoFromContext(h_cat_info, ctypes.byref(ci_struct), 0):
                        if _verify_catalog_file(ci_struct.wszCatalogFile, "Windows System Catalog (CatRoot)"):
                            return sig_info
                finally:
                    wintrust.CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0)

            # 2b. MSIX package catalog lookup (strictly under %ProgramFiles%\WindowsApps\<Pkg>)
            real_exe = os.path.realpath(file_path)
            pf = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files"
            winapps_root = os.path.realpath(os.path.join(pf, "WindowsApps"))
            if os.path.normcase(real_exe).startswith(os.path.normcase(winapps_root) + os.sep):
                rel = os.path.relpath(real_exe, winapps_root)
                parts = rel.split(os.sep)
                if len(parts) >= 2 and parts[0] and parts[0] not in (".", ".."):
                    pkg_root = os.path.join(winapps_root, parts[0])
                    cat_path = os.path.join(pkg_root, "AppxMetadata", "CodeIntegrity.cat")
                    if os.path.isfile(cat_path):
                        real_cat = os.path.realpath(cat_path)
                        if os.path.normcase(real_cat).startswith(os.path.normcase(pkg_root) + os.sep):
                            if _verify_catalog_file(real_cat, "MSIX Package Catalog (CodeIntegrity.cat)"):
                                return sig_info

            _apply_result(res_u32, "None", {})
            return sig_info
        finally:
            if h_cat_admin.value:
                wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)
            kernel32.CloseHandle(h_file)

    @classmethod
    def inspect_file(cls, raw_path: str, stop_event: Optional[threading.Event] = None) -> dict:
        """Perform a strictly read-only hash, signature, entropy, and static PE inspection."""
        import datetime
        import hashlib
        import stat as stat_mod

        cleaned = (raw_path or "").strip().strip('"').strip("'")
        if not cleaned:
            raise ValueError("Please select or enter a file path to inspect.")

        # Reject Windows device / pipe namespace paths
        if cleaned.startswith(("\\\\.\\", "\\\\?\\PIPE\\", "//./")):
            raise ValueError("Device and named pipe paths are not supported.")

        real_path = os.path.realpath(cleaned)
        if not os.path.exists(real_path):
            raise FileNotFoundError(f"File not found: {cleaned}")
        st = os.stat(real_path)
        if not stat_mod.S_ISREG(st.st_mode):
            raise ValueError("Target must be a regular file (directories and special files are not supported).")

        file_size = int(st.st_size)
        mtime_utc = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        h_sha256 = hashlib.sha256()
        h_sha1 = hashlib.sha1()
        h_md5 = hashlib.md5()
        byte_counts = [0] * 256
        header = b""
        bytes_read = 0

        with open(real_path, "rb") as f:
            while True:
                if stop_event and stop_event.is_set():
                    return {"cancelled": True}
                chunk = f.read(cls.CHUNK_SIZE)
                if not chunk:
                    break
                if not header:
                    header = chunk[:512]
                h_sha256.update(chunk)
                h_sha1.update(chunk)
                h_md5.update(chunk)
                for b in chunk:
                    byte_counts[b] += 1
                bytes_read += len(chunk)

        if stop_event and stop_event.is_set():
            return {"cancelled": True}

        overall_entropy = cls._shannon_entropy_from_counts(byte_counts, bytes_read)
        magic_type = cls._detect_magic_type(header, real_path)
        pe_info = cls._parse_pe_info(real_path, file_size) if header.startswith(b"MZ") else None

        if stop_event and stop_event.is_set():
            return {"cancelled": True}

        sig_info = cls._verify_signature_native(real_path)

        return {
            "cancelled": False,
            "name": os.path.basename(real_path),
            "path": real_path,
            "size": file_size,
            "size_str": cls._format_size(file_size),
            "modified_utc": mtime_utc,
            "file_type": magic_type,
            "sha256": h_sha256.hexdigest(),
            "sha1": h_sha1.hexdigest(),
            "md5": h_md5.hexdigest(),
            "entropy": overall_entropy,
            "entropy_class": cls._classify_entropy(overall_entropy),
            "signature": sig_info,
            "pe": pe_info,
        }

    @classmethod
    def format_inspection_report(cls, data: dict) -> List[str]:
        """Format file inspection results into a structured, readable report."""
        lines: List[str] = []
        lines.append("File Overview:")
        lines.append(f"  Name:        {data['name']}")
        lines.append(f"  Path:        {data['path']}")
        lines.append(f"  Type:        {data['file_type']}")
        lines.append(f"  Size:        {data['size_str']}")
        lines.append(f"  Modified:    {data['modified_utc']}")
        lines.append("")

        lines.append("Cryptographic Hashes:")
        lines.append(f"  SHA-256:     {data['sha256']}")
        lines.append(f"  SHA-1:       {data['sha1']}")
        lines.append(f"  MD5:         {data['md5']}")
        lines.append("")

        sig = data.get("signature") or {}
        lines.append("Digital Signature (WinVerifyTrust):")
        status_line = sig.get("status", "Unknown")
        if sig.get("status_detail"):
            status_line += f" — {sig['status_detail']}"
        lines.append(f"  Status:      {status_line}")
        lines.append(f"  Method:      {sig.get('method') or 'None'}")
        if sig.get("signer"):
            lines.append(f"  Signer:      {sig['signer']}")
        if sig.get("issuer"):
            lines.append(f"  Issuer:      {sig['issuer']}")
        if sig.get("thumbprint"):
            lines.append(f"  Thumbprint:  {sig['thumbprint']}")
        if sig.get("valid_from") or sig.get("valid_to"):
            lines.append(f"  Validity:    {sig.get('valid_from', '?')} to {sig.get('valid_to', '?')}")
        if sig.get("timestamp"):
            lines.append(f"  Timestamp:   {sig['timestamp']}")
        lines.append("")

        lines.append("Entropy & Static Indicators:")
        lines.append(f"  Shannon Entropy: {data['entropy']:.4f} / 8.0000  ({data['entropy_class']})")

        pe = data.get("pe")
        if pe:
            lines.append(f"  PE Format:       {pe['pe_format']} | Architecture: {pe['arch']}")
            lines.append(f"  Image Type:      {pe['image_type']} | Subsystem: {pe['subsystem']}")
            ct_line = pe["compile_time"]
            if pe.get("timestamp_note"):
                ct_line += f"  ({pe['timestamp_note']})"
            lines.append(f"  Compile Time:    {ct_line}")
            if pe.get("packer_hits"):
                lines.append(f"  [!] Packer-like section name(s): {', '.join(pe['packer_hits'])}")
            if pe.get("rwx_sections"):
                lines.append(f"  [!] Read+Write+Execute (RWX) section(s): {', '.join(pe['rwx_sections'])}")

            sections = pe.get("sections") or []
            if sections:
                lines.append("")
                lines.append("  PE Sections:")
                lines.append("  " + "-" * 72)
                lines.append(f"  {'Section':<12} {'Raw Size':>12} {'Virtual Size':>14} {'Entropy':>10} {'Flags':>8}  Notes")
                lines.append("  " + "-" * 72)
                for s in sections:
                    notes = []
                    if s["name"].lower() in cls._PACKER_SECTION_NAMES:
                        notes.append("Packer")
                    if s["flags"] == "RWX":
                        notes.append("RWX")
                    if s["entropy"] >= 7.2:
                        notes.append("High entropy")
                    note_str = ", ".join(notes)
                    lines.append(
                        f"  {s['name'][:11]:<12} {s['raw_size']:>12,} {s['virt_size']:>14,} "
                        f"{s['entropy']:>10.4f} {s['flags']:>8}  {note_str}"
                    )

        return lines

    def run(self, parent_geom=None):
        """Open the standalone read-only Filescan tool window."""
        import webbrowser

        if _bring_window_to_front(self.file_win):
            return self.file_win

        self.file_win = _create_centered_tool_window(
            self.parent, "File Integrity Scanner", width=1020, height=600, parent_geom=parent_geom
        )
        file_win = self.file_win

        if self.stop_event is not None:
            self.stop_event.set()

        session_id = uuid.uuid4().hex[:8]
        log_level, log_file = _parse_log_cli_args()

        win_log_buffer = _ThreadSafeLogBuffer()
        self.log_buffer = win_log_buffer

        win_logger = setup_logger(
            f"secuditor.filecheck.{session_id}",
            level=log_level,
            logfile=log_file,
            log_buffer=win_log_buffer,
        )
        self.logger = win_logger

        ui_queue: "queue.Queue" = queue.Queue()
        win_text_handler = _QueueTextLogHandler(ui_queue)
        win_logger.addHandler(win_text_handler)
        self.text_handler = win_text_handler

        win_stop_event = threading.Event()
        self.stop_event = win_stop_event

        win_state = {
            "thread": None,
            "run_stop_event": None,
            "run_id": 0,
            "closed": False,
            "poll_job": None,
            "last_sha256": "",
        }

        # Top file picker & pasteable path bar
        path_frame = ttk.Frame(file_win)
        path_frame.pack(fill="x", padx=12, pady=(10, 4))

        ttk.Label(path_frame, text="File Path:").pack(side="left", padx=(0, 6))
        path_var = tk.StringVar()
        path_entry = ttk.Entry(path_frame, textvariable=path_var)
        path_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        def browse_file():
            chosen = filedialog.askopenfilename(
                parent=file_win,
                title="Select File to Inspect",
                filetypes=[
                    ("Executables & Scripts", "*.exe;*.dll;*.sys;*.msi;*.ps1;*.bat;*.cmd;*.vbs;*.js;*.scr;*.ocx"),
                    ("All Files", "*.*"),
                ],
            )
            if chosen:
                path_var.set(chosen)
                start_inspect()

        btn_browse = ttk.Button(path_frame, text="Browse...", command=browse_file)
        btn_browse.pack(side="left", padx=(0, 4))

        btn_inspect = ttk.Button(path_frame, text="Inspect", command=lambda: start_inspect())
        btn_inspect.pack(side="left")

        status_var = tk.StringVar(value="Select or paste a file path to inspect (read-only — never executed)")
        ttk.Label(file_win, textvariable=status_var).pack(pady=(4, 4))

        progress = ttk.Progressbar(file_win, mode="indeterminate", length=300)
        progress.pack(pady=4)

        txt = _create_scrolled_log_text(file_win)

        def inspect_worker(target_path, run_stop_event, run_id):
            start_time = time.time()
            sha256_found = ""
            try:
                win_logger.info("Secuditor Filescan – File Integrity & Signature Report")
                win_logger.info("")
                res = self.inspect_file(target_path, stop_event=run_stop_event)
                if res.get("cancelled") or run_stop_event.is_set():
                    win_logger.warning("Inspection cancelled.")
                    return
                sha256_found = res.get("sha256", "")
                for line in self.format_inspection_report(res):
                    win_logger.info(line)
            except Exception as e:
                win_logger.error(f"Inspection failed: {e}")
            finally:
                elapsed = time.time() - start_time
                win_logger.info("")
                win_logger.info(f"Inspection finished in {elapsed:.2f}s")
                ui_queue.put(("done", (run_id, run_stop_event.is_set(), sha256_found)))

        def start_inspect(_event=None):
            if win_state["thread"] and win_state["thread"].is_alive():
                return

            target = path_var.get().strip()
            if not target:
                browse_file()
                return

            txt.config(state="normal")
            txt.delete("1.0", "end")
            txt.config(state="disabled")
            win_log_buffer.clear()
            win_state["last_sha256"] = ""

            run_stop_event = threading.Event()
            win_state["run_stop_event"] = run_stop_event
            win_state["run_id"] += 1
            current_run_id = win_state["run_id"]
            self.stop_event = run_stop_event

            btn_browse["state"] = "disabled"
            btn_inspect["state"] = "disabled"
            btn_copy_sha["state"] = "disabled"
            btn_vt["state"] = "disabled"
            btn_stop["state"] = "normal"
            status_var.set("Inspecting file (hashing, verifying signature, analyzing entropy)...")
            progress.start(15)

            t = threading.Thread(
                target=inspect_worker,
                args=(target, run_stop_event, current_run_id),
                daemon=True,
                name="FileCheck-Worker",
            )
            win_state["thread"] = t
            self.scan_thread = t
            t.start()

        def stop_inspect():
            if win_state["run_stop_event"] is not None:
                win_state["run_stop_event"].set()
            try:
                if file_win.winfo_exists():
                    status_var.set("Stopping...")
                    btn_stop["state"] = "disabled"
            except tk.TclError:
                pass

        def copy_sha256():
            sha = win_state.get("last_sha256", "")
            if not sha:
                return
            try:
                file_win.clipboard_clear()
                file_win.clipboard_append(sha)
                file_win.update_idletasks()
                status_var.set("SHA-256 copied to clipboard.")
            except tk.TclError:
                pass

        def open_virustotal():
            sha = win_state.get("last_sha256", "")
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                return
            webbrowser.open_new_tab(f"https://www.virustotal.com/gui/file/{sha}")

        def export_logs():
            _export_log_buffer(
                file_win,
                "Export Filescan Report",
                win_log_buffer,
                handle_errors=True,
            )

        path_entry.bind("<Return>", start_inspect)

        buttons = ttk.Frame(file_win)
        buttons.pack(pady=10)

        btn_copy_sha = ttk.Button(buttons, text="Copy SHA-256", command=copy_sha256, state="disabled")
        btn_copy_sha.grid(row=0, column=0, padx=5)

        btn_vt = ttk.Button(buttons, text="VirusTotal (Hash)", command=open_virustotal, state="disabled")
        btn_vt.grid(row=0, column=1, padx=5)

        btn_stop = ttk.Button(buttons, text="Stop", command=stop_inspect, state="disabled")
        btn_stop.grid(row=0, column=2, padx=5)

        btn_export = ttk.Button(buttons, text="Export Logs", command=export_logs)
        btn_export.grid(row=0, column=3, padx=5)

        def drain_ui_queue():
            if win_state["closed"]:
                return
            try:
                if not file_win.winfo_exists():
                    win_state["closed"] = True
                    return

                log_batch = []
                done_payload = None
                while True:
                    try:
                        kind, payload = ui_queue.get_nowait()
                    except queue.Empty:
                        break
                    if kind == "log":
                        log_batch.append(payload)
                    elif kind == "done":
                        done_payload = payload

                if log_batch:
                    txt.config(state="normal")
                    txt.insert("end", "\n".join(log_batch) + "\n")
                    txt.see("1.0")
                    txt.config(state="disabled")

                if done_payload is not None:
                    finished_run_id, was_stopped, sha_val = done_payload
                    if finished_run_id == win_state["run_id"]:
                        progress.stop()
                        status_var.set("Stopped" if was_stopped else "Finished")
                        btn_browse["state"] = "normal"
                        btn_inspect["state"] = "normal"
                        btn_stop["state"] = "disabled"
                        if sha_val and not was_stopped:
                            win_state["last_sha256"] = sha_val
                            btn_copy_sha["state"] = "normal"
                            btn_vt["state"] = "normal"

                win_state["poll_job"] = file_win.after(40, drain_ui_queue)
            except (tk.TclError, RuntimeError):
                win_state["closed"] = True

        def on_close():
            if win_state["closed"]:
                return
            win_state["closed"] = True

            if win_state["poll_job"] is not None:
                try:
                    file_win.after_cancel(win_state["poll_job"])
                except (tk.TclError, RuntimeError):
                    pass
                win_state["poll_job"] = None

            win_stop_event.set()
            if win_state["run_stop_event"] is not None:
                win_state["run_stop_event"].set()

            _close_logger_handlers(win_logger)
            if self.text_handler is win_text_handler:
                self.text_handler = None

            if self.file_win is file_win:
                self.file_win = None

            try:
                if file_win.winfo_exists():
                    file_win.destroy()
            except (tk.TclError, RuntimeError):
                pass

        file_win.protocol("WM_DELETE_WINDOW", on_close)
        file_win.bind("<Destroy>", lambda e: on_close() if e.widget is file_win else None)

        win_state["poll_job"] = file_win.after(40, drain_ui_queue)

        _apply_dark_titlebar(file_win)
        file_win.deiconify()
        file_win.lift()
        file_win.focus_force()
        path_entry.focus_set()

        return file_win


# ===== CLASS NAT Status =====
class NetStatus:
    def __init__(self):
        self.internet_status = None

    # --- Check Internet Connection ---
    def check_internet_connection(self, timeout=3):
        """
        Check if the system has an active internet connection.
        """
        result = {
            "Connected": False,
            "Test Host": "https://www.google.com",
            "External IP": "Unavailable",
            "Error": None
        }

        try:
            # --- Fast check using HEAD request ---
            response = requests.head(result["Test Host"], timeout=timeout)
            if response.status_code < 400:
                result["Connected"] = True
        except Exception as e:
            result["Error"] = f"No internet connectivity: {e}"
            result["Connected"] = False

        # --- Attempt to get external IP if connected ---
        if result["Connected"]:
            try:
                response = requests.get("https://api.ipify.org", timeout=timeout)
                if response.status_code == 200:
                    result["External IP"] = response.text.strip()
            except Exception as e:
                result["External IP"] = "Unavailable"
                result["Error"] = f"External IP check failed: {e}"

        return result

    def check_and_store_internet(self):
        status = self.check_internet_connection()
        self.internet_status = status["Connected"]
        print(f"Internet connected: {self.internet_status}")

    # --- Get DNS Server (locale-independent IPv4 + IPv6 via iphlpapi!GetAdaptersAddresses) ---
    def get_dns_servers(self):
        v4_servers = []
        v6_servers = []
        seen = set()

        def _add_dns(candidate: str):
            addr_clean = (candidate or "").strip().split("%", 1)[0]
            if not addr_clean:
                return
            try:
                ip_obj = ipaddress.ip_address(addr_clean)
            except ValueError:
                return
            # Ignore RFC3879 site-local Windows placeholder DNS (fec0:0:0:ffff::1..3)
            if isinstance(ip_obj, ipaddress.IPv6Address) and str(ip_obj).lower().startswith("fec0:0:0:ffff::"):
                return
            ip_str = str(ip_obj)
            if ip_str in seen:
                return
            seen.add(ip_str)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                v4_servers.append(ip_str)
            else:
                v6_servers.append(ip_str)

        if IS_WINDOWS:
            try:
                import ctypes
                from ctypes import wintypes

                class _SOCKET_ADDRESS(ctypes.Structure):
                    _fields_ = [
                        ("lpSockaddr", ctypes.c_void_p),
                        ("iSockaddrLength", ctypes.c_int),
                    ]

                class _IP_ADAPTER_DNS_SERVER_ADDRESS_XP(ctypes.Structure):
                    pass

                _IP_ADAPTER_DNS_SERVER_ADDRESS_XP._fields_ = [
                    ("Length", wintypes.ULONG),
                    ("Reserved", wintypes.DWORD),
                    ("Next", ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
                    ("Address", _SOCKET_ADDRESS),
                ]

                class _IP_ADAPTER_ADDRESSES_PREFIX(ctypes.Structure):
                    pass

                _IP_ADAPTER_ADDRESSES_PREFIX._fields_ = [
                    ("Length", wintypes.ULONG),
                    ("IfIndex", wintypes.DWORD),
                    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_PREFIX)),
                    ("AdapterName", ctypes.c_char_p),
                    ("FirstUnicastAddress", ctypes.c_void_p),
                    ("FirstAnycastAddress", ctypes.c_void_p),
                    ("FirstMulticastAddress", ctypes.c_void_p),
                    ("FirstDnsServerAddress", ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
                    ("DnsSuffix", wintypes.LPWSTR),
                    ("Description", wintypes.LPWSTR),
                    ("FriendlyName", wintypes.LPWSTR),
                    ("PhysicalAddress", ctypes.c_ubyte * 8),
                    ("PhysicalAddressLength", wintypes.DWORD),
                    ("Flags", wintypes.DWORD),
                    ("Mtu", wintypes.DWORD),
                    ("IfType", wintypes.DWORD),
                    ("OperStatus", ctypes.c_int),
                ]

                iphlpapi = ctypes.WinDLL(_system_exe("iphlpapi.dll"), use_last_error=True)
                iphlpapi.GetAdaptersAddresses.argtypes = [
                    wintypes.ULONG,
                    wintypes.ULONG,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.POINTER(wintypes.ULONG),
                ]
                iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG

                # AF_UNSPEC=0; skip unicast/anycast/multicast/friendly-name for minimal buffer
                GAA_FLAGS = 0x0001 | 0x0002 | 0x0004 | 0x0020
                buf_len = wintypes.ULONG(16384)
                buf = ctypes.create_string_buffer(buf_len.value)
                rc = iphlpapi.GetAdaptersAddresses(0, GAA_FLAGS, None, buf, ctypes.byref(buf_len))
                if rc == 111 and buf_len.value > 0:  # ERROR_BUFFER_OVERFLOW
                    buf = ctypes.create_string_buffer(buf_len.value)
                    rc = iphlpapi.GetAdaptersAddresses(0, GAA_FLAGS, None, buf, ctypes.byref(buf_len))

                if rc == 0:
                    ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_PREFIX))
                    while ptr:
                        adapter = ptr.contents
                        # IfOperStatusUp == 1 and ignore loopback (IfType == 24)
                        if adapter.OperStatus == 1 and adapter.IfType != 24:
                            dns_ptr = adapter.FirstDnsServerAddress
                            while dns_ptr:
                                sa_ptr = dns_ptr.contents.Address.lpSockaddr
                                sa_len = dns_ptr.contents.Address.iSockaddrLength
                                if sa_ptr and sa_len >= 8:
                                    raw = ctypes.string_at(sa_ptr, sa_len)
                                    family = int.from_bytes(raw[0:2], "little")
                                    if family == 2 and sa_len >= 8:      # AF_INET
                                        _add_dns(socket.inet_ntop(socket.AF_INET, raw[4:8]))
                                    elif family == 23 and sa_len >= 24:  # AF_INET6
                                        _add_dns(socket.inet_ntop(socket.AF_INET6, raw[8:24]))
                                dns_ptr = dns_ptr.contents.Next
                        ptr = adapter.Next
            except Exception:
                pass

        # Locale-independent PowerShell fallback if native API returned nothing
        if not v4_servers and not v6_servers:
            try:
                ps_out = _run_check_output(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | "
                        "Select-Object -ExpandProperty ServerAddresses) -join ','",
                    ],
                    timeout=6,
                    stderr=subprocess.DEVNULL,
                )
                for tok in (ps_out or "").split(","):
                    _add_dns(tok)
            except Exception:
                pass

        combined = v4_servers + v6_servers
        return ", ".join(combined) if combined else "Unavailable"

    # --- Get ISP and region from IP ---
    def get_ip_info(self, ip):
        """
        Returns ISP and region for the given IP.
        - Detects private IPs
        - Uses ipinfo.io for public IPs
        - Shortens and cleans ISP names
        - Truncates region/district to 40 characters
        """
        try:
            # Handle private/local IPs
            if ipaddress.ip_address(ip).is_private:
                return "Private IP", "Local Network"

            # Public IP: query ipinfo.io
            response = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
            data = response.json()
            isp_full = data.get("org", "Unknown ISP")
            region_full = ", ".join(filter(None, [data.get("region"), data.get("country")])) or "Unknown Region"

            # Shorten & clean ISP
            isp_short = self.shorten_isp(isp_full)

            # Truncate region if longer than 40 chars
            region_short = self.truncate_text(region_full, 40)

            return isp_short, region_short

        except Exception:
            return "Unknown ISP", "Unknown Region"

    @staticmethod
    def shorten_isp(isp: str) -> str:
        """
        Shorten ISP names by:
        - Removing ASN prefix (ASxxxx)
        - Removing common suffixes like Inc, LLC, Ltd, Co
        - Truncating to 20 characters
        """
        if not isp or isp == "Unknown ISP":
            return "Unknown ISP"

        # Remove ASN prefix like 'AS15169 '
        parts = isp.split()
        if parts[0].upper().startswith("AS") and parts[0][2:].isdigit():
            parts = parts[1:]  # remove ASN

        # Join parts and remove common suffixes
        name = " ".join(parts)
        # Regex to remove Inc, LLC, Ltd, Co, Corporation, Limited (case-insensitive)
        name = re.sub(r'\b(Inc|LLC|Ltd|Co|Corporation|Limited)\b\.?', '', name, flags=re.IGNORECASE)
        # Remove extra spaces
        name = " ".join(name.split())

        # Truncate if too long
        if len(name) > 40:
            name = name[:40] + "..."

        return name

    @staticmethod
    def truncate_text(text: str, max_len: int) -> str:
        """
        Truncate text to max_len characters, adding '...' if truncated.
        """
        if len(text) <= max_len:
            return text
        return text[:max_len] + "..."

    # --- VPN Client check ---
    def get_vpn_connection(
        self,
        keywords=VPN_INTERFACE_KEYWORDS,
        not_found_label="Not Installed",
    ) -> str:
        try:
            vpn_adapters = []
            vpn_connected = False

            for name, addrs in psutil.net_if_addrs().items():
                # Detect common VPN interface names
                if _is_vpn_interface_name(name, keywords):
                    vpn_adapters.append(name)

                    for addr in addrs:
                        if addr.family == socket.AF_INET and not addr.address.startswith("169.254"):
                            vpn_connected = True

            if not vpn_adapters:
                return not_found_label
            elif vpn_connected:
                return "Enabled (connected)"
            else:
                return "Enabled (no connection)"

        except Exception:
            return "Unknown"

    # --- Show network status popup ---
    def show_network_status(self, parent):
        print("NAT Status function started")
        p = _get_palette()
        show_net = tk.Toplevel(parent, bg=p["bg_chrome"])
        show_net.withdraw()
        _configure_dark_ttk_styles(show_net)

        set_window_icon(show_net)

        show_net.title("NAT Status")
        show_net.resizable(False, False)

        def _center_window(win_w, win_h):
            parent.update_idletasks()
            sw = show_net.winfo_screenwidth()
            sh = show_net.winfo_screenheight()
            try:
                is_iconic = parent.state() == "iconic"
            except tk.TclError:
                is_iconic = False
            main_x = parent.winfo_x()
            main_y = parent.winfo_y()
            main_w = parent.winfo_width()
            main_h = parent.winfo_height()
            if is_iconic or main_x <= -10000 or main_y <= -10000:
                pos_x = max(0, (sw - win_w) // 2)
                pos_y = max(0, (sh - win_h) // 2)
            else:
                pos_x = max(0, min(main_x + (main_w - win_w) // 2, max(0, sw - win_w)))
                pos_y = max(0, min(main_y + (main_h - win_h) // 2, max(0, sh - win_h)))
            show_net.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

        _center_window(420, 150)

        loading_label = tk.Label(
            show_net,
            text="🌐 Checking network status...",
            bg=p["bg_chrome"],
            fg=p["fg_primary"],
            font=("Segoe UI", 10)
        )
        loading_label.pack(pady=35)

        def _render_result(net_status, dns, isp, region, conn_type):
            try:
                if not show_net.winfo_exists():
                    return
            except tk.TclError:
                return

            for child in show_net.winfo_children():
                child.destroy()

            if net_status["Connected"]:
                ip = net_status["External IP"]
                _center_window(420, 270)
                print("NAT Status function completed")

                tk.Label(
                    show_net,
                    text=f"🌐 Internet Connection: {conn_type}",
                    bg=p["bg_chrome"],
                    fg=p["fg_primary"],
                    font=("Segoe UI", 10)
                ).pack(pady=(18, 8))

                tk.Frame(show_net, height=1, bg=p["border"]).pack(fill="x", padx=25)

                tk.Label(
                    show_net,
                    text=f"Public IP: {ip}",
                    bg=p["bg_chrome"],
                    fg=p["fg_primary"],
                    font=("Segoe UI", 10)
                ).pack(pady=6)

                tk.Frame(show_net, height=1, bg=p["border"]).pack(fill="x", padx=25)

                tk.Label(
                    show_net,
                    text=f"DNS Servers: {dns}",
                    bg=p["bg_chrome"],
                    fg=p["fg_primary"],
                    font=("Segoe UI", 10),
                    wraplength=360
                ).pack(pady=6)

                tk.Frame(show_net, height=1, bg=p["border"]).pack(fill="x", padx=25)

                tk.Label(
                    show_net,
                    text=f"ISP: {isp}",
                    bg=p["bg_chrome"],
                    fg=p["fg_primary"],
                    font=("Segoe UI", 10)
                ).pack(pady=6)

                tk.Frame(show_net, height=1, bg=p["border"]).pack(fill="x", padx=25)

                tk.Label(
                    show_net,
                    text=f"Region: {region}",
                    bg=p["bg_chrome"],
                    fg=p["fg_primary"],
                    font=("Segoe UI", 10)
                ).pack(pady=6)

            else:
                _center_window(420, 180)
                print("NAT Status function failed. No internet connection")

                tk.Label(
                    show_net,
                    text="⚠️ No internet connection detected.\n"
                         "Some checks may not work.",
                    bg=p["bg_chrome"],
                    fg=p["fg_primary"],
                    font=("Segoe UI", 10),
                    justify="center",
                    wraplength=380
                ).pack(pady=(24, 16), padx=12)

            # --- OK button ---
            tk.Button(
                show_net,
                text="OK",
                width=10,
                bg=p["dialog_btn_bg"],
                fg=p["fg_primary"],
                activebackground=p["dialog_btn_active_bg"],
                activeforeground=p["fg_primary"],
                relief=p["dialog_btn_relief"],
                bd=p["dialog_btn_bd"],
                command=show_net.destroy
            ).pack(pady=(8, 12))

        result_queue: "queue.Queue" = queue.Queue()
        net_state = {"closed": False, "poll_job": None}

        def on_close():
            if net_state["closed"]:
                return
            net_state["closed"] = True
            if net_state["poll_job"] is not None:
                try:
                    show_net.after_cancel(net_state["poll_job"])
                except (tk.TclError, RuntimeError):
                    pass
                net_state["poll_job"] = None
            try:
                if show_net.winfo_exists():
                    show_net.destroy()
            except (tk.TclError, RuntimeError):
                pass

        show_net.protocol("WM_DELETE_WINDOW", on_close)
        show_net.bind("<Destroy>", lambda e: on_close() if e.widget is show_net else None, add="+")
        _apply_dark_titlebar(show_net)
        attach_native_modal(parent, show_net)

        def _poll_result():
            if net_state["closed"]:
                return
            try:
                if not show_net.winfo_exists():
                    net_state["closed"] = True
                    return
                try:
                    payload = result_queue.get_nowait()
                except queue.Empty:
                    net_state["poll_job"] = show_net.after(40, _poll_result)
                    return
                net_state["poll_job"] = None
                _render_result(*payload)
            except (tk.TclError, RuntimeError):
                net_state["closed"] = True

        def _worker():
            net_status = self.check_internet_connection()
            dns = self.get_dns_servers()
            isp = "Unknown ISP"
            region = "Unknown Region"
            conn_type = "Direct"

            if net_status["Connected"]:
                ip = net_status["External IP"]
                isp, region = self.get_ip_info(ip)
                vpn_status = self.get_vpn_connection()
                conn_type = "VPN" if vpn_status == "Enabled (connected)" else "Direct"

            result_queue.put((net_status, dns, isp, region, conn_type))

        net_state["poll_job"] = show_net.after(40, _poll_result)
        threading.Thread(target=_worker, daemon=True).start()

# ===== CLASS Speedtest =====
class SpeedTest:
    def __init__(self, parent):
        self.parent = parent

    # --- Main UI entry ---
    def show_download_speed(self, repeats=REPEATS):
        """Popup window that shows download speed with animated clock."""

        print("Speed Test function started")
        p = _get_palette()
        show_speed = tk.Toplevel(self.parent, bg=p["bg_chrome"])
        show_speed.withdraw()
        _configure_dark_ttk_styles(show_speed)

        set_window_icon(show_speed)

        show_speed.title("Speed Test")
        show_speed.resizable(False, False)
        
        # --- center window (safe when parent is minimized / off-screen) ---
        win_w, win_h = 400, 180

        self.parent.update_idletasks()
        sw = show_speed.winfo_screenwidth()
        sh = show_speed.winfo_screenheight()
        try:
            is_iconic = self.parent.state() == "iconic"
        except tk.TclError:
            is_iconic = False
        main_x = self.parent.winfo_x()
        main_y = self.parent.winfo_y()
        main_w = self.parent.winfo_width()
        main_h = self.parent.winfo_height()

        if is_iconic or main_x <= -10000 or main_y <= -10000:
            pos_x = max(0, (sw - win_w) // 2)
            pos_y = max(0, (sh - win_h) // 2)
        else:
            pos_x = max(0, min(main_x + (main_w - win_w) // 2, max(0, sw - win_w)))
            pos_y = max(0, min(main_y + (main_h - win_h) // 2, max(0, sh - win_h)))

        show_speed.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

        # --- Measuring status ---
        label = tk.Label(
            show_speed,
            text="🌐 Measuring Download Speed...",
            bg=p["bg_chrome"],
            fg=p["fg_primary"],
            font=("Segoe UI", 10)
        )
        label.pack(pady=(25, 8))

        # --- Separator ---
        tk.Frame(show_speed, height=1, bg=p["border"]).pack(fill="x", padx=25, pady=(0, 8))

        # --- Test URL ---
        url_label = tk.Label(
            show_speed,
            text="https://test.secuditor.com",
            bg=p["bg_chrome"],
            fg=p["fg_muted"],
            font=("Segoe UI", 10)
        )
        url_label.pack(pady=(0, 5))

        # --- Duration ---
        timer_label = tk.Label(
            show_speed,
            text="Duration: 00:00",
            bg=p["bg_chrome"],
            fg=p["fg_primary"],
            font=("Segoe UI", 10)
        )
        timer_label.pack(pady=(0, 5))

        # --- timer ---
        start_time = time.time()
        show_speed._timer_job = None

        def update_timer():
            if not show_speed.winfo_exists():
                return

            elapsed = int(time.time() - start_time)
            minutes, seconds = divmod(elapsed, 60)

            timer_label.config(
                text=f"Duration: {minutes:02d}:{seconds:02d}"
            )

            show_speed._timer_job = show_speed.after(300, update_timer)

        update_timer()

        cancel_event = threading.Event()
        resp_lock = threading.Lock()
        active_responses = []

        def _close_active_responses():
            with resp_lock:
                responses = list(active_responses)
                active_responses.clear()
            for r in responses:
                try:
                    r.close()
                except Exception:
                    pass

        show_speed._poll_job = None
        speed_closed = [False]
        result_queue: "queue.Queue" = queue.Queue()

        def on_close():
            if speed_closed[0]:
                return
            speed_closed[0] = True
            cancel_event.set()
            _close_active_responses()
            if show_speed._timer_job:
                try:
                    show_speed.after_cancel(show_speed._timer_job)
                except (tk.TclError, RuntimeError):
                    pass
                show_speed._timer_job = None
            if show_speed._poll_job:
                try:
                    show_speed.after_cancel(show_speed._poll_job)
                except (tk.TclError, RuntimeError):
                    pass
                show_speed._poll_job = None
            try:
                if show_speed.winfo_exists():
                    show_speed.destroy()
            except (tk.TclError, RuntimeError):
                pass

        show_speed.protocol("WM_DELETE_WINDOW", on_close)
        show_speed.bind("<Destroy>", lambda e: on_close() if e.widget is show_speed else None, add="+")

        # --- download worker ---
        def _download_thread(url, lock, counter, round_stop):
            r = None
            try:
                r = requests.get(url, stream=True, timeout=15)
                r.raise_for_status()
                with resp_lock:
                    if round_stop.is_set() or cancel_event.is_set():
                        r.close()
                        return
                    active_responses.append(r)

                for chunk in r.iter_content(65536):
                    if round_stop.is_set() or cancel_event.is_set():
                        break
                    if chunk:
                        with lock:
                            counter[0] += len(chunk)
            except Exception:
                pass
            finally:
                if r is not None:
                    with resp_lock:
                        if r in active_responses:
                            active_responses.remove(r)
                    try:
                        r.close()
                    except Exception:
                        pass

        # --- measurement engine ---
        def _measure_download_speed(
            url=TEST_FILE_URL,
            threads=THREADS,
            repeats=repeats,
            max_time=3
        ):
            speeds = []

            for _ in range(repeats):
                if cancel_event.is_set():
                    break

                counter = [0]
                lock = threading.Lock()
                round_stop = threading.Event()
                thread_list = []

                start = time.time()

                for _ in range(threads):
                    t = threading.Thread(
                        target=_download_thread,
                        args=(url, lock, counter, round_stop),
                        daemon=True,
                    )
                    t.start()
                    thread_list.append(t)

                for t in thread_list:
                    elapsed = time.time() - start
                    remaining = max_time - elapsed
                    if remaining > 0 and not cancel_event.is_set():
                        t.join(remaining)

                elapsed_total = time.time() - start

                round_stop.set()
                _close_active_responses()

                for t in thread_list:
                    t.join(timeout=0.2)

                if elapsed_total > 0 and counter[0] > 0 and not cancel_event.is_set():
                    speeds.append(
                        (counter[0] * 8) / (elapsed_total * 1_000_000)
                    )

            return round(sum(speeds) / len(speeds), 2) if speeds else None

        # --- update UI safely ---
        def update_result(avg_mbps):
            if show_speed._timer_job:
                try:
                    show_speed.after_cancel(show_speed._timer_job)
                except tk.TclError:
                    pass
                show_speed._timer_job = None

            try:
                if not show_speed.winfo_exists():
                    return
            except tk.TclError:
                return

            timer_label.pack_forget()

            if avg_mbps is None:

                label.config(
                    text="⚠️ No internet connection detected."
                )

                url_label.config(
                    text="Cannot measure Download Speed."
                )

                print("Speed test function failed. No internet connection")

            else:

                label.config(
                    text=f"🌐 Average Download Speed: {avg_mbps} Mbps"
                )

                url_label.config(
                    text="https://test.secuditor.com"
                )

                print("Speed test function completed")

            tk.Button(
                show_speed,
                text="OK",
                width=10,
                bg=p["dialog_btn_bg"],
                fg=p["fg_primary"],
                activebackground=p["dialog_btn_active_bg"],
                activeforeground=p["fg_primary"],
                relief=p["dialog_btn_relief"],
                bd=p["dialog_btn_bd"],
                command=on_close
            ).pack(pady=(10, 20))

        # --- main-thread poller & background thread ---
        def _poll_speed_result():
            if speed_closed[0] or cancel_event.is_set():
                return
            try:
                if not show_speed.winfo_exists():
                    speed_closed[0] = True
                    return
                try:
                    avg = result_queue.get_nowait()
                except queue.Empty:
                    show_speed._poll_job = show_speed.after(40, _poll_speed_result)
                    return
                show_speed._poll_job = None
                update_result(avg)
            except (tk.TclError, RuntimeError):
                speed_closed[0] = True

        def run_speed_test():
            avg = _measure_download_speed()
            if cancel_event.is_set():
                return
            result_queue.put(avg)

        show_speed._poll_job = show_speed.after(40, _poll_speed_result)
        threading.Thread(target=run_speed_test, daemon=True).start()

        # Show only after the window is completely built
        _apply_dark_titlebar(show_speed)
        attach_native_modal(self.parent, show_speed)
