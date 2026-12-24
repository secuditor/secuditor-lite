# Secuditor Modules – Copyright (c) 2026 Menahem Levinski

import requests, json, getpass, win32security, win32net, win32netcon
import sys, re, os, subprocess, tempfile, textwrap
import socket, platform, psutil, ipaddress
import pythoncom, winreg, ctypes
import time, hashlib
import ntsecuritycon as con

from ctypes import wintypes
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from secuditor_utilities import (
    NetStatus,
    load_oui_database,
    _system_exe,
    _safe_subproc_env,
    _run_check_output,
    is_shadow_admin_profile,
)

# ===== SUBPROCESS SETTINGS =====
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

try:
    _STARTUPINFO = subprocess.STARTUPINFO()
    _STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    _STARTUPINFO.wShowWindow = subprocess.SW_HIDE
except Exception:
    _STARTUPINFO = None

# ===== CACHE VALUES =====
_NOT_FOUND = object()
_audit_winrm_cache = None
_gateway_ip_cache = None
_gateway_mac_cache = {}
_mac_vendor_cache = {}
_management_ports_cache = {}
_nat_cache = None
_security_settings_cache = None
_remote_access_cache = None
_credential_guard_cache = None
_lsass_protection_cache = None
_domain_settings_cache = None
_ntlm_policy_cache = None
_password_policy_cache = None
_windows_version_cache = None
_shared_folders_cache = None
_windows_env_cache = None

run_all_clicked = False
single_check = False


def set_scan_mode(*, run_all=None, single=None):
    global run_all_clicked, single_check
    if run_all is not None:
        run_all_clicked = bool(run_all)
    if single is not None:
        single_check = bool(single)


def clear_audit_caches():
    """Clear all module-level audit caches so subsequent audits rerun fresh and caches serve only scoring."""
    global _audit_winrm_cache
    global _gateway_ip_cache
    global _gateway_mac_cache
    global _mac_vendor_cache
    global _management_ports_cache
    global _nat_cache
    global _security_settings_cache
    global _remote_access_cache
    global _credential_guard_cache
    global _lsass_protection_cache
    global _domain_settings_cache
    global _ntlm_policy_cache
    global _password_policy_cache
    global _windows_version_cache
    global _shared_folders_cache
    global _windows_env_cache

    _audit_winrm_cache = None
    _gateway_ip_cache = None
    _gateway_mac_cache.clear()
    _mac_vendor_cache.clear()
    _management_ports_cache.clear()
    _nat_cache = None
    _security_settings_cache = None
    _remote_access_cache = None
    _credential_guard_cache = None
    _lsass_protection_cache = None
    _domain_settings_cache = None
    _ntlm_policy_cache = None
    _password_policy_cache = None
    _windows_version_cache = None
    _shared_folders_cache = None
    _windows_env_cache = None

# ===== SHARED HELPERS =====

# --- Scan related hardware devices ---
def _run(cmd, timeout=20):
    try:
        if isinstance(cmd, (list, tuple)) and cmd:
            cmd = [_system_exe(str(cmd[0])), *cmd[1:]]
        return subprocess.check_output(
            cmd,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            env=_safe_subproc_env(),
            creationflags=_CREATE_NO_WINDOW,
            startupinfo=_STARTUPINFO,
        )
    except Exception:
        return ""

# --- Detect network adapter headers (Ethernet, Wi-Fi, etc.) ---
def is_valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

# --- Get shared folders ---
# --- Check if script runs as admin ---
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def _get_cim_value(class_name, property_name):
    try:
        result = subprocess.run(
            [
                _system_exe("powershell.exe"),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"(Get-CimInstance -ClassName {class_name}).{property_name}",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            env=_safe_subproc_env(),
            creationflags=_CREATE_NO_WINDOW,
            startupinfo=_STARTUPINFO,
        )
        value = result.stdout.strip()
        return value if result.returncode == 0 and value else "Unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "Unknown"

# --- Get local Windows version/build information ---
def get_local_windows_info():
    """
    Get Windows version information directly from the registry.

    Returns:
        {
            "ProductName": "Windows 11 Pro",
            "DisplayVersion": "24H2",
            "Build": 26100,
            "UBR": 9168,
            "FullBuild": "26100.9168"
        }

    Returns None on failure.
    """
    try:
        key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            key_path
        ) as key:

            # Product name
            try:
                product_name, _ = winreg.QueryValueEx(
                    key,
                    "ProductName"
                )
            except FileNotFoundError:
                product_name = "Unknown"

            # Windows edition
            try:
                edition_id, _ = winreg.QueryValueEx(
                    key,
                    "EditionID"
                )
            except FileNotFoundError:
                edition_id = None

            # Display version
            try:
                display_version, _ = winreg.QueryValueEx(
                    key,
                    "DisplayVersion"
                )
            except FileNotFoundError:
                display_version = None

            # Build number
            try:
                current_build, _ = winreg.QueryValueEx(
                    key,
                    "CurrentBuildNumber"
                )
            except FileNotFoundError:
                current_build, _ = winreg.QueryValueEx(
                    key,
                    "CurrentBuild"
                )

            # Revision / UBR
            try:
                ubr, _ = winreg.QueryValueEx(
                    key,
                    "UBR"
                )
            except FileNotFoundError:
                ubr = 0

            build = int(current_build)
            ubr = int(ubr)

            return {
                "ProductName": str(product_name),
                "EditionID": str(edition_id)
                    if edition_id else None,
                "DisplayVersion": str(display_version)
                    if display_version else None,
                "Build": build,
                "UBR": ubr,
                "FullBuild": f"{build}.{ubr}"
            }

    except Exception as e:
        print(f"[Windows Version] Error: {e}")
        return None

# --- Determine Windows edition ---
def get_windows_edition(edition_id):
    """
    Convert Windows EditionID into a user-friendly edition name.
    """

    editions = {
        "Core": "Home",
        "CoreN": "Home N",
        "CoreSingleLanguage": "Home Single Language",
        "CoreCountrySpecific": "Home China",
        "Professional": "Pro",
        "ProfessionalN": "Pro N",
        "ProfessionalWorkstation": "Pro for Workstations",
        "ProfessionalWorkstationN": "Pro N for Workstations",
        "ProfessionalEducation": "Pro Education",
        "ProfessionalEducationN": "Pro Education N",
        "Enterprise": "Enterprise",
        "EnterpriseN": "Enterprise N",
        "EnterpriseS": "Enterprise LTSC",
        "EnterpriseSN": "Enterprise N LTSC",
        "IoTEnterprise": "IoT Enterprise",
        "IoTEnterpriseS": "IoT Enterprise LTSC",
        "Education": "Education",
        "EducationN": "Education N",
        # Windows Server EditionIDs
        "ServerStandard": "Standard",
        "ServerStandardEval": "Standard Evaluation",
        "ServerStandardCor": "Standard (Server Core)",
        "ServerStandardACor": "Standard (Server Core)",
        "ServerDatacenter": "Datacenter",
        "ServerDatacenterEval": "Datacenter Evaluation",
        "ServerDatacenterCor": "Datacenter (Server Core)",
        "ServerDatacenterACor": "Datacenter (Server Core)",
        "ServerDatacenterNanoServer": "Datacenter Nano",
        "ServerAzureStackHCICor": "Azure Local",
        "ServerEssentials": "Essentials",
        "ServerWeb": "Web",
        "ServerCloudStorage": "Storage",
    }

    return editions.get(
        edition_id,
        edition_id or "Unknown"
    )

# --- Determine Windows OS type ---
def get_windows_os_name(product_name, build):
    """
    Determine Windows client/server.

    Build number is used to distinguish Windows 10
    from Windows 11 because upgraded Windows 11 systems
    can still report "Windows 10" as ProductName.
    """

    product = (product_name or "").lower()

    # Server detection first
    if "server" in product:
        if "2025" in product:
            return "Windows Server 2025"
        elif "2022" in product:
            return "Windows Server 2022"
        elif "2019" in product:
            return "Windows Server 2019"
        elif "2016" in product:
            return "Windows Server 2016"

        return "Windows Server"

    # Windows 11
    if build >= 22000:
        return "Windows 11"

    # Windows 10
    if 10240 <= build < 22000:
        return "Windows 10"

    return "Unknown"

# --- Domain controller check ---
def is_domain_controller():
    """Return True if machine is a domain controller"""
    try:
        product_type = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
        )
        if isinstance(product_type, str) and product_type.strip():
            return product_type.strip().casefold() == "lanmannt"
    except Exception:
        pass

    try:
        role = _get_cim_value("Win32_ComputerSystem", "DomainRole")
        # DC roles: 4 = Primary DC, 5 = Backup DC
        return str(role).strip() in ("4", "5")
    except Exception:
        pass
    return False


def is_windows_server():
    """Return True if the host OS is a Windows Server edition (ServerNT or LanmanNT)."""
    try:
        product_type = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
        )
        if isinstance(product_type, str) and product_type.strip():
            return product_type.strip().casefold() in ("servernt", "lanmannt")
    except Exception:
        pass

    try:
        product_name = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ProductName",
        )
        if isinstance(product_name, str) and "server" in product_name.casefold():
            return True
    except Exception:
        pass
    return False


def is_server_core():
    """Return True if the host OS is Windows Server Core (no desktop Shell.Application)."""
    try:
        install_type = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "InstallationType",
        )
        if isinstance(install_type, str) and install_type.strip():
            return install_type.strip().casefold() == "server core"
    except Exception:
        pass
    return False


def _ds_get_dc_name(domain_name=None):
    """Locate a domain controller via modern netapi32!DsGetDcNameW (DNS-safe, Win11 26H / Server 2025)."""
    try:
        class _DOMAIN_CONTROLLER_INFOW(ctypes.Structure):
            _fields_ = [
                ("DomainControllerName", wintypes.LPWSTR),
                ("DomainControllerAddress", wintypes.LPWSTR),
                ("DomainControllerAddressType", wintypes.ULONG),
                ("DomainGuid", ctypes.c_ubyte * 16),
                ("DomainName", wintypes.LPWSTR),
                ("DnsForestName", wintypes.LPWSTR),
                ("Flags", wintypes.ULONG),
                ("DcSiteName", wintypes.LPWSTR),
                ("ClientSiteName", wintypes.LPWSTR),
            ]

        netapi32 = ctypes.WinDLL(_system_exe("netapi32.dll"))
        netapi32.DsGetDcNameW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            wintypes.ULONG,
            ctypes.POINTER(ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)),
        ]
        netapi32.DsGetDcNameW.restype = wintypes.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wintypes.DWORD

        p_info = ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)()
        # 0x00000010 = DS_DIRECTORY_SERVICE_REQUIRED (prefers AD DNS DC; retry with 0 if needed)
        for flags in (0x00000010, 0):
            rc = netapi32.DsGetDcNameW(
                None,
                domain_name or None,
                None,
                None,
                flags,
                ctypes.byref(p_info),
            )
            if rc == 0 and p_info:
                try:
                    dc_name = p_info.contents.DomainControllerName
                    if dc_name:
                        return dc_name.strip()
                finally:
                    netapi32.NetApiBufferFree(p_info)
                    p_info = ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)()
            elif p_info:
                netapi32.NetApiBufferFree(p_info)
                p_info = ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)()
    except Exception:
        pass

    # Fallback: LOGONSERVER environment variable when querying the primary/current user domain
    try:
        logon_srv = os.environ.get("LOGONSERVER", "").strip()
        comp_name = os.environ.get("COMPUTERNAME", "").strip()
        user_dom = os.environ.get("USERDOMAIN", "").strip()
        if (
            logon_srv.startswith("\\\\")
            and len(logon_srv) > 2
            and (not domain_name or (user_dom and domain_name.casefold() == user_dom.casefold()))
            and (is_domain_controller() or not comp_name or logon_srv[2:].casefold() != comp_name.casefold())
        ):
            return logon_srv
    except Exception:
        pass
    return None

# --- Domain/workgroup info ---
def _check_laps():
    """Check legacy Microsoft LAPS and built-in Windows LAPS configuration."""
    try:
        detected = False
        explicitly_disabled = False

        # --- Legacy Microsoft LAPS ---
        legacy_key = r"SOFTWARE\Policies\Microsoft Services\AdmPwd"

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, legacy_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ) as key:
                try:
                    enabled, _ = winreg.QueryValueEx(key, "AdmPwdEnabled")
                    if enabled == 1:
                        return True, True
                    explicitly_disabled = True
                except FileNotFoundError:
                    if winreg.QueryInfoKey(key)[1] > 0:
                        detected = True
        except FileNotFoundError:
            pass

        # --- Built-in Windows LAPS (CSP / Policies / Config) ---
        for windows_laps_key in (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config",
        ):
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    windows_laps_key,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as key:
                    try:
                        backup_directory, _ = winreg.QueryValueEx(
                            key, "BackupDirectory"
                        )
                        if backup_directory in (1, 2):
                            return True, True
                        explicitly_disabled = True
                    except FileNotFoundError:
                        # Windows 10/11 creates an empty LAPS\Config key by default
                        # even when LAPS has never been configured.
                        if winreg.QueryInfoKey(key)[1] > 0:
                            detected = True
            except FileNotFoundError:
                pass

        if explicitly_disabled:
            return True, False

        if detected:
            return None, None  # Non-empty key exists, but enabled state isn't confirmed

        return False, False

    except OSError:
        return None, None

def get_domain_settings():
    """
    Returns a dictionary with domain/workgroup info and all local users.
    Keys:
        Type: "Domain", "Workgroup", "Local"
        Name: domain/workgroup name or None
        Computer Name
        Current User
        Domain Role
        Privileged Users: list of strings "username (Enabled/Disabled)"
        Regular Users: list of strings "username (Enabled/Disabled)"
        LAPS Status: "Enabled"/"Disabled"/"Not Detected"
    """
    global _domain_settings_cache
    global run_all_clicked
    global single_check
            
    if _domain_settings_cache is not None and not run_all_clicked and not single_check:
        return _domain_settings_cache
    
    data = {
        "Type": "Local",
        "Name": None,
        "Hostname": socket.gethostname(),
        "Current User": getpass.getuser(),
        "Domain Role": None,
        "NTP": None,
        "NTLM Policy": None,
        "LAPS Status": "Not Detected",
        "LAPS": "Not Detected",
        "Privileged Users": [],
        "Regular Users": []
    }

    # --- Azure AD / Entra ID detection (add-on, non-invasive) ---
    try:
        output = _run_check_output(["dsregcmd", "/status"], shell=False)

        azure_joined = "AzureAdJoined : YES" in output
        domain_joined = "DomainJoined : YES" in output

        if azure_joined and domain_joined:
            data["Type"] = "Hybrid Azure AD"
        elif azure_joined:
            data["Type"] = "Azure AD"
        elif domain_joined:
            data["Type"] = "Domain"
            
    except Exception:
        pass

    # --- Domain / Workgroup detection ---
    try:
        netapi32 = ctypes.WinDLL(_system_exe("netapi32.dll"))
        NetGetJoinInformation = netapi32.NetGetJoinInformation
        NetGetJoinInformation.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(ctypes.c_int)
        ]
        NetGetJoinInformation.restype = wintypes.DWORD

        NetApiBufferFree = netapi32.NetApiBufferFree
        NetApiBufferFree.argtypes = [ctypes.c_void_p]
        NetApiBufferFree.restype = wintypes.DWORD

        # NETSETUP_JOIN_STATUS
        NETSETUP_JOIN_STATUS = {
            0: "Unknown",
            1: "Unjoined",
            2: "Workgroup",
            3: "Domain"
        }

        name_buffer = wintypes.LPWSTR()
        join_status = ctypes.c_int()

        # Pass None for local machine to avoid loopback RPC overhead/restrictions on Server 2025
        result = NetGetJoinInformation(
            None,
            ctypes.byref(name_buffer),
            ctypes.byref(join_status)
        )

        if result == 0:  # NERR_Success
            join_type = NETSETUP_JOIN_STATUS.get(
                join_status.value,
                "Unknown"
            )

            if join_type == "Domain":
                if data["Type"] != "Hybrid Azure AD":
                    data["Type"] = "Domain"
                data["Name"] = name_buffer.value

            elif join_type == "Workgroup":
                if data["Type"] not in ("Azure AD", "Hybrid Azure AD"):
                    data["Type"] = "Workgroup"
                data["Name"] = name_buffer.value

            elif join_type == "Unjoined":
                if data["Type"] not in ("Azure AD", "Hybrid Azure AD"):
                    data["Type"] = "Local"
                data["Name"] = None

            else:
                if data["Type"] not in ("Azure AD", "Hybrid Azure AD"):
                    data["Type"] = "Local"
                data["Name"] = None

            if name_buffer:
                NetApiBufferFree(name_buffer)

    except Exception:
        pass

    # --- Domain Role ---
    try:
        role_map = {
            0: "Standalone Workstation",
            1: "Member Workstation",
            2: "Standalone Server",
            3: "Member Server",
            4: "Backup Domain Controller",
            5: "Primary Domain Controller"
        }

        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE

        role = subprocess.check_output(
            [
                _system_exe("powershell.exe"),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystem).DomainRole"
            ],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=15,
            env=_safe_subproc_env(),
            startupinfo=startupinfo,
            creationflags=subprocess.CREATE_NO_WINDOW
        ).strip()

        role_int = int(role)
        data["Domain Role"] = role_map.get(
            role_int,
            f"Unknown ({role_int})"
        )

    except Exception:
        data["Domain Role"] = "Unknown"

    # --- All local users (via Win32 API; handles spaces, multi-line groups, localization & DCs) ---
    try:
        is_dc = False
        try:
            srv_info = win32net.NetServerGetInfo(None, 101)
            srv_type = int(srv_info.get("type", 0))
            is_dc = bool(
                srv_type
                & (win32netcon.SV_TYPE_DOMAIN_CTRL | win32netcon.SV_TYPE_DOMAIN_BAKCTRL)
            )
        except Exception:
            is_dc = False

        if not is_dc:
            admin_sids = set()
            admin_names = set()
            try:
                admins_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
                admins_group_name, _, _ = win32security.LookupAccountSid(None, admins_sid)
                resume = 0
                while True:
                    members, _, resume = win32net.NetLocalGroupGetMembers(
                        None, admins_group_name, 1, resume
                    )
                    for m in members:
                        msid = m.get("sid")
                        if msid is not None:
                            try:
                                admin_sids.add(win32security.ConvertSidToStringSid(msid))
                            except Exception:
                                pass
                        mname = (m.get("name") or "").strip().lower()
                        if mname:
                            admin_names.add(mname)
                    if not resume:
                        break
            except Exception:
                pass

            resume = 0
            while True:
                users_page, _, resume = win32net.NetUserEnum(
                    None, 1, win32netcon.FILTER_NORMAL_ACCOUNT, resume
                )
                for u in users_page:
                    uname = u.get("name") or ""
                    if not uname:
                        continue
                    flags = int(u.get("flags", 0))
                    status = "Disabled" if (flags & win32netcon.UF_ACCOUNTDISABLE) else "Enabled"
                    is_admin_user = uname.lower() in admin_names
                    if not is_admin_user and admin_sids:
                        try:
                            u_sid, _, _ = win32security.LookupAccountName(None, uname)
                            if win32security.ConvertSidToStringSid(u_sid) in admin_sids:
                                is_admin_user = True
                        except Exception:
                            pass

                    user_entry = f"{uname} ({status})"
                    if is_admin_user:
                        data["Privileged Users"].append(user_entry)
                    else:
                        data["Regular Users"].append(user_entry)
                if not resume:
                    break
    except Exception:
        pass

    # --- Check NTLM ---
    try:
        data["NTLM Policy"] = check_ntlm_policy()
        
    except Exception:
        pass

    # --- NTP Server ---
    try:
        service_name = "Windows Time"
        status = None

        # 1. Service query (core state)
        output = _run(["sc", "query", "w32time"]).upper()

        if "SERVICE_NAME" not in output:
            data["NTP"] = f"Not Detected"

        elif "STOPPED" in output:
            status = "Stopped"

        elif "RUNNING" in output:
            status = "Running"

        else:
            status = "Unknown"

        # 2. Advanced role check (domain/NTP server behavior)
        if status == "Running":
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\W32Time\Config"
                ) as key:
                    announce_flags = winreg.QueryValueEx(key, "AnnounceFlags")[0]

                    if announce_flags in (5, 10) and is_domain_controller():
                        status += " (Domain NTP Server)"

            except Exception:
                pass

        # Final output (clean format)
        if status:
            data["NTP"] = f"{service_name} is {status}"

    except Exception:
        data["NTP"] = "Unknown"

    # --- Check LAPS ---
    if is_domain_controller():
        laps_status = "N/A (Domain Controller)"
    else:
        try:
            installed, enabled = _check_laps()
            if installed and enabled:
                laps_status = "Enabled"
            elif installed is False:
                laps_status = "Not Detected"
            elif installed is None:
                laps_status = "Unknown"
            else:
                laps_status = "Disabled"
        except Exception:
            laps_status = "Unknown"

    data["LAPS Status"] = laps_status
    data["LAPS"] = laps_status

    _domain_settings_cache = data
    
    return _domain_settings_cache

# --- NTLM policy checker ---
def _read_reg_value(root, path, name):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return value
    except Exception:
        return None

def read_reg(path, key):
    return _read_reg_value(winreg.HKEY_LOCAL_MACHINE, path, key)

def ntlm_verdict(
    lm,
    lmhash,
    audit,
    restrict_sending=None,
    restrict_receiving=None,
    block_ntlmv1_sso=None,
):
    """
    Produce a text verdict instead of a numeric score.
    """
    # Always flag LM hash storage when explicitly enabled
    if lmhash == 0:
        if lm in (0, 1, 2) and block_ntlmv1_sso != 1:
            return "Critical, Weak NTLM policy (LM/NTLMv1 and LM hashes enabled)"
        return "Warning, LM hash storage is allowed (NoLMHash=0)"

    # Only supersede LmCompatibilityLevel when BOTH inbound and outbound NTLM are denied
    ntlm_restricted = (restrict_receiving == 2) and (restrict_sending == 2)
    if ntlm_restricted:
        if audit == 2:
            return "Strong, NTLM restricted/blocked and NTLM audit enabled"
        return "Strong, NTLM restricted/blocked without NTLM auditing"

    # Weak: LM or NTLMv1 sent (0=LM&NTLM, 1=LM&NTLM/NTLMv2, 2=NTLMv1 only)
    if lm in (0, 1, 2):
        if block_ntlmv1_sso == 1:
            return "Moderate, Legacy LmCompatibilityLevel set but NTLMv1 SSO blocked"
        return "Critical, Weak NTLM policy (LM/NTLMv1 enabled)"

    # Moderate: NTLMv2 sent, but NTLMv1 still accepted inbound (None/3/4)
    if lm in (None, 3, 4):
        if block_ntlmv1_sso == 1:
            return "Moderate, NTLMv2 is used (NTLMv1 SSO blocked)"
        if lm == 4:
            return "Moderate, NTLMv2 sent but NTLMv1 still accepted"
        return "Moderate, NTLMv2 is used but not enforced"

    # Strongest: Send NTLMv2 response only; refuse LM & NTLM (5)
    if lm == 5:
        suffix = " (NTLMv1 SSO blocked)" if block_ntlmv1_sso == 1 else ""
        if audit == 2:
            return f"Strong, NTLMv2 enforced and NTLM audit enabled{suffix}"
        return f"Strong, NTLMv2 enforced without NTLM auditing{suffix}"

    return "Unknown NTLM configuration"

def check_ntlm_policy():
    global _ntlm_policy_cache
    global run_all_clicked
    global single_check

    if _ntlm_policy_cache is not None and not run_all_clicked and not single_check:
        return _ntlm_policy_cache

    lsa_path = r"SYSTEM\CurrentControlSet\Control\Lsa"
    msv1_0_path = r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"

    lm = read_reg(lsa_path, "LmCompatibilityLevel")
    lmhash = read_reg(lsa_path, "NoLMHash")
    audit = read_reg(msv1_0_path, "AuditReceivingNTLMTraffic")
    restrict_sending = read_reg(msv1_0_path, "RestrictSendingNTLMTraffic")
    if restrict_sending is None:
        restrict_sending = read_reg(lsa_path, "RestrictSendingNTLMTraffic")
    restrict_receiving = read_reg(msv1_0_path, "RestrictReceivingNTLMTraffic")
    if restrict_receiving is None:
        restrict_receiving = read_reg(lsa_path, "RestrictReceivingNTLMTraffic")
    block_ntlmv1_sso = read_reg(lsa_path, "BlockNtlmv1SSO")

    verdict_text = ntlm_verdict(
        lm,
        lmhash,
        audit,
        restrict_sending=restrict_sending,
        restrict_receiving=restrict_receiving,
        block_ntlmv1_sso=block_ntlmv1_sso,
    )

    # Return the verdict as a plain string
    _ntlm_policy_cache = verdict_text
    return _ntlm_policy_cache

# ===== Hardware Report =====
class HardwareReport:

    def _run_ps(self, ps_script):
        """Run PowerShell script safely (shell=False) and return JSON list or empty list."""
        try:
            out = subprocess.check_output(
                [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_script],
                shell=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip()
            if not out:
                return []
            data = json.loads(out)
            return data if isinstance(data, list) else [data]
        except Exception:
            return []

    def scan_pnp_category(self, category_name):
        """Scan PnP devices for a specific category."""
        if not re.fullmatch(r"[A-Za-z0-9_-]+", str(category_name or "")):
            return []
        ps_script = (
            f"Get-PnpDevice -Class {category_name} | "
            "Select-Object Name,Status,InstanceId | ConvertTo-Json -Depth 2"
        )

        devices = self._run_ps(ps_script)
        unique_devices = []
        seen = set()

        for device in devices:
            instance_id = (
                device.get("InstanceId") or ""
            ).strip().casefold()

            key = instance_id or (
                (device.get("Name") or "").strip().casefold()
            )

            if key in seen:
                continue

            seen.add(key)

            unique_devices.append({
                "Name": device.get("Name"),
                "Status": device.get("Status"),
            })

        return unique_devices

    def scan_usb_devices(self):
        """Scan USB hubs."""
        ps_script = (
            "Get-CimInstance -ClassName Win32_USBHub | "
            "Select-Object DeviceID,PNPDeviceID,Description | ConvertTo-Json -Depth 2"
        )
        return self._run_ps(ps_script)

    def scan_network_adapters(self):
        """Scan network adapters and their IP addresses."""
        adapters = []
        try:
            # Adapters
            ps1 = "Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status | ConvertTo-Json -Depth 2"
            net_data = self._run_ps(ps1)
            for a in net_data:
                adapters.append({
                    "Name": a.get("Name"),
                    "Description": a.get("InterfaceDescription"),
                    "MAC": a.get("MacAddress"),
                    "Status": a.get("Status"),
                })
        except Exception:
            pass
        return adapters

    def get_hardware_report(self):
        """Return formatted report for selected device categories."""
        categories = {
            "Printers": self.scan_pnp_category("Printer") or [],
            "Cameras": self.scan_pnp_category("Camera") or [],
            "Bluetooth Devices": self.scan_pnp_category("Bluetooth") or [],
            "USB Devices": self.scan_usb_devices() or [],
            "Biometric Devices": self.scan_pnp_category("Biometric") or [],
            "Network Adapters": self.scan_network_adapters() or [],
        }

        lines = [""]

        category_keys = list(categories.keys())
        for i, category in enumerate(category_keys):
            items = categories[category]

            # Header
            lines.append(f"{category}:")

            if not items:
                lines.append("  (None)")
            else:
                seen_names = set()

                for item in items:
                    name = (
                        item.get("Name")
                        or item.get("Description")
                        or "(Unknown)"
                    )

                    key = name.strip().casefold()

                    if key in seen_names:
                        continue

                    seen_names.add(key)
                    lines.append(f"  {name}")

            # Only add separator if not the last category
            if i != len(category_keys) - 1:
                lines.append("–" * 50)

        return "\n".join(lines)

# ===== Network Settings =====
class NetworkSettings:

    @staticmethod
    def _inspect_hosts_file():
        """Read-only audit of %SystemRoot%\\System32\\drivers\\etc\\hosts for tampering or custom redirects."""
        hosts_path = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"),
            "System32", "drivers", "etc", "hosts",
        )
        if not os.path.isfile(hosts_path):
            return ["Not Found"]

        max_bytes = 512 * 1024
        truncated = False
        try:
            file_size = os.path.getsize(hosts_path)
            truncated = file_size > max_bytes
            with open(hosts_path, "r", encoding="utf-8", errors="replace") as f:
                raw_text = f.read(max_bytes)
        except PermissionError:
            return ["Access Denied"]
        except OSError:
            return ["Unavailable"]

        default_local_names = {
            "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "broadcasthost",
        }
        benign_local_names = {
            "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal",
        }
        sensitive_domains = (
            "microsoft.com", "windowsupdate.com", "msftncsi.com", "windowsdefender",
            "virustotal.com", "kaspersky", "malwarebytes", "crowdstrike", "sentinelone",
            "bitdefender", "eset.com", "sophos", "symantec", "norton", "mcafee",
            "avast", "avg.com", "secuditor.com", "github.com", "githubusercontent.com",
        )

        suspicious = []
        custom_redirects = []
        loopback_entries = []

        for raw_line in raw_text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            ip_tok = parts[0].strip()
            try:
                ip_obj = ipaddress.ip_address(ip_tok.split("%", 1)[0])
            except ValueError:
                continue

            is_loopback = ip_obj.is_loopback or ip_obj.is_unspecified
            for host in parts[1:]:
                h_low = host.strip().lower().rstrip(".")
                if not h_low:
                    continue
                if (is_loopback and h_low in default_local_names) or h_low in benign_local_names:
                    continue
                h_labels = h_low.split(".")
                is_sensitive = any(
                    (sd == h_low or h_low.endswith("." + sd)) if "." in sd else (sd in h_labels)
                    for sd in sensitive_domains
                )
                if is_sensitive:
                    suspicious.append(f"{ip_tok} -> {host}")
                elif not is_loopback:
                    custom_redirects.append(f"{ip_tok} -> {host}")
                else:
                    loopback_entries.append(f"{ip_tok} -> {host}")

        if not suspicious and not custom_redirects and not loopback_entries:
            if truncated:
                return [
                    "Clean in first 512 KB (default entries only)",
                    "(Large hosts file: inspected first 512 KB)",
                ]
            return ["Clean (default entries only)"]

        findings = []
        for entry in suspicious[:10]:
            findings.append(f"[!] Suspicious redirect: {entry}")
        if len(suspicious) > 10:
            findings.append(f"[!] ... and {len(suspicious) - 10} more suspicious redirect(s)")

        for entry in custom_redirects[:10]:
            findings.append(f"Custom redirect: {entry}")
        if len(custom_redirects) > 10:
            findings.append(f"... and {len(custom_redirects) - 10} more custom redirect(s)")

        if loopback_entries:
            preview = ", ".join(loopback_entries[:3])
            suffix = f" (e.g. {preview})" if preview else ""
            findings.append(f"Loopback/sinkhole entries: {len(loopback_entries)}{suffix}")

        if truncated:
            findings.append("(Large hosts file: inspected first 512 KB)")

        return findings

    def get_network_settings(self):
        """
        Get local IPs (IPv4 + IPv6), subnet masks, DNS servers,
        default gateways (IPv4 + IPv6), DHCP servers,
        MAC addresses, and hosts file audit.
        """

        network_info = {
            "Local Ips": [],
            "Subnet Masks": [],
            "Default Gateways": [],
            "DNS Servers": [],
            "DHCP Servers": [],
            "MAC Addresses": [],
        }

        mac_pattern = re.compile(r"^([0-9A-F]{2}-){5}[0-9A-F]{2}$")

        def _normalize_mac(raw_mac):
            if not raw_mac:
                return "Unavailable"
            mac_norm = raw_mac.strip().replace(":", "-").upper()
            if (
                mac_pattern.match(mac_norm)
                and mac_norm not in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF")
            ):
                return mac_norm
            return "Unavailable"

        try:
            output_lines = _run_check_output(
                ["ipconfig", "/all"], shell=False
            ).splitlines()

            collecting_dns = False
            collecting_gateway = False
            current_adapter_ips = []  # list of tuples (ip, mask_or_none)
            current_adapter_has_ipv4 = False
            current_adapter_mac = None

            def _flush_adapter():
                if not current_adapter_ips:
                    return
                mac_display = _normalize_mac(current_adapter_mac)
                ips_to_emit = (
                    [
                        (ip, mask)
                        for ip, mask in current_adapter_ips
                        if ipaddress.ip_address(ip.split("/")[0]).version == 4
                    ]
                    if current_adapter_has_ipv4
                    else current_adapter_ips
                )
                for ip, mask in ips_to_emit:
                    network_info["Local Ips"].append(ip)
                    if current_adapter_has_ipv4 or mask:
                        network_info["Subnet Masks"].append(mask)
                    network_info["MAC Addresses"].append(mac_display)

            for idx, raw_line in enumerate(output_lines):
                line = raw_line.strip()

                # --- Adapter header detection ---
                if raw_line and not raw_line.startswith(" ") and "adapter" in raw_line.lower():
                    _flush_adapter()
                    # Reset per new adapter
                    current_adapter_ips = []
                    current_adapter_has_ipv4 = False
                    current_adapter_mac = None

                # --- DNS Servers (IPv4 only) ---
                if "DNS Servers" in line:
                    parts = line.split(":", 1)
                    if len(parts) > 1:
                        dns = parts[1].strip()
                        try:
                            ip_obj = ipaddress.ip_address(dns)
                            if isinstance(ip_obj, ipaddress.IPv4Address):
                                network_info["DNS Servers"].append(dns)
                        except ValueError:
                            pass
                    collecting_dns = True
                    continue

                if collecting_dns:
                    candidate = line.strip()
                    try:
                        ip_obj = ipaddress.ip_address(candidate)
                        if isinstance(ip_obj, ipaddress.IPv4Address):
                            network_info["DNS Servers"].append(candidate)
                    except ValueError:
                        collecting_dns = False

                # --- IPv4 Address ---
                if "IPv4 Address" in line:
                    ip = line.split(":")[-1].split("(")[0].strip()
                    if is_valid_ip(ip):
                        mask = "255.255.255.0"
                        for j in range(idx+1, min(idx+5, len(output_lines))):
                            l = output_lines[j].strip()
                            if "Subnet Mask" in l:
                                mask = l.split(":")[-1].strip()
                                break
                        current_adapter_ips.append((ip, mask))
                        current_adapter_has_ipv4 = True

                # --- IPv6 Address ---
                if ("IPv6 Address" in line or
                    "Temporary IPv6 Address" in line or
                    "Link-local IPv6 Address" in line):
                    parts = line.split(":", 1)
                    if len(parts) > 1:
                        ip_part = parts[1].split("(")
                        ip = ip_part[0].strip().split("%")[0]
                        if is_valid_ip(ip):
                            # default prefix
                            prefix = "64"
                            if len(ip_part) > 1 and "/" in ip_part[1]:
                                prefix = ip_part[1].split("/")[1].split(")")[0]

                            # store IP only in Local Ips
                            current_adapter_ips.append((ip, prefix))  # second element is prefix

                # --- Default Gateway ---
                if "Default Gateway" in line:
                    gw = line.split(":", 1)[-1].strip()
                    if is_valid_ip(gw):
                        network_info["Default Gateways"].append(gw)
                    collecting_gateway = True
                    continue

                if collecting_gateway:
                    if is_valid_ip(line):
                        network_info["Default Gateways"].append(line)
                    else:
                        collecting_gateway = False

                # --- DHCP Server ---
                if "DHCP Server" in line:
                    dhcp = line.split(":")[-1].strip()
                    if is_valid_ip(dhcp):
                        network_info["DHCP Servers"].append(dhcp)

                # --- Physical (MAC) Address ---
                if "Physical Address" in line and ":" in line:
                    current_adapter_mac = line.split(":", 1)[-1].strip()

            # Flush last adapter IPs and MACs
            _flush_adapter()

        except Exception:
            pass

        network_info["Hosts File"] = self._inspect_hosts_file()

        # ---- Formatting unchanged ----
        report = [""]
        keys_order = [
            "MAC Addresses",
            "Local Ips",
            "Subnet Masks",
            "Default Gateways",
            "DHCP Servers",
            "DNS Servers",
            "Hosts File",
        ]
        
        for i, key in enumerate(keys_order):
            if key in network_info:
                report.append(f"{key}:")
                value = network_info[key]

                if isinstance(value, list):
                    for item in value:
                        report.append(f"  {item}")
                else:
                    report.append(f"  {value}")

                if i != len(keys_order) - 1:
                    report.append("–" * 50)

        return "\n".join(report)

# ===== Shared Folders =====
class SharedFolders:

    # --- Resolve SID to account name ---
    def resolve_sid(self, sid_str):
        try:
            sid = win32security.ConvertStringSidToSid(sid_str)
            name, domain, _ = win32security.LookupAccountSid(None, sid)
            return f"{domain}\\{name}" if domain else name
        except Exception:
            return sid_str

    # --- Get permissions for a folder ---
    def get_permissions(self, folder_path):
        perms = []
        everyone_detected = False
        try:
            sd = win32security.GetFileSecurity(folder_path, win32security.DACL_SECURITY_INFORMATION)
            dacl = sd.GetSecurityDescriptorDacl()
            if dacl:
                allow_types = {win32security.ACCESS_ALLOWED_ACE_TYPE}
                deny_types = {win32security.ACCESS_DENIED_ACE_TYPE}
                object_types = set()
                if hasattr(win32security, "ACCESS_ALLOWED_OBJECT_ACE_TYPE"):
                    allow_types.add(win32security.ACCESS_ALLOWED_OBJECT_ACE_TYPE)
                    object_types.add(win32security.ACCESS_ALLOWED_OBJECT_ACE_TYPE)
                if hasattr(win32security, "ACCESS_DENIED_OBJECT_ACE_TYPE"):
                    deny_types.add(win32security.ACCESS_DENIED_OBJECT_ACE_TYPE)
                    object_types.add(win32security.ACCESS_DENIED_OBJECT_ACE_TYPE)
                inherit_only_flag = getattr(win32security, "INHERIT_ONLY_ACE", 0x8)

                denied_masks = {}
                GENERIC_ALL = 0x10000000
                GENERIC_EXECUTE = 0x20000000
                GENERIC_WRITE = 0x40000000
                GENERIC_READ = 0x80000000

                def _expand_file_mask(m):
                    m = int(m) & 0xFFFFFFFF
                    if m & GENERIC_ALL:
                        m |= con.FILE_ALL_ACCESS
                    if m & GENERIC_READ:
                        m |= con.FILE_GENERIC_READ
                    if m & GENERIC_WRITE:
                        m |= con.FILE_GENERIC_WRITE
                    if m & GENERIC_EXECUTE:
                        m |= con.FILE_GENERIC_EXECUTE
                    return m & ~0xF0000000

                for i in range(dacl.GetAceCount()):
                    try:
                        ace = dacl.GetAce(i)
                        ace_type, ace_flags = ace[0]
                        if ace_type not in allow_types and ace_type not in deny_types:
                            continue
                        if ace_flags & inherit_only_flag:
                            continue

                        access_mask = ace[1]
                        sid = ace[4] if (ace_type in object_types and len(ace) >= 5) else ace[2]
                        sid_str = win32security.ConvertSidToStringSid(sid)
                        account = self.resolve_sid(sid_str)
                    except (TypeError, IndexError, win32security.error):
                        continue

                    if ace_type in deny_types:
                        denied_masks[sid_str] = denied_masks.get(sid_str, 0) | _expand_file_mask(access_mask)
                        if sid_str != "S-1-5-18":
                            perms.append(f"{account}: Denied")
                        continue

                    # Skip only LocalSystem (S-1-5-18); preserve ANONYMOUS LOGON & Authenticated Users
                    if sid_str == "S-1-5-18":
                        continue

                    # Compute effective non-denied rights before flagging or rendering
                    effective_mask = _expand_file_mask(access_mask) & ~denied_masks.get(sid_str, 0)
                    if not effective_mask:
                        continue
                    if sid_str in ("S-1-1-0", "S-1-5-7"):
                        everyone_detected = True

                    rights = []
                    if (effective_mask & con.FILE_ALL_ACCESS) == con.FILE_ALL_ACCESS:
                        rights = ["Full Control"]
                    else:
                        if (effective_mask & con.FILE_GENERIC_READ) == con.FILE_GENERIC_READ:
                            rights.append("Read")
                        if (effective_mask & con.FILE_GENERIC_WRITE) == con.FILE_GENERIC_WRITE:
                            rights.append("Write")
                        if (effective_mask & con.FILE_GENERIC_EXECUTE) == con.FILE_GENERIC_EXECUTE:
                            rights.append("Execute")

                    perms.append(f"{account}: {', '.join(rights) if rights else 'Special Permissions'}")
            else:
                # NULL DACL grants unrestricted Full Control to Everyone on Windows
                everyone_detected = True
                perms.append("NULL DACL (Unrestricted Everyone Full Control)")
        except win32security.error as we:
            if getattr(we, "winerror", None) == 5:
                perms.append("(Access denied)")
            else:
                perms.append(f"(Unable to read ACL: {we})")
        except PermissionError:
            perms.append("(Access denied)")
        except Exception as e:
            perms.append(f"(Unable to read ACL: {e})")
        return perms, everyone_detected

    @staticmethod
    def _format_share_illustration(share, hostname):
        """Build a compact 2-line Option 1 SMB flow diagram for a single share."""
        def _short(text, max_len):
            s = str(text or "N/A").strip() or "N/A"
            return s if len(s) <= max_len else s[: max(1, max_len - 3)].rstrip() + "..."

        name = str(share.get("Name") or "Unknown")
        path = str(share.get("Path") or "N/A")
        unc = _short(f"\\\\{hostname}\\{name}", 28)
        path_short = _short(path, 38)
        is_admin_share = bool(share["IsAdmin"]) if "IsAdmin" in share else name.endswith("$")
        perms = share.get("Permissions") or []
        acl_unreadable = not perms or all(str(p).strip().startswith("(") for p in perms)
        pad = " " * 20

        lines = ["Diagram:"]
        if is_admin_share:
            lines.append(f"  [ Network / SMB ] ===( Admin Share )===> [ {unc} ]")
            lines.append(f"{pad}└─ Local Path: {path_short} | Admin-only default share")
        elif share.get("Everyone"):
            lines.append(f"  [ Network / SMB ] --! ( Exposed: Everyone ) !--> [ {unc} ]")
            lines.append(f"{pad}└─ Alert: {path_short} accessible by Everyone / Anonymous")
        elif acl_unreadable:
            lines.append(f"  [ Network / SMB ] --? ( ACL Unverified ) ?--> [ {unc} ]")
            lines.append(f"{pad}└─ Local Path: {path_short} | Access denied")
        else:
            lines.append(f"  [ Network / SMB ] ---( Restricted Share )---> [ {unc} ]")
            lines.append(f"{pad}└─ Local Path: {path_short} | Restricted ACL")
        return "\n".join(lines)

    # --- Collect shared folders via WMI with module-level audit caching ---
    def _collect_shared_folders_data(self):
        global _shared_folders_cache
        com_initialized = False

        def _collect_shares():
            import win32com.client
            collected = []
            svc = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
            for s in svc.ExecQuery("SELECT Name, Path, Description, Type FROM Win32_Share"):
                name = str(getattr(s, "Name", "") or "")
                if name.upper() in ("ADMIN$", "IPC$"):
                    continue

                raw_type = getattr(s, "Type", 0)
                try:
                    stype = int(raw_type) & 0xFFFFFFFF if raw_type is not None else 0
                except (TypeError, ValueError):
                    stype = 0
                # Filter to disk shares only (base type 0); skip Print Queue (1), Device (2), IPC (3)
                if (stype & 0x0FFFFFFF) != 0:
                    continue
                is_admin = bool(stype & 0x80000000)

                path = str(getattr(s, "Path", "") or "")
                desc = str(getattr(s, "Description", "") or "")
                if path:
                    permissions, everyone_flag = self.get_permissions(path)
                else:
                    permissions = ["(No local path)"]
                    everyone_flag = False

                collected.append({
                    "Name": name,
                    "Path": path,
                    "Description": desc or "None",
                    "Permissions": permissions,
                    "Everyone": everyone_flag,
                    "IsAdmin": is_admin,
                })
            return collected

        try:
            try:
                pythoncom.CoInitialize()
                com_initialized = True
            except pythoncom.com_error as ce:
                # RPC_E_CHANGED_MODE: thread already initialized with another apartment model
                if ce.hresult != -2147417850:
                    raise

            shares_data = _collect_shares()
            _shared_folders_cache = shares_data
            return shares_data
        finally:
            try:
                import gc
                gc.collect()
            except Exception:
                pass
            if com_initialized:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    def get_shared_folders_status(self):
        """Return summary posture for Network Shares: Exposed / Hardened / Default / Disabled / Unknown."""
        global _shared_folders_cache
        if _shared_folders_cache is not None and not run_all_clicked and not single_check:
            shares_data = _shared_folders_cache
        else:
            try:
                shares_data = self._collect_shared_folders_data()
            except Exception:
                return "Unknown"

        if shares_data is None:
            return "Unknown"
        if not shares_data:
            return "Disabled"

        custom_shares = [
            s for s in shares_data
            if not (bool(s["IsAdmin"]) if "IsAdmin" in s else str(s.get("Name") or "").endswith("$"))
        ]
        if not custom_shares:
            return "Default"

        if any(s.get("Everyone") for s in custom_shares):
            return "Exposed"

        # Avoid a false Pass if any custom share ACL was unreadable (e.g. non-admin Access Denied)
        for s in custom_shares:
            perms = s.get("Permissions") or []
            if not perms or all(str(p).strip().startswith("(") for p in perms):
                return "Unknown"

        return "Hardened"

    # --- Get shared folders with Everyone check ---
    def get_shared_folders(self):
        output = [""]
        try:
            shares_data = self._collect_shared_folders_data()
        except Exception as e:
            output.append(f"Error: {e}")
            return "\n".join(output)

        hostname = socket.gethostname() or "This Host"
        if not shares_data:
            output.append("No shared folders found.")
        else:
            for i, share in enumerate(shares_data):
                output.append(f"Share Name : {share['Name']}")
                output.append(f"Path       : {share['Path']}")
                output.append(f"Description: {share['Description']}")
                output.append("Permissions:")
                for perm in share["Permissions"]:
                    output.append(f"  {perm}")
                is_admin_share = bool(share["IsAdmin"]) if "IsAdmin" in share else str(share["Name"]).endswith("$")
                if share["Everyone"] and not is_admin_share:
                    output.append("⚠️ Warning: Folder accessible by Everyone!")

                output.append("")
                output.append(self._format_share_illustration(share, hostname))

                # Only add the separator if not the last share
                if i != len(shares_data) - 1:
                    output.append("–" * 50)

        return "\n".join(output)

# ===== Gateway Discovery =====
class GatewayDiscovery:

    def get_default_gateway(self):
        global _gateway_ip_cache
        global run_all_clicked
        global single_check

        # Return cached result
        if _gateway_ip_cache is not None and not run_all_clicked and not single_check:
            return None if _gateway_ip_cache is _NOT_FOUND else _gateway_ip_cache

        try:
            output_lines = _run_check_output(
                ["ipconfig", "/all"], shell=False
            ).splitlines()

            gateways = {"IPv4": None, "IPv6": None}
            collecting_gateway = False

            for raw_line in output_lines:
                line = raw_line.strip()

                if "Default Gateway" in line:
                    gw = line.split(":", 1)[-1].strip()

                    if is_valid_ip(gw):
                        if ":" in gw:
                            gateways["IPv6"] = gw.split("%")[0]
                        else:
                            gateways["IPv4"] = gw

                    collecting_gateway = True
                    continue

                if collecting_gateway:
                    if is_valid_ip(line):
                        if ":" in line:
                            gateways["IPv6"] = line.split("%")[0]
                        else:
                            gateways["IPv4"] = line
                    else:
                        collecting_gateway = False

            # Nothing found
            if not gateways["IPv4"] and not gateways["IPv6"]:
                _gateway_ip_cache = _NOT_FOUND
                return None

            # Cache successful result
            _gateway_ip_cache = gateways
            return _gateway_ip_cache

        except Exception:
            _gateway_ip_cache = _NOT_FOUND
            return None

    def ping_device(self, ip):
        """Ping IPv4 or IPv6 device (validating target IP to prevent argument injection)."""
        try:
            ip_clean = str(ip or "").strip()
            ip_base = ip_clean.split("%", 1)[0]
            if not ip_clean or ip_clean.startswith("-") or not is_valid_ip(ip_base):
                return "Ping failed: invalid target IP"
            if "%" in ip_clean:
                zone = ip_clean.split("%", 1)[1]
                if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", zone):
                    return "Ping failed: invalid IPv6 zone"

            system = platform.system().lower()

            if ":" in ip_base:  # IPv6
                param = "-n" if system == "windows" else "-c"
                cmd = [_system_exe("ping"), "-6", param, "1", ip_clean]
            else:  # IPv4
                param = "-n" if system == "windows" else "-c"
                cmd = [_system_exe("ping"), param, "1", ip_clean]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=8,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            )
            output = result.stdout.strip()

            for line in output.splitlines():
                line = line.strip()
                if line.startswith("Reply from") or "TTL=" in line or "time=" in line:
                    return line
                if "Request timed out" in line:
                    return "Request timed out"

            return "No response"

        except Exception as e:
            return f"Ping failed: {e}"

    def get_mac_from_arp(self, ip):
        """Get MAC address for IPv4 only."""
        global _gateway_mac_cache
        global run_all_clicked
        global single_check

        if not ip or ":" in str(ip):
            return None  # IPv6 → no ARP

        ip_key = str(ip).strip()

        if (
            ip_key in _gateway_mac_cache
            and not run_all_clicked
            and not single_check
        ):
            cached = _gateway_mac_cache[ip_key]
            return None if cached is _NOT_FOUND else cached

        try:
            output = _run_check_output(["arp", "-a"], shell=False)

            for line in output.splitlines():
                parts = line.split()
                if parts and parts[0] == ip_key:

                    mac_match = re.search(
                        r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
                        line
                    )

                    if mac_match:
                        # Keep Windows' original hyphen format
                        _gateway_mac_cache[ip_key] = mac_match.group(0).upper()
                        return _gateway_mac_cache[ip_key]

        except Exception:
            pass

        print(f"Gateway IP: {ip_key}")
        print("Gateway MAC: None")
        
        _gateway_mac_cache[ip_key] = _NOT_FOUND
        return None

    def detect_management_ports(self, ip):
        """
        Detect accessible TCP management ports on the gateway.

        Port 80 is classified as:
            HTTP Redirected - redirects requests to HTTPS.
            HTTP Exposed    - does not redirect to HTTPS.

        Returns:
            Detected management ports
            No common management ports detected
            Unable to scan
        """
        global _management_ports_cache
        global run_all_clicked
        global single_check

        ip_key = str(ip or "").strip()
        ip_base = ip_key.split("%", 1)[0]
        if not ip_key or not is_valid_ip(ip_base):
            return "Unable to scan"

        # Return cached result
        if (
            ip_key in _management_ports_cache
            and not run_all_clicked
            and not single_check
        ):
            return _management_ports_cache[ip_key]

        # Common gateway management services
        management_ports = {
            22: "SSH",
            23: "Telnet Exposed",
            80: "HTTP Exposed",
            443: "HTTPS",
            2222: "SSH (Alternative)",
            4443: "HTTPS (Alternative)",
            7547: "TR-069",
            8080: "HTTP Exposed",
            8291: "MikroTik Winbox",
            8443: "HTTPS (Alternative)",
            8728: "MikroTik API Exposed",
            8729: "MikroTik API-SSL",
            9443: "HTTPS Management",
            10000: "Webmin",
            10443: "HTTPS Management"
        }

        def check_port(port):
            try:
                with socket.create_connection((ip_key, port), timeout=0.7):
                    return port
            except (socket.timeout, ConnectionRefusedError, OSError):
                return None

        def check_http_redirect(target_ip):
            """Check whether HTTP redirects to HTTPS."""
            try:
                clean_target = str(target_ip or "").strip().split("%", 1)[0]
                if not is_valid_ip(clean_target):
                    return False
                with requests.Session() as session:
                    session.trust_env = False
                    host_fmt = f"[{clean_target}]" if ":" in clean_target else clean_target

                    response = session.get(
                        f"http://{host_fmt}/",
                        timeout=(0.7, 1.5),
                        allow_redirects=False,
                        stream=True
                    )

                    location = response.headers.get("Location", "")
                    response.close()

                    if (
                        response.status_code in (301, 302, 303, 307, 308)
                        and location.lower().startswith("https://")
                    ):
                        return True

            except requests.RequestException:
                pass

            return False

        try:
            # Concurrent TCP connection checks
            with ThreadPoolExecutor(max_workers=10) as executor:
                results = executor.map(
                    check_port,
                    management_ports.keys()
                )

                open_ports = [
                    port for port in results
                    if port is not None
                ]

            if not open_ports:
                _management_ports_cache[ip_key] = "No common management ports detected"
                return _management_ports_cache[ip_key]

            # Sort ports numerically
            open_ports.sort()

            detected = []

            for port in open_ports:
                service = management_ports[port]

                # Check whether HTTP redirects to HTTPS
                if port == 80:
                    if check_http_redirect(ip_key):
                        service = "HTTP Redirected"

                detected.append(f"{service} ({port})")

            _management_ports_cache[ip_key] = ", ".join(detected)
            return _management_ports_cache[ip_key]

        except Exception as e:
            print(f"Management port detection error: {e}")
            _management_ports_cache[ip_key] = "Unable to scan"
            return _management_ports_cache[ip_key]

    def get_network_cidr(self):
        """Get the active network interface's IPv4 CIDR."""

        try:
            gateways = self.get_default_gateway()
            if not gateways:
                return "Unavailable"

            gateway_ip = gateways.get("IPv4")
            if not gateway_ip:
                return "IPv6 Only / Unavailable"

            for _, addrs in psutil.net_if_addrs().items():

                for addr in addrs:

                    if addr.family != socket.AF_INET:
                        continue

                    if not addr.address or not addr.netmask:
                        continue

                    try:
                        interface_ip = ipaddress.ip_address(addr.address)

                        if interface_ip.is_loopback or interface_ip.is_link_local:
                            continue

                        network = ipaddress.IPv4Network(
                            f"{addr.address}/{addr.netmask}",
                            strict=False
                        )

                        if ipaddress.ip_address(gateway_ip) in network:
                            return str(network)

                    except ValueError:
                        continue

            return "Unavailable"

        except Exception as e:
            print(f"Network CIDR error: {e}")
            return "Unable to determine"

    def get_interface_mtu(self):
        """Get MTU of the interface associated with the default gateway."""

        try:
            gateways = self.get_default_gateway()
            if not gateways:
                return "Unavailable"

            gateway_ip = gateways.get("IPv4")

            if not gateway_ip:
                return "IPv6 Only / Unavailable"

            command = (
                "Get-NetRoute -DestinationPrefix '0.0.0.0/0' "
                "| Where-Object {$_.NextHop -eq '" + gateway_ip + "'} "
                "| Get-NetIPInterface "
                "| Select-Object -First 1 -ExpandProperty NlMtu"
            )

            output = subprocess.check_output(
                [_system_exe("powershell.exe"), "-NoProfile", "-Command", command],
                text=True,
                stderr=subprocess.DEVNULL,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
                timeout=5
            ).strip()

            if output.isdigit():
                return f"{output} bytes"

            return "Unavailable"

        except Exception as e:
            print(f"MTU detection error: {e}")
            return "Unable to determine"

    def get_proxy_configuration(self):
        """Detect Windows user and WinHTTP proxy configuration."""

        try:
            settings_path = (
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            )

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                settings_path
            ) as key:

                def read_value(name, default=None):
                    try:
                        return winreg.QueryValueEx(key, name)[0]
                    except OSError:
                        return default

                proxy_enabled = read_value("ProxyEnable", 0)
                proxy_server = read_value("ProxyServer")
                auto_config_url = read_value("AutoConfigURL")
                auto_detect = read_value("AutoDetect", 0)

            configurations = []

            if proxy_enabled and proxy_server:
                configurations.append(
                    f"Manual Proxy: {proxy_server}"
                )

            if auto_config_url:
                configurations.append(
                    f"PAC: {auto_config_url}"
                )

            if auto_detect:
                configurations.append("Automatic Proxy Detection: Enabled")

            # Check WinHTTP configuration separately
            try:
                winhttp = subprocess.check_output(
                    [_system_exe("netsh"), "winhttp", "show", "proxy"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                    timeout=5
                )

                if "Direct access" in winhttp:
                    winhttp_result = "Direct Access"
                else:
                    proxy_match = re.search(
                        r"Proxy Server\(s\)\s*:\s*(.+)",
                        winhttp,
                        re.IGNORECASE
                    )

                    if proxy_match:
                        winhttp_result = proxy_match.group(1).strip()
                    else:
                        winhttp_result = "Configured / Unknown"

                configurations.append(
                    f"WinHTTP: {winhttp_result}"
                )

            except Exception:
                configurations.append("WinHTTP: Unable to determine")

            if not configurations:
                return "No Proxy Detected"

            return "\n".join(configurations)

        except Exception as e:
            print(f"Proxy detection error: {e}")
            return "Unable to determine"

    def classify_gateway_device(self, vendor, fingerprint_text=""):
        """
        Identify gateway device type.

        Supported types:
            Firewall
            Router
            Security Gateway
            Switch
            Wireless Access Point
            Wireless Controller
            Modem
            ONT
            VPN Gateway
            SD-WAN Gateway
            Load Balancer
            Proxy Gateway
            Cellular Gateway
            Other Type
            Unknown

        Uses product fingerprints first, then manufacturer-based
        fallback classification.
        """

        if not vendor or vendor == "Unknown":
            return "Unknown"

        vendor_lower = vendor.lower()
        fingerprint = (fingerprint_text or "").lower()

        # 1. PRODUCT FINGERPRINT IDENTIFICATION

        # Fortinet
        if any(x in fingerprint for x in (
            "fortigate",
            "fortios"
        )):
            return "Firewall"

        # Cisco
        if any(x in fingerprint for x in (
            "cisco adaptive security appliance",
            "cisco asa",
            "firepower"
        )):
            return "Firewall"

        if any(x in fingerprint for x in (
            "cisco ios",
            "integrated services router"
        )):
            return "Router"

        # Palo Alto
        if any(x in fingerprint for x in (
            "pan-os",
            "palo alto networks"
        )):
            return "Firewall"

        # Check Point
        if any(x in fingerprint for x in (
            "gaia portal",
            "check point"
        )):
            return "Firewall"

        # SonicWall
        if "sonicwall" in fingerprint:
            return "Firewall"

        # WatchGuard
        if any(x in fingerprint for x in (
            "fireware",
            "watchguard"
        )):
            return "Firewall"

        # MikroTik
        if any(x in fingerprint for x in (
            "mikrotik",
            "routeros"
        )):
            return "Router"

        # Ubiquiti
        if any(x in fingerprint for x in (
            "unifi security gateway",
            "unifi dream machine",
            "edgeos"
        )):
            return "Security Gateway"

        # 2. MANUFACTURER-BASED CLASSIFICATION

        # Firewall manufacturers
        firewall_vendors = (
            "fortinet",
            "palo alto",
            "check point",
            "sonicwall",
            "watchguard",
            "sophos",
            "barracuda"
        )

        if any(x in vendor_lower for x in firewall_vendors):
            return "Firewall"

        # Router manufacturers
        router_vendors = (
            "mikrotik",
            "draytek",
            "asus",
            "avm"
        )

        if any(x in vendor_lower for x in router_vendors):
            return "Router"

        # 3. UNKNOWN MANUFACTURER CATEGORY

        return "Other Type"

    def lookup_vendor(self, mac, device_ip=None, fingerprint_text=""):
        """
        Lookup vendor from MAC address.

        1. Check for locally administered / virtual MACs.
        2. Lookup OUI in local oui.csv.
        3. Use TTL heuristic only when vendor is unknown.
        4. Classify gateway device type using fingerprints.

        Device classification:
            Vendor (Firewall)
            Vendor (Router)
            Vendor (Other Type)

        Cache stores raw vendor information.
        """

        global _mac_vendor_cache
        global run_all_clicked
        global single_check

        if not mac:
            print("Vendor lookup: MAC is None")
            return "Unknown"

        # Keep MAC in Windows format
        mac_key = mac.strip().upper()

        vendor = "Unknown"

        # Check cached vendor
        if (
            mac_key in _mac_vendor_cache
            and not run_all_clicked
            and not single_check
        ):
            vendor = _mac_vendor_cache[mac_key]

        else:

            # Check for locally administered MAC
            try:
                first_byte = int(
                    mac_key.split("-")[0].split(":")[0],
                    16
                )

                if first_byte & 0b00000010:
                    vendor = "Virtual/Software MAC"

            except Exception:
                pass

            # OUI lookup
            if vendor == "Unknown":

                # Windows:
                # 90-6C-AC-A9-6E-ED
                #
                # OUI:
                # 90-6C-AC
                oui = mac_key[:8]

                oui_database = load_oui_database()

                vendor = oui_database.get(oui, "Unknown")

            # TTL-based fallback
            if vendor == "Unknown" and device_ip:

                try:
                    reply = self.ping_device(device_ip)

                    ttl_match = re.search(
                        r"TTL=(\d+)",
                        reply,
                        re.IGNORECASE
                    )

                    if ttl_match:

                        ttl = int(ttl_match.group(1))

                        if ttl <= 64:
                            vendor = "Likely Linux/Unix device"

                        elif ttl <= 128:
                            vendor = "Likely Windows device"

                        elif ttl <= 255:
                            vendor = "Likely network appliance / router"

                except Exception as e:
                    print(f"TTL lookup error: {e}")

            # Cache raw vendor
            _mac_vendor_cache[mac_key] = vendor

        # Skip classification for special results
        if vendor in (
            "Unknown",
            "Virtual/Software MAC",
            "Likely Linux/Unix device",
            "Likely Windows device",
            "Likely network appliance / router"
        ):
            return vendor

        # Gateway device type classification
        device_type = self.classify_gateway_device(
            vendor,
            fingerprint_text
        )

        return f"{vendor} ({device_type})"

    def check_http_access(self, ip):
        """Check HTTP/HTTPS for IPv4 or IPv6 (validating IP literal before URL construction)."""
        ip_clean = str(ip or "").strip().split("%", 1)[0]
        if not is_valid_ip(ip_clean):
            return "No web interface detected"
        with requests.Session() as session:
            session.trust_env = False
            for scheme in ["http", "https"]:
                try:
                    if ":" in ip_clean:  # IPv6
                        url = f"{scheme}://[{ip_clean}]"
                    else:
                        url = f"{scheme}://{ip_clean}"

                    with session.get(
                        url,
                        timeout=3,
                        verify=True,
                        allow_redirects=False,
                        stream=True,
                    ) as r:
                        if r.status_code < 500:
                            return f"{scheme.upper()} Responding ({r.status_code})"
                except requests.exceptions.SSLError:
                    if scheme == "https":
                        return "HTTPS Responding (Self-Signed/Untrusted Cert)"
                except Exception:
                    continue
        return "No web interface detected"

    def detect_nat(self):
        """
        Detect NAT by comparing local and external IPs.
        Fully independent: retrieves local and external IPs itself.

        Returns:
            str: NAT detection result.
        """
        global _nat_cache
        global run_all_clicked
        global single_check

        if _nat_cache is not None and not run_all_clicked and not single_check:
            return _nat_cache

        try:
            # --- Get local IPs via ipconfig ---
            output = _run_check_output(["ipconfig"], shell=False)
            local_ips = []
            for line in output.splitlines():
                line = line.strip()
                if "IPv4 Address" in line:
                    ip = line.split(":")[-1].split("(")[0].strip()
                    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                        local_ips.append(ip)

            # --- Get external IP ---
            external_ip = self.get_external_ip()

            # --- NAT Detection ---
            if not local_ips or external_ip == "Unavailable":
                _nat_cache = "Unable to determine"
                return _nat_cache

            if external_ip in local_ips:
                _nat_cache = "Not Detected"
            else:
                _nat_cache = "Detected"
            return _nat_cache

        except Exception:
            _nat_cache = "Error during detection"
            return _nat_cache

    def get_external_ip(self):
        """Discover external/public IP via Secuditor Worker (/net-info) with api.ipify.org fallback."""
        try:
            candidate = NetStatus.get_public_ip(timeout=5)
            return candidate if is_valid_ip(candidate) else "Unavailable"
        except Exception:
            return "Unavailable"

    @staticmethod
    def _format_illustration(result):
        """Build a compact Option 1 end-to-end gateway flow diagram."""
        def _short(text, max_len):
            s = str(text or "Unknown").strip() or "Unknown"
            return s if len(s) <= max_len else s[: max(1, max_len - 3)].rstrip() + "..."

        gw_ip = str(result.get("IP") or "").strip()
        lines = ["Diagram:"]

        if not gw_ip or gw_ip in ("Not Found", "Unavailable", "Unknown"):
            lines.append("  [ This Host ] --- X ( No Default Gateway ) ---> [ Internet ]")
            lines.append("                └─ Local network gateway not detected")
            return "\n".join(lines)

        gw_label = _short(gw_ip, 22)
        pub_raw = str(result.get("Public IP") or "").strip()
        pub_label = (
            _short(pub_raw, 22)
            if pub_raw and pub_raw not in ("Unavailable", "Unknown")
            else "Internet"
        )
        vendor = _short(result.get("Vendor") or "Unknown", 32)
        cidr = _short(result.get("Network CIDR") or "Unknown", 22)

        nat_raw = str(result.get("NAT") or "Unknown").strip()
        nat_arrow = (
            "NAT" if nat_raw == "Detected"
            else ("Direct" if nat_raw == "Not Detected" else "Edge")
        )

        vpn_raw = str(result.get("VPN") or "Not Detected").strip()
        vpn_active = bool(vpn_raw) and vpn_raw not in ("Not Detected", "Unknown", "None")
        vpn_short = "Active" if vpn_active else "Off"

        mgmt_raw = str(result.get("Management Ports") or "Unknown").strip()
        mgmt_exposed = "exposed" in mgmt_raw.lower()
        mgmt_short = (
            "Closed"
            if "no common management ports" in mgmt_raw.lower()
            else _short(mgmt_raw, 48)
        )

        gui_raw = str(result.get("GUI") or "Unknown").strip()
        gui_short = (
            "Closed"
            if "no web interface" in gui_raw.lower()
            else _short(gui_raw, 34)
        )

        if mgmt_exposed:
            prefix = "  [ This Host ] --! ( Exposed Mgmt ) !--> "
            pad = " " * len(prefix)
            lines.append(f"{prefix}[ {gw_label} ] ---( {nat_arrow} )---> [ {pub_label} ]")
            lines.append(f"{pad}├─ Vendor: {vendor} | CIDR: {cidr}")
            lines.append(f"{pad}├─ Alert: {mgmt_short}")
            lines.append(f"{pad}└─ GUI: {gui_short} | VPN: {vpn_short}")
        elif vpn_active:
            prefix = "  [ This Host ] ===( VPN Tunnel )===> "
            pad = " " * len(prefix)
            lines.append(f"{prefix}[ {gw_label} ] ===( {nat_arrow} )===> [ {pub_label} ]")
            lines.append(f"{pad}├─ Vendor: {vendor} | CIDR: {cidr}")
            lines.append(f"{pad}├─ Mgmt Ports: {mgmt_short}")
            lines.append(f"{pad}└─ GUI: {gui_short}")
        else:
            prefix = "  [ This Host ] ===( LAN )===> "
            pad = " " * len(prefix)
            lines.append(f"{prefix}[ {gw_label} ] ===( {nat_arrow} )===> [ {pub_label} ]")
            lines.append(f"{pad}├─ Vendor: {vendor} | CIDR: {cidr}")
            lines.append(f"{pad}├─ Mgmt Ports: {mgmt_short}")
            lines.append(f"{pad}└─ GUI: {gui_short} | VPN: {vpn_short}")

        return "\n".join(lines)

    def detect_gateway_device(self):
        """Main detection routine — returns a formatted multi-line string with gateway info."""
        result = {
            "Vendor": "Unknown",
            "MAC": "Unknown",
            "IP": "Unavailable",
            "PING": "Unknown",
            "Network CIDR": "Unknown",
            "MTU": "Unknown",
            "GUI": "Unknown",
            "Proxy Configuration": "Unknown",
            "Management Ports": "Unknown",
            "NAT": "Unknown",
            "VPN": "Unknown",
            "Public IP": "Unavailable"
        }

        gateways = self.get_default_gateway()
        if not gateways:
            result["IP"] = "Not Found"
        else:
            gw_ip = gateways.get("IPv4") or gateways.get("IPv6")

            # Gather gateway info
            result["IP"] = gw_ip
            result["Public IP"] = self.get_external_ip()
            result["PING"] = self.ping_device(gw_ip)

            mac = self.get_mac_from_arp(gw_ip)
            result["MAC"] = mac if mac else "Unknown"
            result["Vendor"] = self.lookup_vendor(mac, device_ip=gw_ip)
            result["NAT"] = self.detect_nat()
            result["Management Ports"] = self.detect_management_ports(gw_ip)
            result["Network CIDR"] = self.get_network_cidr()
            result["MTU"] = self.get_interface_mtu()
            result["GUI"] = self.check_http_access(gw_ip)
            result["Proxy Configuration"] = self.get_proxy_configuration()
            
            # --- VPN Client check ---
            result["VPN"] = NetStatus().get_vpn_connection(
                keywords=("vpn", "ppp", "tap", "tun"),
                not_found_label="Not Detected",
            )

        output = [""]  # optional blank line at top
        keys = list(result.keys())

        for key in keys:
            value = result[key]

            # Treat dict values and single values uniformly
            if isinstance(value, dict):
                items = value.items()
            else:
                items = [(key, value)]

            sub_keys = list(items)
            for j, (sub_key, sub_value) in enumerate(sub_keys):
                output.append(f"{sub_key}: {sub_value}")
                if j != len(sub_keys) - 1:
                    output.append("–" * 50)

            # Optional separator between sections
            output.append("–" * 50)

        output.append(self._format_illustration(result))
        return "\n".join(output)

# ===== System Settings =====
class SystemSettings:

    # --- Get Windows Edition ---
    def _get_windows_edition(self):
        info = get_local_windows_info()
        if not info:
            return "Unknown"

        product = info["ProductName"]
        if "server" in product.casefold():
            return product

        os_name = get_windows_os_name(product, info["Build"])
        edition_name = get_windows_edition(info["EditionID"])
        return f"{os_name} {edition_name}"

    def _get_firmware_type(self):
        try:
            class FIRMWARE_TYPE(ctypes.c_int):
                pass

            firmware_type = FIRMWARE_TYPE()

            get_firmware_type = ctypes.windll.kernel32.GetFirmwareType
            get_firmware_type.argtypes = [ctypes.POINTER(FIRMWARE_TYPE)]
            get_firmware_type.restype = ctypes.c_bool

            if get_firmware_type(ctypes.byref(firmware_type)):
                return {
                    1: "BIOS",
                    2: "UEFI",
                }.get(firmware_type.value, "Unknown")

            return "Unknown"

        except (AttributeError, OSError):
            return "Unknown"

    _SMBIOS_MEMORY_TYPES = {
        20: "DDR",
        21: "DDR2",
        22: "DDR2 FB-DIMM",
        24: "DDR3",
        26: "DDR4",
        27: "LPDDR",
        28: "LPDDR2",
        29: "LPDDR3",
        30: "LPDDR4",
        34: "DDR5",
        35: "LPDDR5",
        36: "LPDDR5X",
    }

    _VIRTUAL_GPU_MARKERS = (
        "microsoft basic display",
        "microsoft remote display",
        "citrix indirect",
        "parsec virtual",
        "idd sample",
        "luminoncore",
    )

    def _get_bios_info(self):
        return _get_cim_value("Win32_BIOS", "SMBIOSBIOSVersion")

    @classmethod
    def _parse_hardware_cim_payload(cls, payload):
        """Parse BIOS, physical memory (speed/type), and GPU (manufacturer/model) from CIM payload."""
        if not isinstance(payload, dict):
            payload = {}

        bios_raw = payload.get("bios")
        bios_version = str(bios_raw).strip() if bios_raw else "Unknown"

        def _as_dict_list(val):
            if isinstance(val, dict):
                return [val]
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
            return []

        # --- Memory Speed & Type ---
        speeds = []
        mem_types = []
        for dimm in _as_dict_list(payload.get("memory")):
            speed_val = None
            for skey in ("ConfiguredClockSpeed", "Speed"):
                raw_s = dimm.get(skey)
                try:
                    iv = int(raw_s)
                    if iv > 0:
                        speed_val = iv
                        break
                except (TypeError, ValueError):
                    continue
            if speed_val is not None:
                s_label = f"{speed_val} MHz"
                if s_label not in speeds:
                    speeds.append(s_label)

            m_label = None
            for tkey in ("SMBIOSMemoryType", "MemoryType"):
                raw_t = dimm.get(tkey)
                try:
                    tv = int(raw_t)
                    if tv in cls._SMBIOS_MEMORY_TYPES:
                        m_label = cls._SMBIOS_MEMORY_TYPES[tv]
                        break
                except (TypeError, ValueError):
                    continue
            if m_label and m_label not in mem_types:
                mem_types.append(m_label)

        # --- GPU Manufacturer & Model ---
        raw_gpus = _as_dict_list(payload.get("gpus"))
        physical_gpus = []
        for g in raw_gpus:
            g_name = str(g.get("Name") or g.get("VideoProcessor") or "").strip().lower()
            if g_name and not any(m in g_name for m in cls._VIRTUAL_GPU_MARKERS):
                physical_gpus.append(g)
        selected_gpus = physical_gpus if physical_gpus else raw_gpus

        gpu_makers = []
        gpu_models = []
        for g in selected_gpus:
            maker = str(g.get("AdapterCompatibility") or "").strip()
            model = str(g.get("Name") or g.get("VideoProcessor") or "").strip()
            if maker and maker not in gpu_makers:
                gpu_makers.append(maker)
            if model and model not in gpu_models:
                gpu_models.append(model)

        return {
            "bios": bios_version or "Unknown",
            "memory_speed": ", ".join(speeds) if speeds else "Unknown",
            "memory_type": ", ".join(mem_types) if mem_types else "Unknown",
            "gpu_manufacturer": ", ".join(gpu_makers) if gpu_makers else "Unknown",
            "gpu_model": ", ".join(gpu_models) if gpu_models else "Unknown",
        }

    def _get_hardware_cim_info(self):
        """Query BIOS, PhysicalMemory, and VideoController in a single non-admin CIM call."""
        ps_cmd = (
            "@{ "
            "bios = (Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue "
            "| Select-Object -First 1 -ExpandProperty SMBIOSBIOSVersion); "
            "memory = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue "
            "| Select-Object ConfiguredClockSpeed,Speed,SMBIOSMemoryType,MemoryType); "
            "gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue "
            "| Select-Object AdapterCompatibility,Name,VideoProcessor) "
            "} | ConvertTo-Json -Compress -Depth 3"
        )
        try:
            result = subprocess.run(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_cmd,
                ],
                capture_output=True,
                text=True,
                timeout=6,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            )
            if result.returncode == 0 and result.stdout.strip():
                return self._parse_hardware_cim_payload(json.loads(result.stdout))
        except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
            pass

        return self._parse_hardware_cim_payload({"bios": self._get_bios_info()})

    # --- Collect basic OS and Resources info using platform module ---
    def get_system_settings(self):
        os_name = platform.system()
        os_release = platform.release()
        windows_edition = self._get_windows_edition()

        unified_os = (
            windows_edition
            if os_name == "Windows" and windows_edition != "Unknown"
            else f"{os_name}{os_release}"
        )

        firmware_type = self._get_firmware_type()
        hw_info = self._get_hardware_cim_info()
        bios_version = hw_info["bios"]

        firmware_version = (
            f"{firmware_type} {bios_version.split(' - ')[-1]}"
            if firmware_type != "Unknown" and bios_version != "Unknown"
            else bios_version
        )

        # --- Gather resources info ---
        memory = psutil.virtual_memory()
        cpu_freq = psutil.cpu_freq()

        machine_arch = (platform.machine() or "").strip().upper()
        resources = {
            "Machine": platform.machine(),
            "Processor": platform.processor() or "Unknown",
            "Architecture": (
                "ARM64"
                if machine_arch in ("ARM64", "AARCH64")
                else ("x64" if platform.architecture()[0] == "64bit" else "x86")
            ),
            "CPU Cores": psutil.cpu_count(logical=False),
            "Threads": psutil.cpu_count(logical=True),
            "CPU Frequency (MHz)": (
                round(cpu_freq.current) if cpu_freq else "Unknown"
            ),
            "RAM (GB)": round(memory.total / (1024**3), 2),
            "Memory Speed": hw_info["memory_speed"],
            "Memory Type": hw_info["memory_type"],
            "GPU Manufacturer": hw_info["gpu_manufacturer"],
            "GPU Model": hw_info["gpu_model"],
        }

        # --- Gather disks info safely ---
        disks = {}

        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)

                disks[part.device] = {
                    "Mountpoint": part.mountpoint,
                    "File System": part.fstype,
                    "Total (GB)": round(usage.total / (1024**3), 2),
                    "Used (GB)": round(usage.used / (1024**3), 2),
                    "Free (GB)": round(usage.free / (1024**3), 2),
                    "Usage %": usage.percent,
                }

            except (PermissionError, FileNotFoundError, OSError):
                # Skip drives that are not ready or accessible
                continue

        return {
            "Hostname": socket.gethostname(),
            "OS": unified_os,
            "Firmware": firmware_version,
            "Resources": resources,
            "Disks": disks,
        }

    def format_system_settings(self, settings):
        output = [""]  # Upperline added
        keys = list(settings.keys())

        for i, key in enumerate(keys):
            value = settings[key]

            if isinstance(value, dict):
                # Add section header (special handling for Resources and Disks)
                if key == "Resources":
                    # Standard Resources section
                    output.append("–" * 50)
                    output.append(f"{key}:")
                    output.append("")
                elif key == "Disks":
                    # Always add a separator before Disks (even if after Resources)
                    output.append("–" * 50)
                    output.append(f"{key}:")
                    output.append("")
                else:
                    output.append(f"{key}:")

                sub_keys = list(value.keys())
                for j, (sub_key, sub_value) in enumerate(value.items()):
                    if isinstance(sub_value, dict):
                        output.append(f"{sub_key}:")
                        for k, v in sub_value.items():
                            output.append(f"  {k}: {v}")
                        # Separator between disks (except last)
                        if key == "Disks" and j != len(sub_keys) - 1:
                            output.append("–" * 50)
                    else:
                        output.append(f"{sub_key}: {sub_value}")

                # Section separator for non-Disk/Resource sections (except last)
                if key not in ("Disks", "Resources") and i != len(keys) - 1:
                    output.append("–" * 50)

            else:
                output.append(f"{key}: {value}")
                # Add separator if not last and next isn’t Resources/Disks
                if i != len(keys) - 1 and keys[i + 1] not in ("Resources", "Disks"):
                    output.append("–" * 50)

        return "\n".join(output)

    def get_formatted_system_settings(self):
        """Call get_system_settings and return formatted string"""
        settings = self.get_system_settings()
        return self.format_system_settings(settings)

# ===== Installed Apps =====
class InstalledApps:

    # --- Get installed applications from the Windows registry ---
    def get_installed_apps(self):
        """Get installed applications (32-bit + 64-bit), sorted A–Z."""

        apps = set()

        targets = [
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                winreg.KEY_READ | winreg.KEY_WOW64_32KEY
            ),
            (
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                winreg.KEY_READ
            )
        ]

        for root, subkey, access in targets:
            try:
                with winreg.OpenKey(root, subkey, 0, access) as hkey:
                    subkey_count = winreg.QueryInfoKey(hkey)[0]

                    for i in range(subkey_count):
                        try:
                            skey_name = winreg.EnumKey(hkey, i)

                            with winreg.OpenKey(hkey, skey_name) as skey:
                                try:
                                    app_name, _ = winreg.QueryValueEx(
                                        skey, "DisplayName"
                                    )

                                    if isinstance(app_name, str):
                                        app_name = app_name.strip()

                                        if app_name:
                                            apps.add(app_name)

                                except (FileNotFoundError, OSError):
                                    continue

                        except (FileNotFoundError, OSError):
                            continue

            except OSError:
                continue

        apps = sorted(apps, key=str.casefold)

        # --- Formatting WITH spacing ---
        output = [""]

        if apps:
            for app in apps:
                output.append(f"- {app}")
        else:
            output.append("No applications found.")

        return "\n".join(output)

# ===== Security Settings =====
class SecuritySettings:

    # --- Get the basic security settings ---
    # --- BitLocker check ---
    def check_bitlocker(self):
        """Return 'Enabled' if any volume is protected, 'Disabled' if off, or 'Unknown'."""
        try:
            output = subprocess.check_output(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-BitLockerVolume -ErrorAction Stop | Select-Object -ExpandProperty ProtectionStatus",
                ],
                shell=False, text=True, errors="ignore",
                timeout=10,
                stderr=subprocess.DEVNULL,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip().splitlines()
            statuses = {line.strip().lower() for line in output if line.strip()}
            if statuses & {"1", "on"}:
                return "Enabled"
            if statuses & {"0", "off"}:
                return "Disabled"
        except Exception:
            pass

        # Read-only CLI fallback (works on Windows Server & Server Core when BitLocker feature is installed)
        bde_exe = _system_exe("manage-bde.exe")
        bde_installed = os.path.isfile(bde_exe)
        try:
            if bde_installed:
                bde_out = subprocess.check_output(
                    [bde_exe, "-status"],
                    shell=False, text=True, errors="ignore",
                    timeout=10,
                    stderr=subprocess.DEVNULL,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                )
                saw_off = False
                for line in bde_out.splitlines():
                    low = line.strip().lower()
                    if "protection status:" in low:
                        val = low.split(":", 1)[1].strip()
                        if re.search(r"\bon\b", val):
                            return "Enabled"
                        if re.search(r"\boff\b", val):
                            saw_off = True
                if saw_off:
                    return "Disabled"
        except Exception:
            pass

        # On Windows Server, BitLocker is an optional Server Feature; if neither PowerShell nor manage-bde is present, report N/A consistently across Desktop Experience & Server Core.
        if is_windows_server() and not bde_installed:
            return "N/A (Feature Not Installed)"

        # Fallback without requiring admin privileges via Shell.Application (desktop editions only; skip on Server Core)
        if not is_server_core():
            try:
                ps_shell = (
                    "$s = New-Object -ComObject Shell.Application; "
                    "Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { "
                    "$p = ($_.DeviceID + '\\'); "
                    "$s.NameSpace($p).Self.ExtendedProperty('System.Volume.BitLockerProtection') }"
                )
                output = subprocess.check_output(
                    [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Sta", "-Command", ps_shell],
                    text=True, errors="ignore",
                    timeout=10,
                    stderr=subprocess.DEVNULL,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                ).strip().splitlines()
                vals = set()
                for line in output:
                    s = line.strip()
                    if s.isdigit():
                        vals.add(int(s))
                if vals & {1, 3, 6, 7}:
                    return "Enabled"
                if vals & {2, 4, 5, 8}:
                    return "Disabled"
            except Exception:
                pass

        return "Unknown"

    # --- Helper: detect system restore ---
    def check_system_restore(self):
        """
        Check if System Restore is enabled.
        Returns: str ("Enabled", "Disabled", "N/A (Windows Server)", or "Unknown").
        """
        if is_windows_server():
            return "N/A (Windows Server)"

        try:
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
                # 1. Group Policy override takes precedence
                policy_path = r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore"
                try:
                    with winreg.OpenKey(hklm, policy_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as pkey:
                        for val_name in ("DisableSR", "DisableConfig"):
                            try:
                                val, _ = winreg.QueryValueEx(pkey, val_name)
                                if int(val) == 1:
                                    return "Disabled"
                            except (FileNotFoundError, TypeError, ValueError):
                                continue
                except FileNotFoundError:
                    pass

                # 2. Local SystemRestore configuration (client editions only)
                key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
                try:
                    with winreg.OpenKey(hklm, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                        try:
                            disable_sr, _ = winreg.QueryValueEx(key, "DisableSR")
                            return "Disabled" if int(disable_sr) == 1 else "Enabled"
                        except (FileNotFoundError, TypeError, ValueError):
                            pass

                        # Modern Windows 10/11 omits DisableSR and toggles RPSessionInterval (0 = Off, >=1 = On)
                        try:
                            rp_interval, _ = winreg.QueryValueEx(key, "RPSessionInterval")
                            return "Enabled" if int(rp_interval) >= 1 else "Disabled"
                        except (FileNotFoundError, TypeError, ValueError):
                            pass
                except FileNotFoundError:
                    return "N/A"
        except Exception:
            return "Unknown"

        # 3. Fallback: check if the System Restore service (SDRSVC) is explicitly disabled
        sc_out = _run(["sc", "qc", "SDRSVC"]).upper()
        if "DISABLED" in sc_out:
            return "Disabled"

        return "Unknown"

    # --- Helper: detect secure boot ---
    def check_secure_boot(self):
        """
        Secure Boot detection without admin rights.
        Priority:
          1. Registry (user-readable)
          2. WMI CIM fallback
        Returns: Enabled / Disabled / Unsupported / Unknown
        """
        # --- 1) Try registry directly (no PowerShell, works on all modern Windows without admin) ---
        try:
            sb_val = _read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                "UEFISecureBootEnabled",
            )
            if sb_val is not None:
                sb_int = int(sb_val)
                if sb_int == 1:
                    return "Enabled"
                if sb_int == 0:
                    return "Disabled"
        except (OSError, ValueError, TypeError):
            pass

        # --- 2) Fallback: WMI SecureBoot class (usually works, but not always installed) ---
        try:
            wmi_script = (
                "Get-CimInstance -Namespace root\\Microsoft\\Windows\\HardwareManagement "
                "-ClassName MS_SecureBoot -ErrorAction Stop | Select-Object -ExpandProperty SecureBootEnabled"
            )

            wmi_output = subprocess.check_output(
                [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", wmi_script],
                shell=False, text=True, encoding="utf-8", errors="replace",
                timeout=10,
                stderr=subprocess.STDOUT,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip()

            if wmi_output.lower() == "true":
                return "Enabled"
            if wmi_output.lower() == "false":
                return "Disabled"
        except (subprocess.SubprocessError, OSError, UnicodeError):
            pass

        # Neither registry nor WMI worked
        return "Unsupported"

    # --- Helper: detect Host-based Firewall ---
    def firewall_managed_by_safe(self):
        """
        Detects which product (if any) is managing Windows Firewall.
        Fully safe, no WMI, no PowerShell, no console windows.
        Returns a dict: {"managed": True/False, "product_name": str or None}
        """
        result = {"managed": False, "product_name": None}

        # List of common AV/firewall products that can manage Windows Firewall
        known_fw_managers = [
            "AVG Antivirus", "Avast", "Kaspersky", "McAfee",
            "Bitdefender", "Norton", "Trend Micro", "Sophos"
        ]

        # Use psutil to check running processes safely
        for proc in psutil.process_iter(["name"]):
            try:
                pname = proc.info.get("name")
                if pname:
                    for av in known_fw_managers:
                        if av.lower() in pname.lower():
                            result["managed"] = True
                            result["product_name"] = av
                            return result
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return result

    @staticmethod
    def get_windows_firewall_state():
        """Return Windows Firewall aggregate profile status ('On', 'Partially', 'Off', or 'Unknown')."""
        try:
            # Verify the Windows Defender Firewall service (mpssvc) is actually running
            svc_out = _run(["sc", "query", "mpssvc"]).upper()
            if "STOPPED" in svc_out or "STOP_PENDING" in svc_out:
                return "Off"

            profiles = {"Domain": True, "Private": True, "Public": True}
            gpo_reg_path = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
            reg_path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
            profile_keys = {
                "Domain": "DomainProfile",
                "Private": "StandardProfile",
                "Public": "PublicProfile",
            }

            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
                with winreg.OpenKey(hklm, reg_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                    pass

                for name, subkey in profile_keys.items():
                    resolved = None
                    for base_path in (gpo_reg_path, reg_path):
                        try:
                            key_path = f"{base_path}\\{subkey}"
                            with winreg.OpenKey(hklm, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                                enabled, _ = winreg.QueryValueEx(key, "EnableFirewall")
                                resolved = bool(int(enabled))
                                break
                        except (FileNotFoundError, TypeError, ValueError):
                            continue
                    profiles[name] = True if resolved is None else resolved

            if all(profiles.values()):
                return "On"
            if any(profiles.values()):
                return "Partially"
            return "Off"
        except Exception:
            return "Unknown"

    _FW_HIGH_RISK_PUBLIC_PORTS = frozenset({
        21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986,
    })
    _FW_RISKY_LOLBINS = frozenset({
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe",
        "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "nc.exe", "ncat.exe",
    })

    @classmethod
    def _parse_firewall_rule_findings(cls, rule_entries, enabled_profiles):
        """Evaluate raw Windows Firewall registry rule strings for high-confidence inbound exposures."""
        findings = []
        seen = set()

        for val_name, raw_val in rule_entries:
            if not isinstance(raw_val, str) or "|" not in raw_val:
                continue
            fields = {}
            for part in raw_val.split("|"):
                if "=" in part:
                    fk, fv = part.split("=", 1)
                    fields.setdefault(fk, []).append(fv)

            if (fields.get("Action") or [""])[0].strip().lower() != "allow":
                continue
            if (fields.get("Active") or ["true"])[0].strip().lower() != "true":
                continue
            if (fields.get("Dir") or [""])[0].strip().lower() != "in":
                continue

            # Skip IPsec-authenticated rules
            sec = (fields.get("Security") or fields.get("Auth") or [""])[0].strip().lower()
            if sec in ("authenticate", "authenc", "authdynenc", "authnoencap"):
                continue

            # Resolve active profiles for this rule
            raw_profs = fields.get("Profile") or []
            if not raw_profs:
                rule_profs = {"Domain", "Private", "Public"}
            else:
                rule_profs = set()
                for rp in raw_profs:
                    rpl = rp.strip().lower()
                    if rpl == "domain":
                        rule_profs.add("Domain")
                    elif rpl == "private":
                        rule_profs.add("Private")
                    elif rpl == "public":
                        rule_profs.add("Public")
            active_profs = rule_profs & enabled_profiles
            if not active_profs:
                continue

            # Require unrestricted remote address (Any / * / 0.0.0.0/0 / ::/0 / Internet) across RA4/RA6/RA42/RA62
            ra_vals = []
            for ra_key in ("RA4", "RA6", "RA42", "RA62"):
                ra_vals.extend(x.strip() for x in (fields.get(ra_key) or []) if x.strip())
            any_remote = (not ra_vals) or any(
                x.lower() in (
                    "*", "any", "0.0.0.0/0", "0.0.0.0/0.0.0.0",
                    "0.0.0.0-255.255.255.255", "::/0", "internet",
                )
                for x in ra_vals
            )
            if not any_remote:
                continue

            proto = [x.strip() for x in (fields.get("Protocol") or []) if x.strip()]
            lport = []
            for fk, fvals in fields.items():
                if fk == "LPort" or fk.startswith("LPort2_"):
                    lport.extend(x.strip() for x in fvals if x.strip())
            app = (fields.get("App") or [""])[0].strip()
            svc = (fields.get("Svc") or [""])[0].strip()
            pkg = (fields.get("AppPkgId") or [""])[0].strip()

            any_proto = (not proto) or any(x.lower() in ("*", "any") for x in proto)
            any_lport = (not lport) or any(x.lower() in ("*", "any") for x in lport)
            has_app = bool(app) and app.lower() not in ("*", "any")
            has_svc = bool(svc) and svc.lower() not in ("*", "any")
            has_pkg = bool(pkg) and pkg.lower() not in ("*", "any")
            any_app = (not has_app) and (not has_svc) and (not has_pkg)

            rule_name = (fields.get("Name") or [val_name])[0].strip() or val_name
            if rule_name.startswith("@") and val_name and not val_name.startswith("{"):
                rule_name = val_name
            prof_str = ", ".join(p for p in ("Domain", "Private", "Public") if p in active_profs)

            finding = None

            # 1. Inbound Any-Any / Blanket Port Allow (unscoped by App/Svc/AppPkgId)
            if any_app:
                if any_proto and any_lport:
                    finding = ("Any-Any Rule", f"{rule_name} [All Protocols/Ports | {prof_str}]")
                elif any_lport and any(x in ("6", "17") for x in proto):
                    p_lbl = "/".join("TCP" if x == "6" else "UDP" for x in proto if x in ("6", "17"))
                    finding = ("Any-Port Rule", f"{rule_name} [{p_lbl} All Ports | {prof_str}]")
                elif lport:
                    wide_range = None
                    for lp in lport:
                        if "-" in lp:
                            a, b = lp.split("-", 1)
                            if a.isdigit() and b.isdigit() and (int(b) - int(a) >= 1000):
                                wide_range = lp
                                break
                    if wide_range:
                        finding = ("Wide Port Range", f"{rule_name} [Ports {wide_range} | {prof_str}]")

            # 2. LOLBin Inbound Allow from Any Remote IP
            if finding is None and has_app:
                base = app.lower().rsplit("\\", 1)[-1]
                if base in cls._FW_RISKY_LOLBINS:
                    port_desc = ",".join(lport[:4]) if lport else "Any Port"
                    finding = ("LOLBin Inbound", f"{rule_name} [{base} ({port_desc}) | {prof_str}]")

            # 3. High-Risk Admin / DB Ports Exposed on Public Profile to Any Remote IP
            if finding is None and "Public" in active_profs:
                matched_ports = set()
                if any_lport and (any_proto or any(x in ("6", "17") for x in proto)):
                    finding = ("Public Risky Port", f"{rule_name} [All Ports | Public]")
                elif lport:
                    for lp in lport:
                        lp_low = lp.lower()
                        if lp_low == "rpc-epmap":
                            if 135 in cls._FW_HIGH_RISK_PUBLIC_PORTS:
                                matched_ports.add(135)
                        elif lp.isdigit():
                            pnum = int(lp)
                            if pnum in cls._FW_HIGH_RISK_PUBLIC_PORTS:
                                matched_ports.add(pnum)
                        elif "-" in lp:
                            a, b = lp.split("-", 1)
                            if a.isdigit() and b.isdigit():
                                lo, hi = int(a), int(b)
                                for rp in cls._FW_HIGH_RISK_PUBLIC_PORTS:
                                    if lo <= rp <= hi:
                                        matched_ports.add(rp)
                    if matched_ports:
                        ports_str = ",".join(str(p) for p in sorted(matched_ports)[:5])
                        finding = ("Public Risky Port", f"{rule_name} [Port {ports_str} | Public]")

            if finding is not None and finding not in seen:
                seen.add(finding)
                findings.append(finding)

        return findings

    @classmethod
    def get_windows_firewall_weak_rules(cls):
        """
        Read-only registry audit for Windows Firewall inbound exposures:
          1. Enabled profile with DefaultInboundAction = Allow (0)
          2. Unscoped Inbound Any-Any / All-Port / Wide-Range Allow rules
          3. High-risk admin/DB ports allowed inbound on Public profile from Any IP
          4. LOLBin executables allowed inbound from Any IP
        Returns a list of (category, detail) tuples (empty when clean or mpssvc is off).
        """
        try:
            svc_out = _run(["sc", "query", "mpssvc"]).upper()
            if "STOPPED" in svc_out or "STOP_PENDING" in svc_out:
                return []

            gpo_base = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
            loc_base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
            profile_keys = {
                "Domain": "DomainProfile",
                "Private": "StandardProfile",
                "Public": "PublicProfile",
            }

            enabled_profiles = set()
            rule_eval_profiles = set()
            local_merge_profiles = set()
            findings = []

            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
                for prof_name, subkey in profile_keys.items():
                    enabled = None
                    default_in = None
                    block_all_inbound = None
                    allow_local_merge = None
                    for base_path in (gpo_base, loc_base):
                        key_path = f"{base_path}\\{subkey}"
                        try:
                            with winreg.OpenKey(hklm, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                                if enabled is None:
                                    try:
                                        v, _ = winreg.QueryValueEx(key, "EnableFirewall")
                                        enabled = bool(int(v))
                                    except (FileNotFoundError, TypeError, ValueError):
                                        pass
                                if default_in is None:
                                    try:
                                        v, _ = winreg.QueryValueEx(key, "DefaultInboundAction")
                                        default_in = int(v)
                                    except (FileNotFoundError, TypeError, ValueError):
                                        pass
                                if block_all_inbound is None:
                                    try:
                                        v, _ = winreg.QueryValueEx(key, "DoNotAllowExceptions")
                                        block_all_inbound = bool(int(v))
                                    except (FileNotFoundError, TypeError, ValueError):
                                        pass
                                if base_path == gpo_base and allow_local_merge is None:
                                    try:
                                        v, _ = winreg.QueryValueEx(key, "AllowLocalPolicyMerge")
                                        allow_local_merge = bool(int(v))
                                    except (FileNotFoundError, TypeError, ValueError):
                                        pass
                        except OSError:
                            continue

                    is_on = True if enabled is None else enabled
                    if is_on:
                        enabled_profiles.add(prof_name)
                        if not block_all_inbound:
                            rule_eval_profiles.add(prof_name)
                            if allow_local_merge is not False:
                                local_merge_profiles.add(prof_name)
                            if default_in == 0:
                                findings.append(
                                    ("Default Inbound", f"{prof_name} profile allows all inbound traffic by default")
                                )

                if not enabled_profiles:
                    return []

                if rule_eval_profiles:
                    gpo_entries = []
                    loc_entries = []
                    for rules_path, target_list in (
                        (f"{gpo_base}\\FirewallRules", gpo_entries),
                        (f"{loc_base}\\FirewallRules", loc_entries),
                    ):
                        try:
                            with winreg.OpenKey(hklm, rules_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as rk:
                                idx = 0
                                while True:
                                    try:
                                        vname, vval, _ = winreg.EnumValue(rk, idx)
                                        idx += 1
                                        if isinstance(vval, str):
                                            target_list.append((vname, vval))
                                    except OSError:
                                        break
                        except OSError:
                            continue

                    if gpo_entries:
                        findings.extend(cls._parse_firewall_rule_findings(gpo_entries, rule_eval_profiles))
                    if loc_entries and local_merge_profiles:
                        findings.extend(cls._parse_firewall_rule_findings(loc_entries, local_merge_profiles))
            return findings
        except Exception:
            return []

    @staticmethod
    def _parse_sc2_products(entries):
        """Parse SecurityCenter2 AntiVirusProduct/FirewallProduct items into [(name, active_bool_or_None)]."""
        parsed = []
        if isinstance(entries, dict):
            items = [entries]
        elif isinstance(entries, list):
            items = entries
        else:
            items = []

        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("displayName") or "").strip()
            if not name:
                continue
            try:
                state = int(item.get("productState"))
                active = (state & 0xF000) == 0x1000
            except (TypeError, ValueError):
                active = None
            parsed.append((name, active))
        return parsed

    _SERVER_EDR_SERVICES = (
        ("Microsoft Defender for Endpoint", "Sense"),
        ("CrowdStrike Falcon", "CSFalconService"),
        ("SentinelOne", "SentinelAgent"),
        ("Sophos Endpoint", "Sophos Endpoint Defense Service"),
        ("Sophos Endpoint", "SAVService"),
        ("ESET Endpoint Security", "ekrn"),
        ("Trend Micro", "TMBMServer"),
        ("Carbon Black", "CbDefense"),
        ("Palo Alto Cortex XDR", "cyserver"),
        ("Trellix / McAfee", "mfemms"),
        ("Symantec Endpoint Protection", "SepMasterService"),
        ("Bitdefender Endpoint", "EPProtectedService"),
    )

    @classmethod
    def _detect_server_edr_services(cls):
        """Read-only inspection of common enterprise AV/EDR Windows services (for Server SKUs without SecurityCenter2)."""
        found = {}
        for display_name, svc_name in cls._SERVER_EDR_SERVICES:
            try:
                svc = psutil.win_service_get(svc_name)
                running = str(svc.status() or "").strip().lower() == "running"
                # Prefer Active if multiple services map to the same vendor display name
                if display_name not in found or running:
                    found[display_name] = running
            except Exception:
                continue
        return list(found.items())

    def get_quick_endpoint_status(self):
        """
        Lightweight non-cached endpoint AV and local firewall summary for the welcome view.
        Uses in-process WMI SecurityCenter2 on client SKUs and native service checks on Windows Server.
        """
        av_products = []
        fw_products = []
        on_server = is_windows_server()
        queried_sc2 = on_server  # Skip SecurityCenter2 entirely on Server SKUs (namespace does not exist)

        if not on_server:
            com_initialized = False
            try:
                import gc
                import win32com.client

                try:
                    pythoncom.CoInitialize()
                    com_initialized = True
                except Exception:
                    com_initialized = False

                def _read_sc2_in_com():
                    sc2 = win32com.client.GetObject(r"winmgmts:\\.\root\SecurityCenter2")
                    av_list = [
                        (
                            str(getattr(av, "displayName", "") or "").strip(),
                            getattr(av, "productState", None),
                        )
                        for av in sc2.InstancesOf("AntiVirusProduct")
                    ]
                    fw_list = [
                        (
                            str(getattr(fw, "displayName", "") or "").strip(),
                            getattr(fw, "productState", None),
                        )
                        for fw in sc2.InstancesOf("FirewallProduct")
                    ]
                    return av_list, fw_list

                def _normalize_sc2(rows):
                    out = []
                    for name, raw_state in rows:
                        if not name:
                            continue
                        try:
                            active = (int(raw_state) & 0xF000) == 0x1000
                        except (TypeError, ValueError):
                            active = None
                        out.append((name, active))
                    return out

                raw_av, raw_fw = _read_sc2_in_com()
                av_products = _normalize_sc2(raw_av)
                fw_products = _normalize_sc2(raw_fw)
                queried_sc2 = True
            except Exception as exc:
                # Skip PowerShell fallback if SecurityCenter2 namespace does not exist (e.g. Server editions)
                if "invalid namespace" in str(exc).lower() or "-2147217394" in str(exc):
                    queried_sc2 = True
            finally:
                if com_initialized:
                    try:
                        gc.collect()
                        pythoncom.CoUninitialize()
                    except Exception:
                        pass

        if not queried_sc2:
            ps_query = (
                "$av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' "
                "-ClassName AntiVirusProduct -ErrorAction SilentlyContinue "
                "| Select-Object displayName, productState); "
                "$fw = @(Get-CimInstance -Namespace 'root/SecurityCenter2' "
                "-ClassName FirewallProduct -ErrorAction SilentlyContinue "
                "| Select-Object displayName, productState); "
                "[PSCustomObject]@{ av = $av; fw = $fw } | ConvertTo-Json -Depth 3 -Compress"
            )
            try:
                out = subprocess.check_output(
                    [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_query],
                    shell=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=6,
                    stderr=subprocess.DEVNULL,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                ).strip()
                if out:
                    payload = json.loads(out)
                    if isinstance(payload, dict):
                        av_products = self._parse_sc2_products(payload.get("av"))
                        fw_products = self._parse_sc2_products(payload.get("fw"))
            except Exception:
                pass

        if on_server and not av_products:
            av_products = self._detect_server_edr_services()

        third_party_active = [n for n, act in av_products if act is True and n.lower() != "windows defender"]
        third_party_inactive = [n for n, act in av_products if act is False and n.lower() != "windows defender"]
        defender_states = [act for n, act in av_products if n.lower() == "windows defender"]

        if third_party_active:
            av_line = f"{', '.join(third_party_active)} is: Active"
        elif True in defender_states:
            av_line = "Windows Defender is: Active"
        else:
            # Check Windows Defender service state before concluding Inactive on Server/missing SC2
            win_def_state = None
            try:
                wd_svc = psutil.win_service_get("WinDefend")
                wd_stat = str(wd_svc.status() or "").strip().lower()
                if wd_stat == "running":
                    win_def_state = True
                elif wd_stat == "stopped":
                    win_def_state = False
            except Exception:
                win_def_out = _run(["sc", "query", "WinDefend"]).upper()
                if "RUNNING" in win_def_out:
                    win_def_state = True
                elif "STOPPED" in win_def_out:
                    win_def_state = False

            if on_server and win_def_state is True:
                av_line = "Windows Defender is: Active"
            elif third_party_inactive:
                av_line = f"{third_party_inactive[0]} is: Inactive"
            elif False in defender_states:
                av_line = "Windows Defender is: Inactive"
            elif win_def_state is True:
                av_line = "Windows Defender is: Active"
            elif win_def_state is False:
                av_line = "Windows Defender is: Inactive"
            else:
                av_line = "Antivirus status is: Unknown"

        fw_active_3p = any(
            act is True and n.lower() != "windows firewall"
            for n, act in fw_products
        )
        if fw_active_3p:
            fw_line = "Host-based FW is: Active"
        else:
            wf_state = self.get_windows_firewall_state()
            if wf_state == "On":
                fw_line = "Host-based FW is: Active"
            elif wf_state == "Partially":
                fw_line = "Host-based FW is: Partially Active"
            elif wf_state == "Off":
                fw_line = "Host-based FW is: Inactive"
            else:
                fw_line = "Host-based FW status is: Unknown"

        return {"av_line": av_line, "fw_line": fw_line}

    # --- Main Security Settings ---
    def get_security_settings(self):
        global _security_settings_cache
        global run_all_clicked
        global single_check
        
        if _security_settings_cache is not None and not run_all_clicked and not single_check:
            return _security_settings_cache
        
        result = {
            "Windows Defender": [],
            "Endpoint Protection": [],
            "Host-based Firewall": "Unknown",
            "Auto Screen Lock": "Unknown",
            "Office Macro Policy": "Unknown",
            "Defender ASR Rules": "Unknown",
            "Defender Exclusions": "Unknown",
            "UAC Elevation": "Unknown",
            "Core Isolation": "Unknown",
            "PowerShell Scripts": "Unknown",
            "PowerShell Hardening": "Unknown",
            "Application Control": "Unknown",
            "Anonymous Access": "Unknown",
            "Data Execution Prevention": "Unknown",
            "Encrypted File System": "Unknown",
            "BitLocker Drive Encryption": "Unknown",
            "UEFI Secure Boot": "Unknown",
            "Removable Storage": "Unknown",
            "USB AutoRun": "Unknown",
            "System Restore": "Unknown",
        }

        # --- Windows Defender ---
        mp_data = {}
        try:
            output = subprocess.check_output(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json -Compress",
                ],
                shell=False, text=True, encoding="utf-8", errors="replace",
                timeout=10,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip()
            parsed_mp = json.loads(output) if output else {}
            if isinstance(parsed_mp, dict) and parsed_mp:
                mp_data = parsed_mp
                defender_active = (
                    mp_data.get("AMServiceEnabled") is True
                    and mp_data.get("AntivirusEnabled") is True
                    and mp_data.get("RealTimeProtectionEnabled") is True
                )
                result["Windows Defender"].append(f"Windows Defender ({'Active' if defender_active else 'Inactive'})")
            else:
                result["Windows Defender"].append("Windows Defender (Unknown)")
        except Exception:
            result["Windows Defender"].append("Windows Defender (Unknown)")

        # --- Third-party AV / EDR products ---
        on_server = is_windows_server()
        if on_server:
            # Windows Server does not expose root/SecurityCenter2; inspect enterprise AV/EDR services read-only
            for edr_name, edr_active in self._detect_server_edr_services():
                result["Endpoint Protection"].append(
                    f"{edr_name} ({'Active' if edr_active else 'Inactive'})"
                )
        else:
            try:
                ps_av = (
                    'Get-CimInstance -Namespace "root/SecurityCenter2" '
                    '-ClassName AntiVirusProduct | Select-Object displayName,productState | '
                    'ConvertTo-Json -Compress'
                )
                output = subprocess.check_output(
                    [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_av],
                    shell=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                ).strip()
                if output:
                    data = json.loads(output)
                    if isinstance(data, dict):
                        av_items = [data]
                    elif isinstance(data, list):
                        av_items = data
                    else:
                        av_items = []

                    for item in av_items:
                        if not isinstance(item, dict):
                            continue
                        name = str(item.get("displayName") or "").strip()
                        if not name or name.lower() == "windows defender":
                            continue
                        try:
                            state = int(item.get("productState"))
                        except (TypeError, ValueError):
                            result["Endpoint Protection"].append(f"{name} (Unknown)")
                            continue

                        # SecurityCenter2 scanner-state nibble (0xF000): 0x1000 = enabled/active
                        active = (state & 0xF000) == 0x1000
                        result["Endpoint Protection"].append(
                            f"{name} ({'Active' if active else 'Inactive'})"
                        )
            except Exception:
                pass

        # --- Host-based Firewall (SecurityCenter2 3rd-party aware on client + Windows Firewall fallback) ---
        try:
            active_3p_fw = None
            if not on_server:
                try:
                    ps_fw = (
                        'Get-CimInstance -Namespace "root/SecurityCenter2" '
                        '-ClassName FirewallProduct -ErrorAction SilentlyContinue | '
                        'Select-Object displayName,productState | ConvertTo-Json -Compress'
                    )
                    fw_out = subprocess.check_output(
                        [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_fw],
                        shell=False, text=True, encoding="utf-8", errors="replace",
                        timeout=10,
                        env=_safe_subproc_env(),
                        creationflags=_CREATE_NO_WINDOW,
                        startupinfo=_STARTUPINFO,
                    ).strip()
                    if fw_out:
                        fw_products = self._parse_sc2_products(json.loads(fw_out))
                        for fw_name, fw_act in fw_products:
                            if fw_act is True and fw_name.lower() != "windows firewall":
                                active_3p_fw = fw_name
                                break
                except Exception:
                    active_3p_fw = None

            if active_3p_fw:
                fw_controller = active_3p_fw
                fw_status = "On"
            else:
                fw_info = self.firewall_managed_by_safe()
                fw_controller = fw_info["product_name"] if fw_info["managed"] else "Windows Firewall"
                fw_status = self.get_windows_firewall_state()

            if not active_3p_fw and fw_status in ("On", "Partially"):
                weak_rules = self.get_windows_firewall_weak_rules()
                if weak_rules:
                    result["Host-based Firewall"] = f"{fw_controller} ({fw_status} (Weak Rules))"
                    result["_fw_weak_rules"] = weak_rules
                else:
                    result["Host-based Firewall"] = f"{fw_controller} ({fw_status})"
            elif fw_status != "Unknown":
                result["Host-based Firewall"] = f"{fw_controller} ({fw_status})"
            else:
                result["Host-based Firewall"] = "Unknown"

        except Exception:
            result["Host-based Firewall"] = "Unknown"

        # --- Data Execution Prevention (DEP) ---
        try:
            dep_result = subprocess.run(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_OperatingSystem).DataExecutionPrevention_SupportPolicy"
                ],
                capture_output=True,
                text=True,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
                timeout=10
            )

            dep_policy = dep_result.stdout.strip()

            if dep_policy == "0":
                result["Data Execution Prevention"] = "Disabled"
            elif dep_policy == "1":
                result["Data Execution Prevention"] = "Enabled (Always On)"
            elif dep_policy == "2":
                result["Data Execution Prevention"] = "Enabled (Opt In)"
            elif dep_policy == "3":
                result["Data Execution Prevention"] = "Enabled (Opt Out)"
            else:
                result["Data Execution Prevention"] = "Unknown"

        except Exception:
            result["Data Execution Prevention"] = "Unknown"

        # --- Auto Screen Lock (Windows 10/11) ---
        try:
            inactivity = None
            lock_disabled_by_policy = False
            screen_lock = False
            lock_on_sleep = True  # Modern Windows requires sign-in on wake by default unless disabled

            # 1. Machine policy: InactivityTimeoutSecs & DisableLockWorkstation
            sys_pol_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
            for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    with winreg.OpenKey(root, sys_pol_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                        if root == winreg.HKEY_LOCAL_MACHINE:
                            try:
                                val, _ = winreg.QueryValueEx(key, "InactivityTimeoutSecs")
                                inactivity = int(val)
                            except (FileNotFoundError, TypeError, ValueError):
                                pass

                        try:
                            disable_lock, _ = winreg.QueryValueEx(key, "DisableLockWorkstation")
                            if int(disable_lock) == 1:
                                lock_disabled_by_policy = True
                        except (FileNotFoundError, TypeError, ValueError):
                            pass
                except Exception:
                    pass

            # 2. Console lock on wake (GPO power setting first, then active power scheme overrides)
            console_lock_guid = "0e796bdb-100d-47d6-a2d5-f7d2daa51f51"
            gpo_wake_path = rf"SOFTWARE\Policies\Microsoft\Power\PowerSettings\{console_lock_guid}"
            wake_configured = False
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, gpo_wake_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                ) as key:
                    indices = []
                    for idx_name in ("ACSettingIndex", "DCSettingIndex"):
                        try:
                            val, _ = winreg.QueryValueEx(key, idx_name)
                            indices.append(int(val))
                        except (FileNotFoundError, TypeError, ValueError):
                            pass
                    if indices:
                        lock_on_sleep = all(v != 0 for v in indices)
                        wake_configured = True
            except Exception:
                pass

            if not wake_configured:
                try:
                    schemes_path = r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes"
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, schemes_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as s_key:
                        active_guid, _ = winreg.QueryValueEx(s_key, "ActivePowerScheme")
                    user_wake_path = (
                        rf"{schemes_path}\{active_guid}\fea3413e-7e05-4911-9a71-700331f1c294\{console_lock_guid}"
                    )
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, user_wake_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as w_key:
                        indices = []
                        for idx_name in ("ACSettingIndex", "DCSettingIndex"):
                            try:
                                val, _ = winreg.QueryValueEx(w_key, idx_name)
                                indices.append(int(val))
                            except (FileNotFoundError, TypeError, ValueError):
                                pass
                        if indices:
                            lock_on_sleep = all(v != 0 for v in indices)
                except Exception:
                    pass

            # 3. Secure screen saver lock (GPO Desktop policy overrides user Desktop settings; requires ScreenSaveActive == "1")
            desktop_paths = (
                r"Software\Policies\Microsoft\Windows\Control Panel\Desktop",
                r"Control Panel\Desktop",
            )
            ss_active = None
            ss_secure = None
            ss_timeout = None
            for d_path in desktop_paths:
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, d_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                        if ss_active is None:
                            try:
                                ss_active = str(winreg.QueryValueEx(key, "ScreenSaveActive")[0]).strip()
                            except FileNotFoundError:
                                pass
                        if ss_secure is None:
                            try:
                                ss_secure = str(winreg.QueryValueEx(key, "ScreenSaverIsSecure")[0]).strip()
                            except FileNotFoundError:
                                pass
                        if ss_timeout is None:
                            try:
                                ss_timeout = int(str(winreg.QueryValueEx(key, "ScreenSaveTimeOut")[0]).strip())
                            except (FileNotFoundError, TypeError, ValueError):
                                pass
                except Exception:
                    pass

            screen_lock = (
                ss_active == "1"
                and ss_secure == "1"
                and (ss_timeout is None or ss_timeout > 0)
            )

            # 4. Human-readable verdict (preserving first-word contract for scoring)
            if lock_disabled_by_policy:
                result["Auto Screen Lock"] = "Disabled (Workstation locking disabled by policy)"
            elif inactivity is not None and inactivity > 0:
                timeout_label = f"{round(inactivity / 60)}min" if inactivity >= 60 else f"{inactivity}s"
                result["Auto Screen Lock"] = f"Enforced ({timeout_label} inactivity timeout)"
            elif is_server_core():
                # Headless Server Core has no Explorer desktop shell, screensaver, or sleep lock
                result["Auto Screen Lock"] = "N/A (Server Core)"
            elif inactivity == 0:
                if screen_lock:
                    result["Auto Screen Lock"] = "Default (Secure screen saver lock; inactivity policy 0s)"
                else:
                    result["Auto Screen Lock"] = "Disabled (Inactivity timeout set to 0s)"
            elif lock_on_sleep:
                if screen_lock:
                    result["Auto Screen Lock"] = "Default (Sleep lock + secure screen lock)"
                else:
                    result["Auto Screen Lock"] = "Default (Sleep lock enabled)"
            elif screen_lock:
                result["Auto Screen Lock"] = "Default (Secure screen saver lock)"
            else:
                result["Auto Screen Lock"] = "Disabled (No policy enforced)"

        except Exception:
            result["Auto Screen Lock"] = "Unknown"

        # --- Anonymous Access ---
        try:
            registry_checks = [
                (
                    r"SYSTEM\CurrentControlSet\Control\Lsa",
                    "RestrictAnonymous (Legacy default)",
                    lambda value: value == 0
                ),
                (
                    r"SYSTEM\CurrentControlSet\Control\Lsa",
                    "RestrictAnonymousSAM (Anonymous SAM enumeration – Exposed)",
                    lambda value: value == 0
                ),
                (
                    r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                    "RestrictNullSessAccess (Null-session access – Exposed)",
                    lambda value: value == 0
                )
            ]

            findings = []
            all_restricted = True

            for key_path, setting, is_finding in registry_checks:
                value_name, remark = setting.split(" (", 1)
                remark = remark.rstrip(")")

                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        key_path
                    ) as key:
                        value, _ = winreg.QueryValueEx(key, value_name)

                    value = int(value)

                    if is_finding(value):
                        all_restricted = False
                        findings.append((value_name, value, remark))

                except FileNotFoundError:
                    all_restricted = False

            if all_restricted:
                result["Anonymous Access"] = "Restricted"
            elif findings:
                result["Anonymous Access"] = "\n".join(
                    f"{name} = {value}: {remark}"
                    for name, value, remark in findings
                )
            else:
                result["Anonymous Access"] = "Unknown (Policy Values Missing)"

        except Exception:
            result["Anonymous Access"] = "Unknown"
                
        # --- Defender ASR Rules ---
        try:
            asr_paths = (
                r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
            )
            rules = {}
            found_key = False

            for path in asr_paths:
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        path,
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                    ) as key:
                        found_key = True
                        i = 0
                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(key, i)
                                i += 1
                            except OSError:
                                break
                            guid = str(name).strip().lower()
                            if not guid:
                                continue
                            try:
                                rules[guid] = int(str(value).strip())
                            except (ValueError, TypeError):
                                continue
                except FileNotFoundError:
                    continue

            if not found_key or not rules:
                result["Defender ASR Rules"] = "Not Configured"
            else:
                enabled = sum(1 for v in rules.values() if v == 1)
                audit = sum(1 for v in rules.values() if v == 2)
                warn = sum(1 for v in rules.values() if v == 6)
                disabled = sum(1 for v in rules.values() if v == 0)

                details = f"Block: {enabled}, Audit: {audit}"
                if warn:
                    details += f", Warn: {warn}"
                details += f", Disabled: {disabled}"

                result["Defender ASR Rules"] = f"Configured ({len(rules)} rules - {details})"

        except Exception:
            result["Defender ASR Rules"] = "Unknown"

        # --- Defender Exclusions (Broad / High-Risk Summary) ---
        try:
            excl_paths = set()
            excl_exts = set()
            excl_procs = set()
            perm_denied = False
            readable_any = False

            for root_base in (
                r"SOFTWARE\Microsoft\Windows Defender\Exclusions",
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
            ):
                for sub_name, bucket in (
                    ("Paths", excl_paths),
                    ("Extensions", excl_exts),
                    ("Processes", excl_procs),
                ):
                    try:
                        with winreg.OpenKey(
                            winreg.HKEY_LOCAL_MACHINE,
                            f"{root_base}\\{sub_name}",
                            0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                        ) as k:
                            readable_any = True
                            idx = 0
                            while True:
                                try:
                                    vname, _, _ = winreg.EnumValue(k, idx)
                                    idx += 1
                                    if isinstance(vname, str) and vname.strip():
                                        bucket.add(vname.strip())
                                except OSError:
                                    break
                    except PermissionError:
                        perm_denied = True
                    except FileNotFoundError:
                        continue
                    except OSError:
                        continue

            if perm_denied and not readable_any:
                result["Defender Exclusions"] = "Admin Required (Exclusions restricted to Administrators)"
            else:
                broad_path_exact = {
                    "*", "c:", "c:\\", "d:", "d:\\", "e:", "e:\\",
                    "c:\\users", "c:\\programdata", "c:\\windows", "c:\\temp",
                    "%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%",
                    "%systemdrive%", "%windir%", "%systemroot%", "%programdata%", "%public%",
                }
                broad_path_markers = ("\\appdata", "\\temp", "\\downloads", "\\desktop", "\\users\\public")
                risky_exts = {
                    "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jse", "msi", "scr", "hta", "com", "pif", "jar", "sys",
                }
                risky_procs = {
                    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
                }

                risky_hits = []
                for p in sorted(excl_paths):
                    p_low = p.lower().rstrip("\\")
                    if (
                        p.lower() in broad_path_exact
                        or p_low in broad_path_exact
                        or (len(p_low) == 2 and p_low[1] == ":")
                        or any(m in p_low for m in broad_path_markers)
                    ):
                        risky_hits.append(p)
                for e in sorted(excl_exts):
                    e_raw = e.strip().lower()
                    e_clean = e_raw.lstrip("*.")
                    if e_raw in ("*", ".*", "*.*") or not e_clean:
                        risky_hits.append(e_raw or "*")
                    elif e_clean in risky_exts:
                        risky_hits.append(f".{e_clean}")
                for pr in sorted(excl_procs):
                    pr_base = os.path.basename(pr).strip().lower()
                    if pr_base in ("*", "*.*", "*.exe") or pr_base in risky_procs:
                        risky_hits.append(pr_base)

                total_excl = len(excl_paths) + len(excl_exts) + len(excl_procs)
                denied_note = "; local exclusions access denied" if perm_denied else ""
                if risky_hits:
                    sample = ", ".join(risky_hits[:3])
                    more = f" +{len(risky_hits) - 3} more" if len(risky_hits) > 3 else ""
                    result["Defender Exclusions"] = f"High Risk ({total_excl} total; risky: {sample}{more}{denied_note})"
                elif total_excl > 0:
                    result["Defender Exclusions"] = (
                        f"Configured ({total_excl} total: {len(excl_paths)} paths, "
                        f"{len(excl_exts)} ext, {len(excl_procs)} proc{denied_note})"
                    )
                elif perm_denied:
                    result["Defender Exclusions"] = "Admin Required (Exclusions restricted to Administrators)"
                else:
                    result["Defender Exclusions"] = "None (0 exclusions configured)"
        except Exception:
            result["Defender Exclusions"] = "Unknown"
        
        # --- UAC ---
        try:
            key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
                with winreg.OpenKey(hklm, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                    enable_uac, _ = winreg.QueryValueEx(key, "EnableLUA")
                    if int(enable_uac) != 0:
                        # UAC is enabled, check level (Windows defaults to 5 when absent)
                        try:
                            raw_consent, _ = winreg.QueryValueEx(key, "ConsentPromptBehaviorAdmin")
                            consent_behavior = int(raw_consent)
                        except FileNotFoundError:
                            consent_behavior = 5
                        except (TypeError, ValueError):
                            consent_behavior = None

                        try:
                            raw_approval_mode, _ = winreg.QueryValueEx(key, "TypeOfAdminApprovalMode")
                            admin_protection = int(raw_approval_mode) == 2
                        except (FileNotFoundError, TypeError, ValueError):
                            admin_protection = False

                        uac_levels = {
                            0: "Without prompting (Potentially Dangerous)",
                            1: "Prompt for credentials (Desktop Environment)",
                            2: "Prompt for consent (Desktop Environment)",
                            3: "Prompt for credentials",
                            4: "Prompt for consent",
                            5: "Prompt for consent (Non-Windows binaries)",
                        }
                        if consent_behavior is None:
                            level_desc = f"Invalid ({raw_consent})"
                        else:
                            level_desc = uac_levels.get(consent_behavior, f"Invalid ({consent_behavior})")

                        if admin_protection:
                            if level_desc.endswith(")"):
                                level_desc = f"{level_desc[:-1]}, Administrator Protection)"
                            else:
                                level_desc = f"{level_desc} (Administrator Protection)"

                        result["UAC Elevation"] = level_desc
                    else:
                        result["UAC Elevation"] = "Disabled"
        except FileNotFoundError:
            result["UAC Elevation"] = "Not Found"
        except PermissionError:
            result["UAC Elevation"] = "Access Denied"
        except Exception:
            result["UAC Elevation"] = "Unknown"

        # --- Core Isolation ---
        try:
            key_path = r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"

            def _read_hvci_reg():
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as key:
                        val, _ = winreg.QueryValueEx(key, "Enabled")
                        return int(val)
                except (FileNotFoundError, TypeError, ValueError):
                    return None

            ps_script = (
                "$dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard "
                "-ClassName Win32_DeviceGuard -ErrorAction Stop; "
                "if ($null -eq $dg) {'Unsupported'} "
                "elseif ($dg.SecurityServicesRunning -contains 2) {'Enabled'} "
                "elseif ($null -ne $dg.AvailableSecurityProperties -and ($dg.AvailableSecurityProperties -notcontains 1)) {'Unsupported'} "
                "else {'Disabled'}"
            )
            cim_status = None
            try:
                out = subprocess.check_output(
                    [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_script],
                    shell=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    stderr=subprocess.DEVNULL,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                    timeout=10,
                ).strip().lower()
                if out in ("enabled", "disabled", "unsupported"):
                    cim_status = out.capitalize()
            except Exception:
                cim_status = None

            reg_val = _read_hvci_reg()
            if cim_status == "Enabled":
                result["Core Isolation"] = "Enabled"
            elif cim_status == "Unsupported":
                result["Core Isolation"] = "N/A (Unsupported Hardware/VM)"
            elif cim_status == "Disabled":
                if reg_val == 1:
                    result["Core Isolation"] = "Disabled (Configured, not running)"
                else:
                    result["Core Isolation"] = "Disabled"
            else:
                # CIM unavailable/failed: fall back to registry without asserting runtime enforcement
                if reg_val == 0:
                    result["Core Isolation"] = "Disabled"
                elif reg_val == 1:
                    result["Core Isolation"] = "Unknown (Runtime unverified)"
                else:
                    result["Core Isolation"] = "Unknown"
        except Exception:
            result["Core Isolation"] = "Unknown"

        # --- Macro Security (Word, Excel, PowerPoint, Access across Office 16.0 & 15.0) ---
        try:
            def get_macro_security_summary():
                results = []
                office_apps = ("Word", "Excel", "PowerPoint", "Access")
                office_vers = ("16.0", "15.0")

                # Collect effective VBAWarnings per app (GPO HKCU/HKLM precedence before user settings)
                found_vals = []
                for ver in office_vers:
                    for app_name in office_apps:
                        app_paths = (
                            (winreg.HKEY_CURRENT_USER, rf"Software\Policies\Microsoft\Office\{ver}\{app_name}\Security"),
                            (winreg.HKEY_LOCAL_MACHINE, rf"Software\Policies\Microsoft\Office\{ver}\{app_name}\Security"),
                            (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\Office\{ver}\{app_name}\Security"),
                        )
                        for root, path in app_paths:
                            val = _read_reg_value(root, path, "VBAWarnings")
                            if val is not None:
                                try:
                                    found_vals.append((int(str(val).strip()), app_name, val))
                                except (TypeError, ValueError):
                                    found_vals.append((None, app_name, val))
                                break

                def _is_office_installed():
                    office_keys = (
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\16.0\Word\InstallRoot", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\16.0\Word\InstallRoot", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\15.0\Common\InstallRoot", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\15.0\Common\InstallRoot", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Winword.exe", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\excel.exe", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                    )
                    for hive, kpath, access in office_keys:
                        try:
                            with winreg.OpenKey(hive, kpath, 0, access):
                                return True
                        except OSError:
                            continue
                    return False

                if not found_vals:
                    if not _is_office_installed():
                        macro_status = "N/A (Office Not Installed)"
                    else:
                        macro_status = "Default (System controlled)"
                else:
                    # Evaluate the weakest (lowest numeric VBAWarnings) policy across installed Office apps
                    numeric_vals = [item for item in found_vals if item[0] in (1, 2, 3, 4)]
                    if numeric_vals:
                        weakest_num = min(item[0] for item in numeric_vals)
                        weak_apps = sorted({item[1] for item in numeric_vals if item[0] == weakest_num})
                        if weakest_num == 4:
                            macro_status = "Disabled (No macros)"
                        elif weakest_num == 3:
                            macro_status = "Disabled (Except digitally signed)"
                        elif weakest_num == 2:
                            macro_status = "Disabled (With notification)"
                        else:
                            apps_note = f" [{', '.join(weak_apps)}]" if weak_apps else ""
                            macro_status = f"Enabled (All macros allowed - Unsafe){apps_note}"
                    else:
                        macro_status = f"Unknown ({found_vals[0][2]})"

                results.append(macro_status)
                return results

            result["Office Macro Policy"] = get_macro_security_summary()

        except Exception:
            result["Office Macro Policy"] = ["Unknown"]
            
        # --- PowerShell Scripts ---
        try:
            output = subprocess.check_output(
                [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", "Get-ExecutionPolicy"],
                shell=False, text=True, stderr=subprocess.DEVNULL, timeout=15,
                env=_safe_subproc_env(), creationflags=_CREATE_NO_WINDOW, startupinfo=_STARTUPINFO
            ).strip()

            # Normalize common values
            valid_policies = ["Restricted", "RemoteSigned", "AllSigned", "Unrestricted", "Bypass", "Undefined"]
            if output in valid_policies:
                result["PowerShell Scripts"] = output
            else:
                result["PowerShell Scripts"] = "Unknown"

        except Exception:
            result["PowerShell Scripts"] = "Unknown"

        # --- PowerShell Hardening (PSv2 Downgrade, Script Block / Module Logging, Transcription) ---
        try:
            def _ps_policy_enabled(subkey, val_name):
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as k:
                        v, _ = winreg.QueryValueEx(k, val_name)
                        return int(v) == 1
                except Exception:
                    return False

            # PowerShell v2 requires both the v1/2.0 engine entry AND .NET 2.0 runtime present
            psv2_engine = False
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    ver_str, _ = winreg.QueryValueEx(k, "PowerShellVersion")
                    psv2_engine = str(ver_str or "").strip().startswith("2.")
            except Exception:
                psv2_engine = False

            net2_present = False
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v2.0.50727",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    inst_val, _ = winreg.QueryValueEx(k, "Install")
                    net2_present = int(inst_val) == 1
            except Exception:
                pass
            if not net2_present:
                sys_root = os.environ.get("SystemRoot", r"C:\Windows")
                net2_present = any(
                    os.path.isfile(os.path.join(sys_root, "Microsoft.NET", arch, "v2.0.50727", "mscorlib.dll"))
                    for arch in ("Framework64", "Framework")
                )

            psv2_installed = psv2_engine and net2_present
            sbl_on = _ps_policy_enabled(
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                "EnableScriptBlockLogging",
            )
            mod_on = _ps_policy_enabled(
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
                "EnableModuleLogging",
            )
            tr_on = _ps_policy_enabled(
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
                "EnableTranscripting",
            )

            ps_details = (
                f"PSv2: {'Installed' if psv2_installed else 'Absent'}, "
                f"ScriptBlock: {'On' if sbl_on else 'Off'}, "
                f"Module: {'On' if mod_on else 'Off'}, "
                f"Transcript: {'On' if tr_on else 'Off'}"
            )
            if psv2_installed:
                result["PowerShell Hardening"] = f"Downgrade Risk ({ps_details})"
            elif sbl_on or mod_on or tr_on:
                result["PowerShell Hardening"] = f"Hardened ({ps_details})"
            else:
                result["PowerShell Hardening"] = f"Default ({ps_details})"
        except Exception:
            result["PowerShell Hardening"] = "Unknown"

        # --- Application Control (WDAC / AppLocker) ---
        try:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            ci_root = os.path.join(sys_root, "System32", "CodeIntegrity")
            si_policy = os.path.isfile(os.path.join(ci_root, "SiPolicy.p7b"))
            active_cip_dir = os.path.join(ci_root, "CiPolicies", "Active")
            cip_count = 0
            if os.path.isdir(active_cip_dir):
                try:
                    cip_count = sum(
                        1 for fn in os.listdir(active_cip_dir)
                        if fn.lower().endswith(".cip") and os.path.isfile(os.path.join(active_cip_dir, fn))
                    )
                except OSError:
                    cip_count = 0
            wdac_active = si_policy or cip_count > 0
            if si_policy and cip_count > 0:
                wdac_label = f"Active ({cip_count + 1} policies)"
            elif cip_count > 0:
                wdac_label = f"Active ({cip_count} polic{'y' if cip_count == 1 else 'ies'})"
            elif si_policy:
                wdac_label = "Active (SiPolicy)"
            else:
                wdac_label = "Not Configured"

            al_enforced = 0
            al_audit = 0
            for coll in ("Exe", "Script", "Msi", "Dll", "Appx"):
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        rf"SOFTWARE\Policies\Microsoft\Windows\SrpV2\{coll}",
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                    ) as k:
                        sub_cnt, _, _ = winreg.QueryInfoKey(k)
                        if sub_cnt == 0:
                            continue
                        try:
                            mode_val, _ = winreg.QueryValueEx(k, "EnforcementMode")
                            if int(mode_val) == 0:
                                al_audit += 1
                            else:
                                al_enforced += 1
                        except FileNotFoundError:
                            # Windows AppLocker defaults collections with rules and absent EnforcementMode to Enforced
                            al_enforced += 1
                        except (ValueError, TypeError):
                            al_audit += 1
                except (FileNotFoundError, PermissionError, OSError):
                    continue

            appid_running = False
            if al_enforced > 0 or al_audit > 0:
                try:
                    appid_running = psutil.win_service_get("AppIDSvc").status().lower() == "running"
                except Exception:
                    appid_running = False

            if al_enforced > 0 or al_audit > 0:
                if not appid_running:
                    al_label = f"Configured ({al_enforced + al_audit} collections, AppIDSvc stopped)"
                elif al_enforced > 0 and al_audit > 0:
                    al_label = f"Enforced ({al_enforced}) / Audit ({al_audit})"
                elif al_enforced > 0:
                    al_label = f"Enforced ({al_enforced} collections)"
                else:
                    al_label = f"Audit ({al_audit} collections)"
            else:
                al_label = "Not Configured"

            ac_details = f"WDAC: {wdac_label}, AppLocker: {al_label}"
            if wdac_active or (al_enforced > 0 and appid_running):
                result["Application Control"] = f"Enforced ({ac_details})"
            elif al_audit > 0 and appid_running:
                result["Application Control"] = f"Audit Only ({ac_details})"
            elif al_enforced > 0 or al_audit > 0:
                result["Application Control"] = f"Inactive ({ac_details})"
            else:
                result["Application Control"] = "Not Configured (No active WDAC or AppLocker policy)"
        except Exception:
            result["Application Control"] = "Unknown"

        # --- BitLocker ---
        result["BitLocker Drive Encryption"] = self.check_bitlocker()

        # --- System Restore ---
        result["System Restore"] = self.check_system_restore()

        # --- UEFI Secure Boot ---
        result["UEFI Secure Boot"] = self.check_secure_boot()

        # --- Removable Storage ---
        try:
            def get_removable_storage():
                usb_value = _read_reg_value(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\USBSTOR",
                    "Start"
                )

                if usb_value is None:
                    return "Unknown"
                elif usb_value == 4:
                    return "Disabled"
                else:
                    return "Enabled"

            result["Removable Storage"] = get_removable_storage()

        except Exception:
            result["Removable Storage"] = "Unknown"

        # --- USB AutoRun ---
        try:
            def get_usb_autorun():
                autorun_value = _read_reg_value(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
                    "NoDriveTypeAutoRun"
                )

                if autorun_value is None:
                    return "Default"
                elif autorun_value == 255:
                    return "Disabled"
                elif autorun_value == 0:
                    return "Enabled"
                else:
                    return "Partially Disabled"

            result["USB AutoRun"] = get_usb_autorun()

        except Exception:
            result["USB AutoRun"] = "Unknown"

        # --- Encrypted File System ---
        try:
            INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
            FILE_ATTRIBUTE_REPARSE_POINT = 0x400
            FILE_ATTRIBUTE_ENCRYPTED = 0x4000
            get_file_attrs = ctypes.windll.kernel32.GetFileAttributesW
            skip_dirs = {"appdata", "application data", ".git", "node_modules", "__pycache__"}

            efs_found = False
            checked_files = 0
            max_files = 25000
            deadline = time.monotonic() + 5.0

            for root, dirs, files in os.walk(os.path.expanduser("~"), followlinks=False):
                # Prune cache/system/reparse directories
                kept_dirs = []
                for d in dirs:
                    if d.lower() in skip_dirs:
                        continue
                    d_path = os.path.join(root, d)
                    d_attrs = get_file_attrs(d_path)
                    if d_attrs in (-1, INVALID_FILE_ATTRIBUTES):
                        continue
                    if d_attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs

                for file in files:
                    if checked_files >= max_files or time.monotonic() > deadline:
                        break
                    checked_files += 1
                    file_path = os.path.join(root, file)
                    try:
                        attrs = get_file_attrs(file_path)
                        if attrs not in (-1, INVALID_FILE_ATTRIBUTES) and (attrs & FILE_ATTRIBUTE_ENCRYPTED):
                            efs_found = True
                            break
                    except Exception:
                        continue
                if efs_found or checked_files >= max_files or time.monotonic() > deadline:
                    break
            result["Encrypted File System"] = "Encrypted files found" if efs_found else "No encrypted files"
        except Exception:
            result["Encrypted File System"] = "Unknown"

        _security_settings_cache = result
        return _security_settings_cache

    def format_security_settings(self, settings):
        """Formats security settings as a wide, spaced 98-char table with row separators."""
        if not isinstance(settings, dict) or not settings:
            return "\n    None Detected"

        w_set, w_stat, w_det = 28, 26, 36
        gap = "    "
        total_w = w_set + len(gap) + w_stat + len(gap) + w_det  # 98 chars
        sep = " " + ("–" * total_w)

        def _clip(text, width):
            s = str(text or "Unknown").strip() or "Unknown"
            return s if len(s) <= width else s[: max(1, width - 3)].rstrip() + "..."

        state_tokens = {
            "active", "inactive", "on", "off", "partially",
            "on (weak rules)", "partially (weak rules)",
            "enabled", "disabled", "unknown", "snoozed", "expired",
        }

        ep_raw = settings.get("Endpoint Protection")
        ep_items = ep_raw if isinstance(ep_raw, list) else ([ep_raw] if ep_raw else [])
        has_active_av = any(
            "(active)" in str(x).lower() or "(on)" in str(x).lower() or "(enabled)" in str(x).lower()
            for x in ep_items
        )

        def _is_bad_sec_row(setting_key, st_text, det_text):
            st_l = (st_text or "").strip().lower()
            det_l = (det_text or "").strip().lower()
            if setting_key == "Endpoint Protection":
                return st_l in ("inactive", "off", "disabled", "expired", "snoozed", "not detected")
            if setting_key == "Windows Defender":
                return st_l == "inactive" and not has_active_av
            if setting_key == "Host-based Firewall":
                return st_l in ("off", "on (weak rules)", "partially (weak rules)")
            if setting_key in (
                "Data Execution Prevention",
                "Auto Screen Lock",
                "Core Isolation",
                "BitLocker Drive Encryption",
                "System Restore",
                "UEFI Secure Boot",
            ):
                return st_l == "disabled"
            if setting_key == "UAC Elevation":
                return (
                    st_l == "disabled"
                    or "never notify" in st_l
                    or "never notify" in det_l
                    or "without prompting" in st_l
                    or "potentially dangerous" in det_l
                )
            if setting_key == "Defender Exclusions":
                return st_l == "high risk"
            if setting_key == "PowerShell Scripts":
                return st_l in ("unrestricted", "bypass")
            if setting_key == "PowerShell Hardening":
                return st_l == "downgrade risk"
            if setting_key == "Office Macro Policy":
                return (
                    "enable all" in st_l
                    or "all macros" in st_l
                    or "unrestricted" in st_l
                    or "enable all" in det_l
                    or "all macros" in det_l
                )
            if setting_key == "USB AutoRun":
                return st_l == "enabled"
            if setting_key == "Anonymous Access":
                return not st_l.startswith(("restricted", "unknown", "disabled", "n/a"))
            return False

        rows = []
        for key, value in settings.items():
            if str(key).startswith("_"):
                continue
            items = value if isinstance(value, list) else [value]

            if not items:
                rows.append((key, "Unknown", "–"))
                continue

            for i, item in enumerate(items):
                item_str = str(item or "Unknown").strip()
                label = key if i == 0 else ""

                # Handle multi-line Anonymous Access findings
                if key == "Anonymous Access":
                    sub_lines = [ln.strip() for ln in item_str.splitlines() if ln.strip()]
                    if not sub_lines:
                        rows.append((label, "Unknown", "–"))
                        continue
                    for j, entry in enumerate(sub_lines):
                        row_label = key if (i == 0 and j == 0) else ""
                        if ":" in entry:
                            left, right = entry.split(":", 1)
                            left, right = left.strip(), right.strip()
                            if right:
                                status, details = right, left or "–"
                            else:
                                status, details = left or "Unknown", "–"
                        else:
                            if "(" in entry and ")" in entry:
                                e_before, e_rem = entry.split("(", 1)
                                e_inside = e_rem.rsplit(")", 1)[0].strip()
                                status = e_before.strip() or "Unknown"
                                details = e_inside or "–"
                            else:
                                status, details = entry or "Unknown", "–"
                        if _is_bad_sec_row(key, status, details):
                            status = f"[!] {status}"
                        rows.append((row_label, status, details))
                    continue

                details = "–"
                matched_product_state = False
                if key in ("Windows Defender", "Endpoint Protection", "Host-based Firewall"):
                    m_st = re.match(
                        r"^(.*?)\s*\((On \(Weak Rules\)|Partially \(Weak Rules\)|Active|Inactive|On|Off|Partially|Enabled|Disabled|Unknown|Snoozed|Expired)\)\s*$",
                        item_str,
                        re.IGNORECASE,
                    )
                    if m_st:
                        details = m_st.group(1).strip() or "–"
                        status = m_st.group(2).strip()
                        matched_product_state = True
                if not matched_product_state:
                    if "(" in item_str and ")" in item_str:
                        before, remainder = item_str.split("(", 1)
                        inside = remainder.rsplit(")", 1)[0].strip()
                        before = before.strip()
                        # Normalize "<Product> (Active/On/Inactive)" -> Status=State, Details=Product
                        if (
                            key in ("Windows Defender", "Endpoint Protection", "Host-based Firewall")
                            and inside.lower() in state_tokens
                        ):
                            status = inside
                            details = before or "–"
                        else:
                            status = before or "Unknown"
                            details = inside or "–"
                    else:
                        status = item_str or "Unknown"

                if key == "Windows Defender":
                    st_l = (status or "").lower()
                    if st_l == "active":
                        details = "Default Provider"
                    elif st_l == "inactive":
                        details = "Alternative Provider" if has_active_av else "No Active Protection"
                    else:
                        details = "–"

                disp_status = f"[!] {status}" if _is_bad_sec_row(key, status, details) else (status or "Unknown")
                rows.append((label, disp_status, details or "–"))

                if key == "Host-based Firewall" and i == 0:
                    weak_rules = settings.get("_fw_weak_rules") or []
                    for cat, det in weak_rules[:10]:
                        rows.append(("", cat, det))
                    if len(weak_rules) > 10:
                        rows.append(("", "More Weak Rules", f"+{len(weak_rules) - 10} additional risky rule(s)"))

        if not rows:
            return "\n    None Detected"

        lines = [
            "",
            f" {'Setting':<{w_set}}{gap}{'Status':<{w_stat}}{gap}{'Details':<{w_det}}".rstrip(),
            sep,
        ]

        cont_prefix = " " + (" " * w_set) + gap + (" " * w_stat) + gap
        for idx, (key, status, details) in enumerate(rows):
            k_col = _clip(key, w_set) if key else ""
            s_col = _clip(status, w_stat)
            d_text = str(details or "–").strip() or "–"
            wrapped = textwrap.wrap(d_text, width=w_det, break_long_words=True, break_on_hyphens=False) or ["–"]
            lines.append(f" {k_col:<{w_set}}{gap}{s_col:<{w_stat}}{gap}{wrapped[0]}".rstrip())
            for cont in wrapped[1:]:
                lines.append(f"{cont_prefix}{cont}".rstrip())
            if idx < len(rows) - 1 and rows[idx + 1][0]:
                lines.append(sep)

        return "\n".join(lines)

    def show_security_settings(self):
        raw = self.get_security_settings()            # collect raw data
        formatted = self.format_security_settings(raw)  # format it for display
        return formatted  # only show formatted output

# ===== Remote Access Settings =====
class RemoteAccessSettings:

    # --- WinRM Settings ---
    def check_winrm_service(self):
        output = _run(["sc", "qc", "WinRM"])

        if not output.strip():
            return {
                "status": "Unknown",
                "running": False
            }

        if "1060" in output:
            return {
                "status": "Disabled",
                "running": False
            }

        if "SERVICE_NAME" not in output:
            return {
                "status": "Unknown",
                "running": False
            }

        if "DISABLED" in output:
            return {
                "status": "Disabled",
                "running": False
            }

        running = "RUNNING" in _run(["sc", "query", "WinRM"])

        return {
            "status": "Enabled",
            "running": running
        }

    def check_winrm_startup(self):
        output = _run(["sc", "qc", "WinRM"])
        if "AUTO_START" in output:
            return "Automatic"
        if "DEMAND_START" in output:
            return "Manual"
        if "DISABLED" in output:
            return "Disabled"
        return "Unknown"

    def check_listeners(self):
        try:
            output = subprocess.check_output(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-ChildItem WSMan:\\localhost\\Listener -ErrorAction Stop | ForEach-Object { $_.Keys }",
                ],
                shell=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=10,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            )
            return {
                "http": bool(re.search(r"\bTransport\s*=\s*HTTP\b", output, re.IGNORECASE)),
                "https": bool(re.search(r"\bTransport\s*=\s*HTTPS\b", output, re.IGNORECASE)),
                "unknown": False,
            }
        except (subprocess.SubprocessError, OSError):
            # Non-admin or WSMan query failure: do not misreport as "No listeners"
            return {
                "http": False,
                "https": False,
                "unknown": True,
            }

    def check_ports(self):
        ports = set()
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port in (5985, 5986):
                    ports.add(c.laddr.port)
            return sorted(ports)
        except Exception:
            pass
        for port in (5985, 5986):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    ports.add(port)
        return sorted(ports)

    def check_auth(self):
        auth = {}
        value_map = {
            "Basic": ("AllowBasic", "auth_basic"),
            "Kerberos": ("AllowKerberos", "auth_kerberos"),
            "Negotiate": ("AllowNegotiate", "auth_negotiate"),
            "Certificate": (None, "auth_certificate"),
        }
        policy_key = None
        wsman_key = None
        try:
            try:
                policy_key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                )
            except OSError:
                policy_key = None

            try:
                wsman_key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                )
            except OSError:
                wsman_key = None

            if policy_key is None and wsman_key is None:
                return {}

            for display_name, (gpo_name, local_name) in value_map.items():
                val = None
                if policy_key is not None and gpo_name:
                    try:
                        val = bool(winreg.QueryValueEx(policy_key, gpo_name)[0])
                    except FileNotFoundError:
                        val = None
                if val is None and wsman_key is not None and local_name:
                    try:
                        val = bool(winreg.QueryValueEx(wsman_key, local_name)[0])
                    except FileNotFoundError:
                        val = False
                auth[display_name] = bool(val) if val is not None else False
            return auth
        except Exception:
            return {}
        finally:
            if policy_key is not None:
                winreg.CloseKey(policy_key)
            if wsman_key is not None:
                winreg.CloseKey(wsman_key)

    def check_encryption(self):
        for path, val_name in (
            (r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic"),
            (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service", "allow_unencrypted"),
        ):
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    path,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                ) as key:
                    allow = winreg.QueryValueEx(key, val_name)[0]
                    return not bool(allow)
            except FileNotFoundError:
                continue
            except Exception:
                continue
        return True

    def assess_risk(self, service, listeners, auth, encrypted, ports=None):
        if not service["running"]:
            return "None"

        if auth.get("Basic"):
            return "Critical"

        http_active = bool(listeners.get("http")) or (
            bool(listeners.get("unknown")) and bool(ports) and (5985 in ports)
        )
        if http_active and not encrypted:
            return "High"

        if listeners.get("http") and listeners.get("https"):
            return "Medium"

        if listeners.get("https"):
            return "Low"

        return "Medium"

    def audit_winrm(self):
        global _audit_winrm_cache
        global run_all_clicked
        global single_check

        if _audit_winrm_cache is not None and not run_all_clicked and not single_check:
            return _audit_winrm_cache
        
        service = self.check_winrm_service()
        startup = self.check_winrm_startup()
        listeners = self.check_listeners()
        ports = self.check_ports()
        auth = self.check_auth()
        encrypted = self.check_encryption()
        risk = self.assess_risk(service, listeners, auth, encrypted, ports=ports)
        verdict = self.winrm_verdict(service, listeners, ports, risk, encrypted=encrypted)

        _audit_winrm_cache = {
            "service": service,
            "startup": startup,
            "listeners": listeners,
            "ports": ports,
            "authentication": auth,
            "encryption": encrypted,
            "risk": risk,
            "verdict": verdict
        }

        return _audit_winrm_cache

    def winrm_verdict(self, service, listeners, ports, risk, encrypted=None):
        status = service.get("status", "Unknown").lower()

        if status == "unknown":
            return "Unknown"

        if status != "enabled":
            return "Disabled"

        if listeners.get("unknown"):
            if not service.get("running") and not ports:
                return "Enabled, Low Risk (No ports listeners)"
            if 5985 in ports:
                if risk in ("High", "Critical") or encrypted is False:
                    return "Enabled, High Risk (HTTP listener on 5985)"
                if is_windows_server():
                    return "Enabled, Moderate Risk (Server default HTTP 5985, encrypted)"
                return "Enabled, Moderate Risk (HTTP listener on 5985, encrypted)"
            if 5986 in ports:
                if risk in ("High", "Critical"):
                    return "Enabled, High Risk (HTTPS listener on 5986)"
                return "Enabled, Moderate Risk (HTTPS listener on 5986)"
            return "Unknown"

        if not listeners.get("http") and not listeners.get("https"):
            return "Enabled, Low Risk (No listeners)"

        if not ports:
            return "Enabled, Low Risk (No ports listeners)"

        if risk == "Low":
            return "Enabled, Moderate Risk (Restricted exposure)"

        if risk == "Medium":
            return "Enabled, Moderate Risk (Network exposure)"

        if risk in ("High", "Critical"):
            return "Enabled, High Risk (Remote access exposed)"

        return "Enabled, Unknown Risk (Exposure unknown)"

    @staticmethod
    def _is_bluetooth_radio_controller(instance_id):
        """Return True if a PnP InstanceId represents a physical Bluetooth radio controller (not a paired peripheral)."""
        iid = str(instance_id or "").strip().upper()
        if not iid:
            return False
        if iid.startswith(("BTHENUM\\", "BTHLE\\", "BTHLEDEVICE\\", "BTH\\")):
            return False
        return iid.startswith(("USB\\", "PCI\\", "ACPI\\", "SD\\", "UART\\", "BTHUSB\\", "HID\\", "ROOT\\"))

    @staticmethod
    def _query_bluetooth_win32_state():
        """Read-only Win32 Bluetooth API probe (bthprops.cpl): radio state, discoverability, and paired/connected devices."""
        state = {
            "active_radios": 0,
            "connectable": False,
            "discoverable": False,
            "connected_count": 0,
            "paired_count": 0,
            "unauthenticated_connected": 0,
        }
        try:
            class _BLUETOOTH_FIND_RADIO_PARAMS(ctypes.Structure):
                _fields_ = [("dwSize", wintypes.DWORD)]

            class _SYSTEMTIME(ctypes.Structure):
                _fields_ = [
                    ("wYear", wintypes.WORD),
                    ("wMonth", wintypes.WORD),
                    ("wDayOfWeek", wintypes.WORD),
                    ("wDay", wintypes.WORD),
                    ("wHour", wintypes.WORD),
                    ("wMinute", wintypes.WORD),
                    ("wSecond", wintypes.WORD),
                    ("wMilliseconds", wintypes.WORD),
                ]

            class _BLUETOOTH_DEVICE_SEARCH_PARAMS(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("fReturnAuthenticated", wintypes.BOOL),
                    ("fReturnRemembered", wintypes.BOOL),
                    ("fReturnUnknown", wintypes.BOOL),
                    ("fReturnConnected", wintypes.BOOL),
                    ("fIssueInquiry", wintypes.BOOL),
                    ("cTimeoutMultiplier", ctypes.c_ubyte),
                    ("hRadio", wintypes.HANDLE),
                ]

            class _BLUETOOTH_DEVICE_INFO(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("Address", ctypes.c_ulonglong),
                    ("ulClassofDevice", wintypes.ULONG),
                    ("fConnected", wintypes.BOOL),
                    ("fRemembered", wintypes.BOOL),
                    ("fAuthenticated", wintypes.BOOL),
                    ("stLastSeen", _SYSTEMTIME),
                    ("stLastUsed", _SYSTEMTIME),
                    ("szName", wintypes.WCHAR * 248),
                ]

            bth_path = _system_exe("bthprops.cpl")
            if not os.path.isabs(bth_path) or not os.path.isfile(bth_path):
                raise OSError("bthprops.cpl not present in System32")
            bth = ctypes.WinDLL(bth_path)
            k32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            bth.BluetoothFindFirstRadio.argtypes = [
                ctypes.POINTER(_BLUETOOTH_FIND_RADIO_PARAMS),
                ctypes.POINTER(wintypes.HANDLE),
            ]
            bth.BluetoothFindFirstRadio.restype = wintypes.HANDLE
            bth.BluetoothFindNextRadio.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE)]
            bth.BluetoothFindNextRadio.restype = wintypes.BOOL
            bth.BluetoothFindRadioClose.argtypes = [wintypes.HANDLE]
            bth.BluetoothFindRadioClose.restype = wintypes.BOOL

            bth.BluetoothIsConnectable.argtypes = [wintypes.HANDLE]
            bth.BluetoothIsConnectable.restype = wintypes.BOOL
            bth.BluetoothIsDiscoverable.argtypes = [wintypes.HANDLE]
            bth.BluetoothIsDiscoverable.restype = wintypes.BOOL

            bth.BluetoothFindFirstDevice.argtypes = [
                ctypes.POINTER(_BLUETOOTH_DEVICE_SEARCH_PARAMS),
                ctypes.POINTER(_BLUETOOTH_DEVICE_INFO),
            ]
            bth.BluetoothFindFirstDevice.restype = wintypes.HANDLE
            bth.BluetoothFindNextDevice.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_BLUETOOTH_DEVICE_INFO),
            ]
            bth.BluetoothFindNextDevice.restype = wintypes.BOOL
            bth.BluetoothFindDeviceClose.argtypes = [wintypes.HANDLE]
            bth.BluetoothFindDeviceClose.restype = wintypes.BOOL

            # Enumerate active radios
            rp = _BLUETOOTH_FIND_RADIO_PARAMS(dwSize=ctypes.sizeof(_BLUETOOTH_FIND_RADIO_PARAMS))
            hradio = wintypes.HANDLE()
            hfind = bth.BluetoothFindFirstRadio(ctypes.byref(rp), ctypes.byref(hradio))
            if hfind:
                try:
                    while True:
                        state["active_radios"] += 1
                        if bth.BluetoothIsConnectable(hradio):
                            state["connectable"] = True
                        if bth.BluetoothIsDiscoverable(hradio):
                            state["discoverable"] = True
                        k32.CloseHandle(hradio)
                        hradio = wintypes.HANDLE()
                        if not bth.BluetoothFindNextRadio(hfind, ctypes.byref(hradio)):
                            break
                finally:
                    bth.BluetoothFindRadioClose(hfind)
            else:
                if bth.BluetoothIsConnectable(None):
                    state["connectable"] = True
                if bth.BluetoothIsDiscoverable(None):
                    state["discoverable"] = True

            # Enumerate cached/connected devices (no RF inquiry scan)
            if state["active_radios"] > 0 or state["connectable"] or state["discoverable"]:
                sp = _BLUETOOTH_DEVICE_SEARCH_PARAMS(
                    dwSize=ctypes.sizeof(_BLUETOOTH_DEVICE_SEARCH_PARAMS),
                    fReturnAuthenticated=1,
                    fReturnRemembered=1,
                    fReturnUnknown=0,
                    fReturnConnected=1,
                    fIssueInquiry=0,
                    cTimeoutMultiplier=0,
                    hRadio=None,
                )
                di = _BLUETOOTH_DEVICE_INFO(dwSize=ctypes.sizeof(_BLUETOOTH_DEVICE_INFO))
                hdev = bth.BluetoothFindFirstDevice(ctypes.byref(sp), ctypes.byref(di))
                if hdev:
                    try:
                        seen_addrs = set()
                        while True:
                            addr = int(di.Address)
                            if addr not in seen_addrs:
                                seen_addrs.add(addr)
                                is_conn = bool(di.fConnected)
                                is_auth = bool(di.fAuthenticated)
                                is_rem = bool(di.fRemembered)
                                if is_auth or is_rem:
                                    state["paired_count"] += 1
                                if is_conn:
                                    state["connected_count"] += 1
                                    if not is_auth:
                                        state["unauthenticated_connected"] += 1
                            if not bth.BluetoothFindNextDevice(hdev, ctypes.byref(di)):
                                break
                    finally:
                        bth.BluetoothFindDeviceClose(hdev)
        except (OSError, AttributeError, ValueError):
            pass
        return state

    @staticmethod
    def _query_bluetooth_exposure_extras():
        """Inspect Nearby Sharing, Bluetooth PAN, active OBEX file transfer, and GPO/MDM Bluetooth policies."""
        extras = {
            "nearby_sharing_everyone": False,
            "pan_active": False,
            "file_transfer_active": False,
            "policy_hardened": False,
        }

        # 1) Windows Nearby Sharing (2 = Everyone nearby)
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\CDP",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as k:
                val, _ = winreg.QueryValueEx(k, "NearShareChannelUserAuthzPolicy")
                if int(val) == 2:
                    extras["nearby_sharing_everyone"] = True
        except (FileNotFoundError, OSError, ValueError, TypeError):
            pass

        # 2) Active Bluetooth PAN network bridge
        try:
            for if_name, stats in psutil.net_if_stats().items():
                if "bluetooth" in str(if_name).lower() and getattr(stats, "isup", False):
                    extras["pan_active"] = True
                    break
        except Exception:
            pass

        # 3) Active OBEX Bluetooth File Transfer wizard (fsquirt.exe)
        try:
            for proc in psutil.process_iter(["name"]):
                pname = str((proc.info or {}).get("name") or "").strip().lower()
                if pname == "fsquirt.exe":
                    extras["file_transfer_active"] = True
                    break
        except Exception:
            pass

        # 4) GPO / MDM Bluetooth hardening policies
        policy_paths = (
            r"SOFTWARE\Policies\Microsoft\Windows\Bluetooth",
            r"SOFTWARE\Microsoft\PolicyManager\current\device\Bluetooth",
        )
        for ppath in policy_paths:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    ppath,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    for val_name in ("AllowDiscoverableMode", "AllowAdvertising", "AllowBluetooth"):
                        try:
                            val, _ = winreg.QueryValueEx(k, val_name)
                            if int(val) == 0:
                                extras["policy_hardened"] = True
                                break
                        except (FileNotFoundError, OSError, ValueError, TypeError):
                            continue
            except (FileNotFoundError, OSError):
                continue
            if extras["policy_hardened"]:
                break

        return extras

    @classmethod
    def _evaluate_bluetooth_verdict(cls, devices, win32_state, extras):
        """Determine Bluetooth risk verdict and concise exposure summary."""
        present_devices = [
            d for d in (devices or [])
            if isinstance(d, dict) and d.get("Present", True) is not False
        ]
        radios = [
            d for d in present_devices
            if cls._is_bluetooth_radio_controller(d.get("InstanceId"))
        ]
        # Fallback to core Bluetooth enumerator only if no USB/PCI/ACPI radio matched
        if not radios:
            radios = [
                d for d in present_devices
                if str(d.get("InstanceId") or "").strip().upper().startswith("BTH\\MS_BTHBRB")
            ]

        active_radios = int(win32_state.get("active_radios") or 0)
        connectable = bool(win32_state.get("connectable"))
        discoverable = bool(win32_state.get("discoverable"))
        connected_count = int(win32_state.get("connected_count") or 0)
        unauth_connected = int(win32_state.get("unauthenticated_connected") or 0)

        radio_on = active_radios > 0 or connectable or discoverable

        operational_radios = [
            d for d in radios
            if str(d.get("Status") or "").strip().upper() == "OK"
        ]
        disabled_radios = [
            d for d in radios
            if str(d.get("ProblemCode") or "").strip() == "22"
        ]

        if not radios and not radio_on:
            return "Not Detected"

        if not radio_on:
            if disabled_radios:
                return "Disabled (Hardware disabled)"
            if operational_radios:
                return "Disabled (Radio off)"
            return "Disabled (Adapter unavailable)"

        # Radio is active: evaluate radio-only driver signature and exposure indicators
        radio_driver_unsigned = bool(operational_radios) and any(
            d.get("DriverIsSigned") is not True for d in operational_radios
        )

        high_findings = []
        moderate_findings = []

        if discoverable:
            high_findings.append("Discoverable")
        if unauth_connected > 0:
            high_findings.append(f"{unauth_connected} unauthenticated connected")

        if radio_driver_unsigned:
            moderate_findings.append("Unsigned/unknown radio driver")
        if extras.get("nearby_sharing_everyone"):
            moderate_findings.append("Nearby Sharing: Everyone")
        if extras.get("pan_active"):
            moderate_findings.append("Bluetooth PAN active")
        if extras.get("file_transfer_active"):
            moderate_findings.append("File transfer active (fsquirt)")

        if high_findings:
            details = high_findings + moderate_findings
            if connected_count > 0 and unauth_connected == 0:
                details.append(f"{connected_count} connected")
            return f"Enabled, Exposure Detected ({'; '.join(details)})"

        if moderate_findings:
            if connected_count > 0:
                moderate_findings.append(f"{connected_count} connected")
            return f"Enabled, Moderate Risk ({'; '.join(moderate_findings)})"

        context = ["Radio on, not discoverable"]
        if connected_count > 0:
            context.append(f"{connected_count} connected")
        if extras.get("policy_hardened"):
            context.append("Policy hardened")
        return f"Enabled, Low Risk ({'; '.join(context)})"

    def check_bluetooth(self):
        try:
            ps_script = r"""
            $devices = @(
                Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue |
                Where-Object { $_.Present -eq $true } |
                Select-Object Status, FriendlyName, InstanceId, Present,
                    @{Name='ProblemCode'; Expression={
                        try {
                            (Get-PnpDeviceProperty `
                                -InstanceId $_.InstanceId `
                                -KeyName 'DEVPKEY_Device_ProblemCode' `
                                -ErrorAction Stop).Data
                        }
                        catch {
                            $null
                        }
                    }}
            )

            $signedDrivers = @(
                Get-CimInstance -ClassName Win32_PnPSignedDriver `
                    -Filter "DeviceClass='BLUETOOTH'" `
                    -ErrorAction SilentlyContinue |
                Select-Object DeviceID, IsSigned, Signer, DriverVersion
            )

            foreach ($device in $devices) {
                $driver = $signedDrivers |
                    Where-Object { $_.DeviceID -eq $device.InstanceId } |
                    Select-Object -First 1

                if ($null -ne $driver) {
                    $device | Add-Member -NotePropertyName DriverIsSigned `
                        -NotePropertyValue $driver.IsSigned -Force
                    $device | Add-Member -NotePropertyName DriverSigner `
                        -NotePropertyValue $driver.Signer -Force
                    $device | Add-Member -NotePropertyName DriverVersion `
                        -NotePropertyValue $driver.DriverVersion -Force
                }
                else {
                    $device | Add-Member -NotePropertyName DriverIsSigned `
                        -NotePropertyValue $null -Force
                    $device | Add-Member -NotePropertyName DriverSigner `
                        -NotePropertyValue $null -Force
                    $device | Add-Member -NotePropertyName DriverVersion `
                        -NotePropertyValue $null -Force
                }
            }

            [PSCustomObject]@{
                QuerySucceeded = $true
                Devices = @($devices)
            } | ConvertTo-Json -Depth 5 -Compress
            """

            output = subprocess.check_output(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_script,
                ],
                shell=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_safe_subproc_env(),
                stderr=subprocess.DEVNULL,
                timeout=15,
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip()

            if not output:
                raise ValueError("Empty PowerShell response")

            data = json.loads(output)
            if not data.get("QuerySucceeded", False):
                raise ValueError("Bluetooth device query failed")

            devices = data.get("Devices", [])
            if isinstance(devices, dict):
                devices = [devices]

            win32_state = self._query_bluetooth_win32_state()
            extras = self._query_bluetooth_exposure_extras()
            return self._evaluate_bluetooth_verdict(devices, win32_state, extras)

        except (
            subprocess.SubprocessError,
            OSError,
            ValueError,
            json.JSONDecodeError,
        ):
            return "Unknown"

        except Exception:
            return "Unknown"

    # --- Remote Access Settings ---
    def _get_firewall_profile_states(self):
        """Return lowercase enabled flags for the 3 Windows Firewall profiles."""
        return subprocess.check_output(
            [
                _system_exe("powershell.exe"),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-NetFirewallProfile | "
                "Select-Object -ExpandProperty Enabled) -join ','",
            ],
            shell=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_safe_subproc_env(),
            stderr=subprocess.DEVNULL,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
            startupinfo=_STARTUPINFO,
        ).strip().lower().split(",")

    @staticmethod
    def _evaluate_smb2_service_verdict(data: dict) -> str:
        """Evaluate SMB2 server service configuration without checking share permissions."""
        if not isinstance(data, dict):
            return "Unknown"

        svc = data.get("Service") if isinstance(data.get("Service"), dict) else {}
        cfg = data.get("Config") if isinstance(data.get("Config"), dict) else {}

        svc_status = str(svc.get("Status") or "").strip().lower()
        svc_start = str(svc.get("StartType") or "").strip().lower()
        if svc_start == "disabled" or svc_status == "stopped":
            return "Disabled"

        enable_smb2 = cfg.get("EnableSMB2Protocol")
        if enable_smb2 is None:
            return "Unknown"
        if not enable_smb2:
            return "Disabled"

        null_shares_raw = cfg.get("NullSessionShares")
        if isinstance(null_shares_raw, str):
            has_null_shares = any(s.strip() for s in null_shares_raw.splitlines())
        elif isinstance(null_shares_raw, list):
            has_null_shares = any(str(s).strip() for s in null_shares_raw if s is not None)
        else:
            has_null_shares = False

        restrict_null_sess = data.get("RestrictNullSessAccess")
        unrestricted_null_sess = (
            restrict_null_sess is not None
            and str(restrict_null_sess).strip().lower() in ("0", "false")
        )
        auth_user_sharing = bool(cfg.get("EnableAuthenticateUserSharing"))
        reject_unencrypted = cfg.get("RejectUnencryptedAccess")
        strict_name = cfg.get("EnableStrictNameChecking")

        if (
            has_null_shares
            or unrestricted_null_sess
            or auth_user_sharing
            or reject_unencrypted is False
            or strict_name is False
        ):
            return "Enabled, Potentially Dangerous (Insecure SMB service settings)"

        client_signing = data.get("ClientSigningRequired")
        if bool(cfg.get("RequireSecuritySignature")) or bool(cfg.get("EncryptData")):
            return "Enabled, Low Risk (Signing/Encryption enforced)"

        if client_signing is True:
            return "Enabled, Moderate Risk (Server signing optional; Client signing enforced)"

        return "Enabled, Moderate Risk (Signing/Encryption not required)"

    @staticmethod
    def check_pku2u():
        """Check PKU2U online-identity authentication policy (HKLM\\...\\Lsa\\pku2u\\AllowOnlineID)."""
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Lsa\pku2u",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as k:
                val, _ = winreg.QueryValueEx(k, "AllowOnlineID")
            allow = int(val)
            if allow == 0:
                return "Disabled"
            if allow == 1:
                return "Enabled, Moderate Risk (Online identities allowed)"
            return "Unknown"
        except FileNotFoundError:
            # Windows 10/11 & Server 2025 OS default when AllowOnlineID is absent is Disabled
            return "Disabled (Default)"
        except (PermissionError, OSError, ValueError, TypeError):
            return "Unknown"

    def get_remote_access_settings(self):
        global _remote_access_cache
        global run_all_clicked
        global single_check
        
        if _remote_access_cache is not None and not run_all_clicked and not single_check:
            return _remote_access_cache
        
        result = {
            "Remote Desktop": "Unknown",
            "Remote Registry": "Unknown",
            "Remote Assistance": "Unknown",
            "PowerShell Remoting": "Unknown",
            "FTP Service": "Unknown",
            "Rsync Service": "Unknown",
            "RPC Print Spooler": "Unknown",
            "PKU2U Authentication": "Unknown",
            "Bluetooth": "Unknown",
            "UPnPHost": "Unknown",
            "NetBIOS": "Unknown",
            "DCOM": "Unknown",
            "WinRM": "Unknown",
            "SMB1": "Unknown",
            "SMB2": "Unknown",
        }

        # --- Remote Desktop (RDP, honoring Group Policy overrides first) ---
        try:
            ts_gpo_path = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
            ts_local_path = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
            ts_rdp_tcp_path = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

            def _read_ts_val(val_name, local_path):
                gpo_val = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, ts_gpo_path, val_name)
                if gpo_val is not None:
                    return gpo_val, True
                loc_val = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, local_path, val_name)
                return loc_val, False

            f_deny, deny_from_gpo = _read_ts_val("fDenyTSConnections", ts_local_path)
            if f_deny is None:
                result["Remote Desktop"] = "Disabled"
            elif int(f_deny) != 0:
                result["Remote Desktop"] = "Disabled (Group Policy)" if deny_from_gpo else "Disabled"
            else:
                nla, nla_gpo = _read_ts_val("UserAuthentication", ts_rdp_tcp_path)
                min_enc, enc_gpo = _read_ts_val("MinEncryptionLevel", ts_rdp_tcp_path)
                sec_layer, _ = _read_ts_val("SecurityLayer", ts_rdp_tcp_path)
                from_gpo = deny_from_gpo or nla_gpo or enc_gpo

                if nla is None and min_enc is None:
                    verdict = "Enabled, Potentially Exposed (Configuration missing or insecure)"
                else:
                    nla_ok = (int(nla) == 1) if nla is not None else False
                    # Default MinEncryptionLevel is 2 (Client Compatible); SecurityLayer 0 = legacy RDP security
                    enc_ok = (int(min_enc) >= 2) if min_enc is not None else True
                    layer_ok = (int(sec_layer) != 0) if sec_layer is not None else True
                    if nla_ok and enc_ok and layer_ok:
                        verdict = (
                            "Enabled, Low Risk (Group Policy)"
                            if from_gpo
                            else "Enabled, Low Risk (Default settings)"
                        )
                    else:
                        verdict = "Enabled, Potentially Exposed (Without NLA or weak encryption)"
                result["Remote Desktop"] = verdict

        except PermissionError:
            result["Remote Desktop"] = "Unknown"
        except Exception:
            result["Remote Desktop"] = "Unknown"

        # --- SMB1 ---
        try:
            if is_admin():
                ps_smb1 = (
                    "Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | "
                    "Select-Object -ExpandProperty State"
                )
                output = subprocess.check_output(
                    [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_smb1],
                    shell=False, text=True, encoding="utf-8", timeout=20,
                    env=_safe_subproc_env(), creationflags=_CREATE_NO_WINDOW, startupinfo=_STARTUPINFO
                ).strip()

                out_l = output.lower()
                if out_l == "enabled":
                    verdict = "Enabled, High Risk"  # SMB1 enabled → insecure
                elif out_l.startswith("disabled"):
                    verdict = "Disabled"  # Covers Disabled and DisabledWithPayloadRemoved
                else:
                    verdict = output or "Unknown"
            else:
                # Non-admin fallback without requiring DISM elevation
                srv_smb1 = _read_reg_value(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                    "SMB1",
                )
                mrx_start = _read_reg_value(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\mrxsmb10",
                    "Start",
                )
                mrx_enabled = False
                try:
                    mrx_enabled = mrx_start is not None and int(mrx_start) in (0, 1, 2, 3)
                except (TypeError, ValueError):
                    mrx_enabled = False

                if srv_smb1 == 1 or mrx_enabled:
                    verdict = "Enabled, High Risk"
                else:
                    verdict = "Disabled"

            result["SMB1"] = verdict

        except subprocess.CalledProcessError:
            result["SMB1"] = "Unknown"
        except Exception:
            result["SMB1"] = "Unknown"

        # --- SMB2 (with non-admin registry fallback + SMB Client signing check) ---
        try:
            result["SMB2"] = "Unknown"
            data = {}
            try:
                ps_smb2 = (
                    "$svc = Get-Service -Name LanmanServer -ErrorAction SilentlyContinue; "
                    "$cfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue | "
                    "Select-Object EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, "
                    "EncryptData, RejectUnencryptedAccess, EnableStrictNameChecking, "
                    "EnableAuthenticateUserSharing, NullSessionShares, NullSessionPipes, "
                    "SmbServerNameHardeningLevel; "
                    "$reg = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' "
                    "-ErrorAction SilentlyContinue; "
                    "[PSCustomObject]@{"
                    "Service = if ($svc) { @{ Status = $svc.Status.ToString(); StartType = $svc.StartType.ToString() } } else { $null }; "
                    "Config = $cfg; "
                    "RestrictNullSessAccess = if ($reg -and ($reg.PSObject.Properties.Name -contains 'restrictnullsessaccess')) { $reg.restrictnullsessaccess } else { $null }"
                    "} | ConvertTo-Json -Depth 3 -Compress"
                )
                output = subprocess.check_output(
                    [_system_exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps_smb2],
                    shell=False, text=True, encoding="utf-8", errors="replace",
                    timeout=10,
                    env=_safe_subproc_env(), creationflags=_CREATE_NO_WINDOW, startupinfo=_STARTUPINFO
                ).strip()
                data = json.loads(output) if output else {}
            except Exception:
                data = {}

            # Non-admin registry fallback when Get-SmbServerConfiguration returns null/denied
            if not isinstance(data, dict):
                data = {}
            if not isinstance(data.get("Service"), dict):
                try:
                    lm_svc = psutil.win_service_get("LanmanServer")
                    data["Service"] = {
                        "Status": str(lm_svc.status() or ""),
                        "StartType": str(lm_svc.start_type() or ""),
                    }
                except Exception:
                    data["Service"] = {}

            if not isinstance(data.get("Config"), dict) or data["Config"].get("EnableSMB2Protocol") is None:
                srv_params = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
                smb2_val = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "SMB2")
                req_sig = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "RequireSecuritySignature")
                enc_data = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "EncryptData")
                rej_unenc = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "RejectUnencryptedAccess")
                dis_strict = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "DisableStrictNameChecking")
                null_shares = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "NullSessionShares")
                restrict_null = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, srv_params, "restrictnullsessaccess")
                if data.get("RestrictNullSessAccess") is None and restrict_null is not None:
                    data["RestrictNullSessAccess"] = restrict_null

                data["Config"] = {
                    "EnableSMB2Protocol": True if smb2_val is None else (int(smb2_val) != 0),
                    "RequireSecuritySignature": (
                        bool(int(req_sig)) if req_sig is not None else is_domain_controller()
                    ),
                    "EncryptData": bool(int(enc_data)) if enc_data is not None else False,
                    "RejectUnencryptedAccess": True if rej_unenc is None else bool(int(rej_unenc)),
                    "EnableStrictNameChecking": True if dis_strict is None else (int(dis_strict) == 0),
                    "EnableAuthenticateUserSharing": False,
                    "NullSessionShares": null_shares if null_shares is not None else [],
                }

            # SMB Client signing (default-on in Win11 24H2-26H & Server 2025, Build >= 26100)
            cli_req_sig = _read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
                "RequireSecuritySignature",
            )
            if cli_req_sig is not None:
                data["ClientSigningRequired"] = bool(int(cli_req_sig))
            else:
                local_os = get_local_windows_info() or {}
                data["ClientSigningRequired"] = int(local_os.get("Build") or 0) >= 26100

            result["SMB2"] = self._evaluate_smb2_service_verdict(data)

        except Exception:
            result["SMB2"] = "Unknown"

        # --- Bluetooth ---
        result["Bluetooth"] = self.check_bluetooth()

        # --- DCOM (direct registry read including Ole\AppCompat KB5004442 hardening) ---
        try:
            reg_output = ""
            auth_output = ""
            harden_val = None

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Ole",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as ole_key:
                try:
                    val, _ = winreg.QueryValueEx(ole_key, "EnableDCOM")
                    reg_output = str(val).strip().upper()
                except FileNotFoundError:
                    reg_output = ""
                try:
                    val, _ = winreg.QueryValueEx(ole_key, "LegacyAuthenticationLevel")
                    auth_output = str(val).strip()
                except FileNotFoundError:
                    auth_output = ""

            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Ole\AppCompat",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as appcompat_key:
                    val, _ = winreg.QueryValueEx(
                        appcompat_key,
                        "RequireIntegrityActivationAuthenticationLevel",
                    )
                    harden_val = int(val)
            except (FileNotFoundError, OSError, ValueError, TypeError):
                harden_val = None

            # --- Check Windows Firewall profiles ---
            try:
                fw_status = self._get_firewall_profile_states()

                if len(fw_status) != 3 or any(
                    value not in ("true", "false") for value in fw_status
                ):
                    firewall_state = "Unknown"
                elif all(value == "true" for value in fw_status):
                    firewall_state = "Fully Enabled"
                elif all(value == "false" for value in fw_status):
                    firewall_state = "Fully Disabled"
                else:
                    firewall_state = "Partially Enabled"

            except (subprocess.SubprocessError, OSError):
                firewall_state = "Unknown"

            if reg_output == "Y":
                level_map = {
                    "1": "None (Dangerous)",
                    "2": "Connect",
                    "3": "Call",
                    "4": "Packet",
                    "5": "Packet Integrity (Safe)",
                    "6": "Packet Privacy (Best)"
                }
                auth_state = level_map.get(auth_output, "Unknown")

                # KB5004442: post-March-2023 Windows enforces DCOM hardening by default unless explicitly 0
                if harden_val == 1:
                    harden_state = "Enabled"
                elif harden_val == 0:
                    harden_state = "Disabled"
                else:
                    local_os = get_local_windows_info() or {}
                    os_build = int(local_os.get("Build") or 0)
                    harden_state = "Enabled" if os_build >= 19041 else "Unknown"

                # 🔹 Determine final verdict
                if auth_state in ["Packet Integrity (Safe)", "Packet Privacy (Best)"]:
                    reg_state = "Enabled, Low Risk (Secured authentication)"
                elif harden_state == "Enabled":
                    reg_state = "Enabled, Hardened by Patch"
                else:
                    # Weak authentication / no hardening → potentially dangerous
                    if firewall_state in ("Fully Enabled", "Partially Enabled"):
                        reg_state = "Enabled, Moderate Risk (Firewall On)"
                    elif firewall_state == "Fully Disabled":
                        reg_state = "Enabled, Potentially Dangerous (Firewall Off)"
                    else:
                        reg_state = "Enabled, Moderate Risk (Firewall Status Unknown)"

            elif reg_output == "N":
                reg_state = "Remote Disabled"  # ✅ safest option
            else:
                reg_state = "Unknown"

        except Exception:
            reg_state = "Unknown"

        result["DCOM"] = reg_state

        # --- NetBIOS ---
        try:
            output = _run_check_output(["ipconfig", "/all"], shell=False, timeout=10)

            result["NetBIOS"] = "Unknown"
            seen_netbios = []

            for line in output.splitlines():
                if "NetBIOS over Tcpip" in line:
                    status = line.split(":", 1)[-1].strip()
                    if status:
                        seen_netbios.append(status)

            if any(s.lower() == "enabled" for s in seen_netbios):
                result["NetBIOS"] = "Enabled, Legacy default"
            elif any(s.lower() == "disabled" for s in seen_netbios):
                result["NetBIOS"] = "Disabled"
            elif seen_netbios:
                result["NetBIOS"] = seen_netbios[0]

        except Exception:
            result["NetBIOS"] = "Unknown"

        # --- Remote Assistance ---
        try:
            key_path = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
                with winreg.OpenKey(hklm, key_path) as key:
                    ra_value, _ = winreg.QueryValueEx(key, "fAllowToGetHelp")
                    result["Remote Assistance"] = "Enabled, Moderate Risk" if ra_value == 1 else "Disabled"
        except FileNotFoundError:
            result["Remote Assistance"] = "Disabled"
        except PermissionError:
            result["Remote Assistance"] = "Unknown"
        except Exception:
            result["Remote Assistance"] = "Unknown"

        # --- PowerShell Remoting (WinRM) ---
        try:
            winrm_svc = self.check_winrm_service()
            if winrm_svc.get("status") == "Unknown":
                result["PowerShell Remoting"] = "Unknown"
            elif winrm_svc.get("status") != "Enabled" or not winrm_svc.get("running"):
                result["PowerShell Remoting"] = "Disabled"
            else:
                listeners_info = self.check_listeners()
                winrm_ports = self.check_ports()
                winrm_auth = self.check_auth()
                winrm_encrypted = self.check_encryption()
                server_default_safe = (
                    is_windows_server()
                    and not winrm_auth.get("Basic")
                    and bool(winrm_encrypted)
                )

                if listeners_info.get("http") or listeners_info.get("https"):
                    result["PowerShell Remoting"] = (
                        "Enabled, Moderate Risk (Server default)"
                        if server_default_safe
                        else "Enabled, Potentially Dangerous"
                    )
                elif listeners_info.get("unknown"):
                    # Non-admin fallback: inspect listening ports and WSMAN\WinRS registry policy
                    allow_shell = None
                    for reg_path in (
                        r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS",
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\WinRS",
                    ):
                        try:
                            with winreg.OpenKey(
                                winreg.HKEY_LOCAL_MACHINE,
                                reg_path,
                                0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                            ) as k:
                                val, _ = winreg.QueryValueEx(k, "AllowRemoteShellAccess")
                                allow_shell = int(val)
                                break
                        except (FileNotFoundError, OSError, ValueError, TypeError):
                            continue

                    if allow_shell == 0:
                        result["PowerShell Remoting"] = "Disabled"
                    elif winrm_ports:
                        result["PowerShell Remoting"] = (
                            "Enabled, Moderate Risk (Server default)"
                            if server_default_safe
                            else "Enabled, Potentially Dangerous"
                        )
                    else:
                        result["PowerShell Remoting"] = "Unknown"
                else:
                    result["PowerShell Remoting"] = "Disabled"

        except Exception:
            result["PowerShell Remoting"] = "Unknown"

        # --- RPC Print Spooler ---
        try:
            spooler_qc = _run(["sc", "qc", "Spooler"]).upper()
            spooler_query = _run(["sc", "query", "Spooler"]).upper()

            if not spooler_qc and not spooler_query:
                result["RPC Print Spooler"] = "Unknown"
            elif "DISABLED" in spooler_qc or "STOPPED" in spooler_query:
                result["RPC Print Spooler"] = "Disabled"
            else:
                # Check GPO disabling remote RPC endpoint (RegisterSpoolerRemoteRpcEndPoint == 2)
                remote_rpc_disabled = False
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Policies\Microsoft\Windows NT\Printers",
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                    ) as pk:
                        val, _ = winreg.QueryValueEx(pk, "RegisterSpoolerRemoteRpcEndPoint")
                        if int(val) == 2:
                            remote_rpc_disabled = True
                except (FileNotFoundError, OSError, ValueError, TypeError):
                    pass

                if remote_rpc_disabled:
                    verdict = "Disabled"
                else:
                    restrict_clients = 0
                    try:
                        with winreg.OpenKey(
                            winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Policies\Microsoft\Windows NT\Rpc",
                            0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                        ) as rk:
                            val, _ = winreg.QueryValueEx(rk, "RestrictRemoteClients")
                            restrict_clients = 1 if int(val) >= 1 else 0
                    except (FileNotFoundError, OSError, ValueError, TypeError):
                        restrict_clients = 0

                    # CVE-2021-1678: patched Windows defaults RpcAuthnLevelPrivacyEnabled to 1 when absent
                    privacy_enabled = None
                    try:
                        with winreg.OpenKey(
                            winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\Print",
                            0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                        ) as print_key:
                            val, _ = winreg.QueryValueEx(print_key, "RpcAuthnLevelPrivacyEnabled")
                            privacy_enabled = 1 if int(val) == 1 else 0
                    except (FileNotFoundError, OSError, ValueError, TypeError):
                        local_os = get_local_windows_info() or {}
                        os_build = int(local_os.get("Build") or 0)
                        privacy_enabled = 1 if os_build >= 19041 else 0

                    if restrict_clients == 1 and privacy_enabled == 1:
                        verdict = "Enabled, Low Risk (Restricted access)"
                    elif restrict_clients == 1 or privacy_enabled == 1:
                        verdict = "Enabled, Moderate Risk (Partially restricted)"
                    else:
                        verdict = "Enabled, Potentially Dangerous (Unrestricted network access)"

                result["RPC Print Spooler"] = verdict

        except Exception:
            result["RPC Print Spooler"] = "Unknown"

        # --- Rsync Service ---
        try:
            ps_script = (
                "$svc = Get-CimInstance Win32_Service "
                "-Filter \"Name='rsync'\" -ErrorAction Stop; "
                "if ($null -eq $svc) { 'Not Detected' } "
                "else { \"$($svc.State)|$($svc.StartMode)\" }"
            )

            output = subprocess.check_output(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_script,
                ],
                shell=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_safe_subproc_env(),
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip()

            if output == "Not Detected":
                result["Rsync Service"] = "Not Detected"

            elif "|" in output:
                state, start_mode = output.split("|", 1)

                if state == "Running":
                    result["Rsync Service"] = "Running"
                elif start_mode == "Disabled":
                    result["Rsync Service"] = "Disabled"
                elif state == "Stopped":
                    result["Rsync Service"] = "Stopped"
                else:
                    result["Rsync Service"] = "Unknown"

            else:
                result["Rsync Service"] = "Unknown"

        except (subprocess.SubprocessError, OSError):
            result["Rsync Service"] = "Unknown"

        except Exception:
            result["Rsync Service"] = "Unknown"

        # --- UPnP Service ---
        try:
            ps_script = (
                "$svc = Get-CimInstance Win32_Service "
                "-Filter \"Name='upnphost'\" -ErrorAction Stop; "
                "if ($null -eq $svc) { 'Not Detected' } "
                "else { \"$($svc.State)|$($svc.StartMode)\" }"
            )

            output = subprocess.check_output(
                [
                    _system_exe("powershell.exe"),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_script,
                ],
                shell=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_safe_subproc_env(),
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            ).strip()

            if output == "Not Detected":
                result["UPnPHost"] = "Not Detected"

            elif "|" in output:
                state, start_mode = output.split("|", 1)

                if state == "Running":
                    result["UPnPHost"] = "Running, Moderate Risk"
                elif start_mode == "Disabled":
                    result["UPnPHost"] = "Disabled"
                elif state == "Stopped":
                    result["UPnPHost"] = "Stopped"
                else:
                    result["UPnPHost"] = "Unknown"
            else:
                result["UPnPHost"] = "Unknown"

        except (subprocess.SubprocessError, OSError):
            result["UPnPHost"] = "Unknown"

        except Exception:
            result["UPnPHost"] = "Unknown"

        # --- Remote Registry ---
        try:
            # --- Check RemoteRegistry service startup type ---
            config_output = _run_check_output(
                ["sc", "qc", "RemoteRegistry"],
                shell=False,
                stderr=subprocess.DEVNULL,
                timeout=10,
            ).lower()

            if "start_type" not in config_output:
                reg_state = "Unknown"

            elif "disabled" in config_output:
                reg_state = "Disabled"

            elif "auto_start" in config_output or "demand_start" in config_output:
                # --- Check whether the service is currently running ---
                try:
                    state_output = _run_check_output(
                        ["sc", "query", "RemoteRegistry"],
                        shell=False,
                        stderr=subprocess.DEVNULL,
                        timeout=10,
                    ).lower()

                    if "running" in state_output:
                        service_running = True
                    elif "stopped" in state_output:
                        service_running = False
                    else:
                        service_running = None

                except Exception:
                    service_running = None

                # --- Check all Windows Firewall profiles ---
                try:
                    fw_status = self._get_firewall_profile_states()

                    if (
                        len(fw_status) == 3
                        and all(value in ("true", "false") for value in fw_status)
                    ):
                        firewall_on = all(value == "true" for value in fw_status)
                    else:
                        firewall_on = None

                except Exception:
                    firewall_on = None

                # --- Determine final verdict ---
                if service_running is False:
                    reg_state = "Enabled, Low Risk (Service stopped)"

                elif service_running is None:
                    reg_state = "Enabled, Unknown (Service state unavailable)"

                elif firewall_on is True:
                    reg_state = "Enabled, Moderate Risk (Firewall On)"

                elif firewall_on is False:
                    reg_state = "Enabled, Potentially Dangerous"

                else:
                    reg_state = "Enabled, Potentially Dangerous"

            else:
                reg_state = "Unknown"

        except (subprocess.SubprocessError, OSError, Exception):
            reg_state = "Unknown"

        result["Remote Registry"] = reg_state

        # --- FTP Service ---
        try:
            service_state = None
            ftp_detected = False
            ftp_port = None
            custom_ftp_port = None
            sftp = False
            tftp_detected = False
            ftp_service_pids = set()
            sshd_running = False
            pid_service_counts = {}

            # 1. Known FTP & SSH services via psutil (in-process, locale-independent)
            try:
                for svc in psutil.win_service_iter():
                    try:
                        svc_name = (svc.name() or "").lower()
                        svc_status = (svc.status() or "").lower()
                        svc_pid = svc.pid()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        continue

                    if svc_pid:
                        pid_service_counts[svc_pid] = pid_service_counts.get(svc_pid, 0) + 1

                    if "ftpsvc" in svc_name or "filezilla" in svc_name:
                        ftp_detected = True
                        if svc_status == "running":
                            service_state = "Running"
                            if svc_pid:
                                ftp_service_pids.add(svc_pid)
                        elif svc_status == "stopped" and service_state is None:
                            service_state = "Stopped"
                    elif svc_name == "sshd" and svc_status == "running":
                        sshd_running = True
            except Exception:
                pass

            # 2. FileZilla process detection (also captures PID for custom port check)
            try:
                for proc in psutil.process_iter(["pid", "name"]):
                    try:
                        pname = (proc.info.get("name") or "").lower()
                        if pname == "filezilla server.exe":
                            ftp_detected = True
                            service_state = "Running"
                            if proc.pid:
                                ftp_service_pids.add(proc.pid)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
            except Exception:
                pass

            # 3. TCP port detection via psutil (FTP 21, FTPS 990, SFTP 22, and custom FTP service ports)
            tcp_conns_ok = False
            try:
                tcp_conns = psutil.net_connections(kind="tcp")
                tcp_conns_ok = True
                for conn in tcp_conns:
                    if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                        continue
                    port = conn.laddr.port
                    if port in (21, 990):
                        if ftp_port is None or port == 21:
                            ftp_port = port
                        ftp_detected = True
                        service_state = "Running"
                    elif port == 22 and sshd_running:
                        sftp = True
                    elif (
                        conn.pid
                        and conn.pid in ftp_service_pids
                        and pid_service_counts.get(conn.pid, 1) <= 1
                        and 0 < port < 49152
                    ):
                        if custom_ftp_port is None or port < custom_ftp_port:
                            custom_ftp_port = port
            except Exception:
                tcp_conns_ok = False

            # 4. TFTP detection (UDP port 69 + known TFTP process)
            try:
                tftp_names = {
                    "tftpd.exe",
                    "tftpserver.exe",
                    "tftpsrv.exe",
                    "solarwinds tftp server.exe",
                }
                for conn in psutil.net_connections(kind="udp"):
                    if not conn.laddr or conn.laddr.port != 69 or not conn.pid:
                        continue
                    try:
                        if (psutil.Process(conn.pid).name() or "").lower() in tftp_names:
                            tftp_detected = True
                            break
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        continue
            except Exception:
                pass

            # 5. Final normalization (evaluate active listeners/running services BEFORE stopped)
            if ftp_detected and ftp_port == 21:
                result["FTP Service"] = (
                    "Running, Potentially Exposed (FTP Port 21)"
                )

            elif sftp:
                result["FTP Service"] = (
                    "Running, Potentially Exposed (SSH/SFTP Port 22)"
                )

            elif ftp_detected and ftp_port == 990:
                result["FTP Service"] = (
                    "Running, Potentially Exposed (FTPS Port 990)"
                )

            elif tftp_detected:
                result["FTP Service"] = (
                    "Running, Potentially Exposed (TFTP Port 69)"
                )

            elif ftp_detected and custom_ftp_port:
                result["FTP Service"] = (
                    f"Running, Potentially Exposed (FTP Port {custom_ftp_port})"
                )

            elif ftp_detected and service_state == "Running":
                if tcp_conns_ok:
                    result["FTP Service"] = "Running, No Active Listener"
                else:
                    result["FTP Service"] = "Running, Unknown Port"

            elif ftp_detected and service_state == "Stopped":
                result["FTP Service"] = "Stopped"

            else:
                result["FTP Service"] = "Not Detected"

        except Exception:
            result["FTP Service"] = "Unknown"
        
        # --- WinRM ---
        winrm_data = self.audit_winrm()         # run full WinRM audit
        result["WinRM"] = winrm_data["verdict"]

        # --- PKU2U Authentication ---
        result["PKU2U Authentication"] = self.check_pku2u()

        _remote_access_cache = result
        
        return _remote_access_cache

    def format_remote_access_settings(self, settings):
        """Formats remote access settings as a wide, spaced 98-char table with row separators."""
        if not isinstance(settings, dict) or not settings:
            return "\n    None Detected"

        w_set, w_stat, w_det = 30, 24, 36
        gap = "    "
        total_w = w_set + len(gap) + w_stat + len(gap) + w_det  # 98 chars
        sep = " " + ("–" * total_w)

        def _clip(text, width):
            s = str(text or "Unknown").strip() or "Unknown"
            return s if len(s) <= width else s[: max(1, width - 3)].rstrip() + "..."

        rows = []
        for key, value in settings.items():
            val_str = str(value or "Unknown").strip()

            if val_str.startswith("Enabled, "):
                status = "Enabled"
                details = val_str[len("Enabled, "):].strip() or "–"
            elif val_str.startswith("Running, "):
                status = "Running"
                details = val_str[len("Running, "):].strip() or "–"
            elif val_str.startswith("Remote Disabled"):
                status = "Disabled"
                details = "Remote disabled"
            elif val_str.startswith("Disabled"):
                status = "Disabled"
                details = val_str[len("Disabled"):].strip(" ,()") or "–"
            else:
                status = val_str or "Unknown"
                details = "–"

            val_l = val_str.lower()
            is_bad_remote = (
                "high risk" in val_l
                or "potentially dangerous" in val_l
                or "potentially exposed" in val_l
                or "exposure detected" in val_l
                or (key == "Bluetooth" and val_l.startswith("enabled, moderate risk"))
            )
            if is_bad_remote:
                status = f"[!] {status}"

            rows.append((key, status, details))

        if not rows:
            return "\n    None Detected"

        lines = [
            "",
            f" {'Setting':<{w_set}}{gap}{'Status':<{w_stat}}{gap}{'Details':<{w_det}}".rstrip(),
            sep,
        ]

        cont_prefix = " " + (" " * w_set) + gap + (" " * w_stat) + gap
        for idx, (key, status, details) in enumerate(rows):
            k_col = _clip(key, w_set) if key else ""
            s_col = _clip(status, w_stat)
            d_text = str(details or "–").strip() or "–"
            wrapped = textwrap.wrap(d_text, width=w_det, break_long_words=True, break_on_hyphens=False) or ["–"]
            lines.append(f" {k_col:<{w_set}}{gap}{s_col:<{w_stat}}{gap}{wrapped[0]}".rstrip())
            for cont in wrapped[1:]:
                lines.append(f"{cont_prefix}{cont}".rstrip())
            if idx < len(rows) - 1 and rows[idx + 1][0]:
                lines.append(sep)

        return "\n".join(lines)

    def show_remote_access_settings(self):
        raw = self.get_remote_access_settings()            # collect raw data
        formatted = self.format_remote_access_settings(raw)  # format it for display
        return formatted  # only show formatted output

# ===== Domain Settings =====
class DomainSettings:

    @staticmethod
    def _format_illustration(data):
        """Build a compact Option 1 identity and trust flow diagram."""
        def _short(text, max_len):
            s = str(text or "Unknown").strip() or "Unknown"
            return s if len(s) <= max_len else s[: max(1, max_len - 3)].rstrip() + "..."

        def _count_enabled(raw_users):
            items = [str(u).strip() for u in (raw_users or []) if str(u).strip()]
            if not items:
                return 0, False
            tagged = any(
                "(enabled)" in u.lower() or "(disabled)" in u.lower()
                for u in items
            )
            if tagged:
                return sum(1 for u in items if "(enabled)" in u.lower()), True
            return len(items), False

        aff_type = str(data.get("Type") or "Unknown").strip() or "Unknown"
        aff_name = str(data.get("Name") or "–").strip() or "–"
        hostname = str(data.get("Hostname") or "Unknown").strip() or "Unknown"
        domain_role = str(data.get("Domain Role") or "Unknown").strip() or "Unknown"
        current_user = str(data.get("Current User") or "Unknown").strip() or "Unknown"

        priv_cnt, priv_tagged = _count_enabled(data.get("Privileged Users", []))
        reg_cnt, reg_tagged = _count_enabled(data.get("Regular Users", []))
        acct_suffix = " (Enabled)" if (priv_tagged or reg_tagged) else ""
        acct_summary = f"{priv_cnt} Priv / {reg_cnt} Reg{acct_suffix}"

        laps_raw = str(data.get("LAPS Status") or data.get("LAPS") or "Not Detected").strip()
        laps_status = laps_raw.split("(", 1)[0].strip() if "(" in laps_raw else (laps_raw or "Not Detected")

        ntlm_raw = str(data.get("NTLM Policy") or "Unknown").strip()
        ntlm_status = ntlm_raw.split(",", 1)[0].strip() if "," in ntlm_raw else (ntlm_raw or "Unknown")

        ntp_raw = str(data.get("NTP") or "Unknown").strip() or "Unknown"
        ntp_l = ntp_raw.lower()
        if "running" in ntp_l:
            ntp_status = "Running"
        elif "stopped" in ntp_l:
            ntp_status = "Stopped"
        elif "disabled" in ntp_l:
            ntp_status = "Disabled"
        else:
            ntp_status = _short(ntp_raw, 16)

        aff_l = aff_type.lower()
        if "hybrid" in aff_l:
            authority = "Hybrid AD / Entra ID"
            edge_tag = f"Hybrid: {_short(aff_name, 16)}" if aff_name != "–" else "Hybrid"
        elif "azure" in aff_l or "entra" in aff_l:
            authority = "Entra ID"
            edge_tag = f"Entra ID: {_short(aff_name, 16)}" if aff_name != "–" else "Entra ID"
        elif "domain" in aff_l:
            authority = "Active Directory"
            edge_tag = f"Domain: {_short(aff_name, 18)}" if aff_name != "–" else "Domain"
        elif "workgroup" in aff_l:
            authority = "Local SAM"
            edge_tag = f"Workgroup: {_short(aff_name, 16)}" if aff_name != "–" else "Workgroup"
        else:
            authority = "Local Authority"
            edge_tag = _short(aff_type, 20)

        user_label = _short(current_user, 22)
        host_label = _short(hostname, 18)
        role_short = _short(domain_role, 26)

        ntlm_l = ntlm_status.lower()
        prefix = f"   [ {user_label} ] ---> "
        pad = " " * len(prefix)

        if any(tok in ntlm_l for tok in ("critical", "warning", "exposed", "weak")):
            arrow = f"--! ( {edge_tag} ) !-->"
            ctrl_line = f"{pad}└─ Alert: NTLM {ntlm_status} | LAPS: {laps_status} | NTP: {ntp_status}"
        elif "strong" in ntlm_l:
            arrow = f"===( {edge_tag} )===>"
            ctrl_line = f"{pad}└─ LAPS: {laps_status} | NTLM: {ntlm_status} | NTP: {ntp_status}"
        else:
            arrow = f"---( {edge_tag} )--->"
            ctrl_line = f"{pad}└─ LAPS: {laps_status} | NTLM: {ntlm_status} | NTP: {ntp_status}"

        return "\n".join([
            " Diagram:",
            f"{prefix}[ {host_label} ] {arrow} [ {authority} ]",
            f"{pad}├─ Role: {role_short} | Accounts: {acct_summary}",
            ctrl_line,
        ])

    def format_domain_settings(self, data):
        """Format domain/workgroup identity and security posture as a wide 98-char table."""
        if not isinstance(data, dict) or not data:
            return "\n    None Detected"

        w_set, w_stat, w_det = 30, 24, 36
        gap = "    "
        total_w = w_set + len(gap) + w_stat + len(gap) + w_det  # 98 chars
        sep = " " + ("–" * total_w)

        def _clip(text, width):
            s = str(text or "Unknown").strip() or "Unknown"
            return s if len(s) <= width else s[: max(1, width - 3)].rstrip() + "..."

        def _summarize_users(raw_users):
            items = [str(u).strip() for u in (raw_users or []) if str(u).strip()]
            if not items:
                return "None", ["–"]
            en = sum(1 for u in items if "(enabled)" in u.lower())
            dis = sum(1 for u in items if "(disabled)" in u.lower())
            # Show Enabled accounts first, then alphabetical
            ordered = sorted(
                items,
                key=lambda u: (0 if "(enabled)" in u.lower() else 1, u.lower()),
            )
            if en > 0 or dis > 0:
                status = f"{en} Enabled / {dis} Disabled"
            else:
                noun = "Account" if len(items) == 1 else "Accounts"
                status = f"{len(items)} {noun}"
            return status, ordered

        aff_type = str(data.get("Type") or "Unknown").strip() or "Unknown"
        aff_name = str(data.get("Name") or "–").strip() or "–"
        hostname = str(data.get("Hostname") or "Unknown").strip() or "Unknown"
        domain_role = str(data.get("Domain Role") or "–").strip() or "–"
        current_user = str(data.get("Current User") or "Unknown").strip() or "Unknown"

        priv_status, priv_list = _summarize_users(data.get("Privileged Users", []))
        reg_status, reg_list = _summarize_users(data.get("Regular Users", []))

        laps_raw = str(data.get("LAPS Status") or data.get("LAPS") or "Not Detected").strip()
        if "(" in laps_raw and ")" in laps_raw:
            laps_status, laps_rem = laps_raw.split("(", 1)
            laps_status = laps_status.strip() or "Unknown"
            laps_details = laps_rem.rsplit(")", 1)[0].strip() or "–"
        else:
            laps_status = laps_raw or "Not Detected"
            laps_details = "–"

        ntlm_raw = str(data.get("NTLM Policy") or "Unknown").strip()
        if "," in ntlm_raw:
            ntlm_status, ntlm_details = (p.strip() for p in ntlm_raw.split(",", 1))
            ntlm_status = ntlm_status or "Unknown"
            ntlm_details = ntlm_details or "–"
        else:
            ntlm_status = ntlm_raw or "Unknown"
            ntlm_details = "–"

        ntp_raw = str(data.get("NTP") or "Unknown").strip() or "Unknown"
        ntp_l = ntp_raw.lower()
        if "running" in ntp_l:
            ntp_status, ntp_details = "Running", ntp_raw
        elif "stopped" in ntp_l:
            ntp_status, ntp_details = "Stopped", ntp_raw
        elif "disabled" in ntp_l:
            ntp_status, ntp_details = "Disabled", ntp_raw
        else:
            ntp_status, ntp_details = ntp_raw, "–"

        if laps_status in ("Not Detected", "Disabled") and not is_domain_controller():
            laps_status = f"[!] {laps_status}"

        ntlm_st_l = ntlm_status.lower()
        if ntlm_st_l in ("weak", "critical", "warning", "insecure", "high risk") or ntlm_st_l.startswith(
            ("weak", "critical", "warning")
        ):
            ntlm_status = f"[!] {ntlm_status}"

        if ntp_status in ("Stopped", "Disabled"):
            ntp_status = f"[!] {ntp_status}"

        rows = [
            ("Affiliation", aff_type, [aff_name]),
            ("Hostname", hostname, [domain_role]),
            ("Current User", current_user, ["Active session"]),
            ("Privileged Users", priv_status, priv_list),
            ("Regular Users", reg_status, reg_list),
            ("LAPS Protection", laps_status, [laps_details]),
            ("NTLM Policy", ntlm_status, [ntlm_details]),
            ("Time Sync (NTP)", ntp_status, [ntp_details]),
        ]

        lines = [
            "",
            f" {'Setting':<{w_set}}{gap}{'Status':<{w_stat}}{gap}{'Details':<{w_det}}".rstrip(),
            sep,
        ]

        cont_prefix = " " + (" " * w_set) + gap + (" " * w_stat) + gap
        for idx, (setting, status, detail_items) in enumerate(rows):
            s_col = _clip(setting, w_set)
            st_col = _clip(status, w_stat)

            wrapped_lines = []
            for d_item in detail_items:
                d_txt = str(d_item or "–").strip() or "–"
                w_parts = textwrap.wrap(d_txt, width=w_det, break_long_words=True, break_on_hyphens=False) or ["–"]
                wrapped_lines.extend(w_parts)
            if not wrapped_lines:
                wrapped_lines = ["–"]

            lines.append(f" {s_col:<{w_set}}{gap}{st_col:<{w_stat}}{gap}{wrapped_lines[0]}".rstrip())
            for cont in wrapped_lines[1:]:
                lines.append(f"{cont_prefix}{cont}".rstrip())
            if idx < len(rows) - 1:
                lines.append(sep)

        lines.append(sep)
        lines.append(self._format_illustration(data))

        return "\n".join(lines)

    def show_domain_settings(self):
        raw = get_domain_settings()            # collect raw data
        formatted = self.format_domain_settings(raw)  # format it for display
        return formatted  # only show formatted output

# ===== Password Policy =====
class PasswordPolicy:

    @staticmethod
    def _safe_int(value):
        """Convert a value to int without raising an exception."""
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _is_timeq_forever(value):
        """Check the Windows TIMEQ_FOREVER value."""
        try:
            return int(value) in (-1, 0xFFFFFFFF)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _query_domain_complexity():
        """
        Read the default Active Directory domain password complexity setting.

        This does not evaluate fine-grained password policies (FGPP).
        Returns True, False, or 'Unknown'.
        """
        com_initialized = False
        try:
            import gc
            import win32com.client

            try:
                pythoncom.CoInitialize()
                com_initialized = True
            except pythoncom.com_error as ce:
                # RPC_E_CHANGED_MODE: thread already initialized with another apartment model
                if ce.hresult != -2147417850:
                    raise

            def _read_adsi():
                root_dse = win32com.client.GetObject("LDAP://RootDSE")
                naming_context = root_dse.Get("defaultNamingContext")

                if not naming_context:
                    return "Unknown"

                domain = win32com.client.GetObject(f"LDAP://{naming_context}")
                pwd_properties = int(domain.Get("pwdProperties"))

                # ADS_UF_PASSWD_COMPLEX = 0x00000001
                return bool(pwd_properties & 0x00000001)

            return _read_adsi()

        except Exception:
            return "Unknown"
        finally:
            if com_initialized:
                try:
                    # Release COM wrappers before CoUninitialize() tears down the apartment
                    gc.collect()
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    @staticmethod
    def _query_local_complexity():
        """
        Read local PasswordComplexity via secedit when running elevated.
        Returns True, False, or 'Unknown'.
        """
        if not is_admin():
            return "Unknown"

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                inf_path = os.path.join(tmpdir, "secpol.inf")
                proc = subprocess.run(
                    [
                        _system_exe("secedit.exe"),
                        "/export",
                        "/cfg",
                        inf_path,
                        "/areas",
                        "SECURITYPOLICY",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    env=_safe_subproc_env(),
                    creationflags=_CREATE_NO_WINDOW,
                    startupinfo=_STARTUPINFO,
                )
                if proc.returncode == 0 and os.path.exists(inf_path):
                    with open(inf_path, "r", encoding="utf-16", errors="replace") as f:
                        for line in f:
                            if line.strip().lower().startswith("passwordcomplexity"):
                                val = line.split("=", 1)[-1].strip()
                                if val in ("0", "1"):
                                    return val == "1"
        except Exception:
            pass

        return "Unknown"

    @staticmethod
    def _check_windows_hello_pin():
        """
        Check whether Windows Hello (PIN / Biometrics) is active for the current user.
        Works without administrator privileges using read-only HKLM registry keys.
        Returns (is_active: bool, display_status: str).
        """
        if is_windows_server():
            return False, "N/A (Windows Server)"
        try:
            import win32api
            import win32con

            tok = win32security.OpenProcessToken(
                win32api.GetCurrentProcess(),
                win32con.TOKEN_QUERY,
            )
            try:
                user_sid = win32security.ConvertSidToStringSid(
                    win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
                )
            finally:
                try:
                    win32api.CloseHandle(tok)
                except Exception:
                    pass

            if not user_sid:
                return False, "Unknown"

            factors = []

            # --- Windows Hello PIN (NGC Credential Provider / LogonUI NgcPin) ---
            pin_active = False
            try:
                ngc_key_path = (
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication"
                    rf"\Credential Providers\{{D6886603-9D2F-4EB2-B667-1971041FA96B}}\{user_sid}"
                )
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    ngc_key_path,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    val, _ = winreg.QueryValueEx(k, "LogonCredsAvailable")
                    if int(val) == 1:
                        pin_active = True
            except (FileNotFoundError, OSError, ValueError, TypeError):
                pass

            if not pin_active:
                try:
                    pin_cred_path = (
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication"
                        rf"\LogonUI\NgcPin\Credentials\{user_sid}"
                    )
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        pin_cred_path,
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                    ) as k:
                        val, _ = winreg.QueryValueEx(k, "EncryptedPassword")
                        if val:
                            pin_active = True
                except (FileNotFoundError, OSError, ValueError, TypeError):
                    pass

            if pin_active:
                factors.append("PIN")

            # --- Windows Hello Biometrics (WinBio EnrolledFactors bitmask) ---
            try:
                bio_key_path = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\WinBio\AccountInfo\{user_sid}"
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    bio_key_path,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    val, _ = winreg.QueryValueEx(k, "EnrolledFactors")
                    mask = int(val)
                    if mask > 0:
                        bio_found = False
                        if mask & 0x02:
                            factors.append("Face")
                            bio_found = True
                        if mask & 0x08:
                            factors.append("Fingerprint")
                            bio_found = True
                        if mask & 0x10:
                            factors.append("Iris")
                            bio_found = True
                        if not bio_found:
                            factors.append("Biometrics")
            except (FileNotFoundError, OSError, ValueError, TypeError):
                pass

            if factors:
                return True, f"Enabled ({', '.join(factors)})"
            if is_shadow_admin_profile():
                return False, "Not Configured (Isolated Admin Profile)"
            return False, "Not Configured"
        except Exception:
            return False, "Unknown"

    # --- Main password policy checker ---
    def get_password_policy_nonadmin(self, use_cache=True):
        """
        Retrieve password policy information without requiring
        administrator privileges.

        Uses Windows NetAPI, ADSI/LDAP for domain complexity, and
        secedit (when elevated) for local complexity.
        Unavailable information is reported as Unknown.
        """
        global _password_policy_cache
        global run_all_clicked
        global single_check

        if (
            use_cache
            and _password_policy_cache is not None
            and not run_all_clicked
            and not single_check
        ):
            return _password_policy_cache

        result = {
            "Policy Affiliation": "Unknown",
            "Password History": "Unknown",
            "Password MinLength": None,
            "Password Complexity": "Unknown",
            "Password Required": "Unknown",
            "Password Expires": "Unknown",
            "Lockout Threshold": "Unknown",
            "Lockout Duration": "Unknown",
            "Lockout Observed": "Unknown",
            "LAPS": "Unknown",
            "Windows Hello / PIN": "Unknown",
            "Verdict": "Unknown",
        }

        # --- Domain / workgroup / Entra / local ---
        try:
            domain_info = get_domain_settings()
            if not isinstance(domain_info, dict):
                domain_info = {}
        except Exception:
            domain_info = {}

        ptype = domain_info.get("Type")
        name = domain_info.get("Name")
        is_domain_joined = ptype in ("Domain", "Hybrid Azure AD")

        if ptype in ("Domain", "Workgroup", "Hybrid Azure AD", "Azure AD"):
            result["Policy Affiliation"] = f"{ptype} ({name})" if name else ptype
        else:
            result["Policy Affiliation"] = "Local"

        # --- LAPS (reuse get_domain_settings result when available) ---
        cached_laps = domain_info.get("LAPS")
        if is_domain_controller():
            result["LAPS"] = "N/A (Domain Controller)"
        elif cached_laps in ("Enabled", "Disabled", "Not Detected", "Unknown") or (
            isinstance(cached_laps, str) and cached_laps.startswith("N/A")
        ):
            result["LAPS"] = cached_laps
        else:
            try:
                installed, enabled = _check_laps()
                if installed is True and enabled is True:
                    result["LAPS"] = "Enabled"
                elif installed is True and enabled is False:
                    result["LAPS"] = "Disabled"
                elif installed is False:
                    result["LAPS"] = "Not Detected"
                else:
                    result["LAPS"] = "Unknown"
            except Exception:
                result["LAPS"] = "Unknown"

        # --- Determine the correct policy server ---
        on_dc = is_domain_controller()
        target_server = None
        if is_domain_joined:
            if on_dc:
                # On a Domain Controller, local SAM/AD IS the domain policy authority (pass None).
                target_server = None
            else:
                target_server = _ds_get_dc_name(None)
                if not target_server:
                    try:
                        target_server = win32net.NetGetDCName(None, None)
                    except Exception:
                        target_server = None

        # Never fall back to local policy on a member machine when domain DC lookup fails.
        if is_domain_joined and not on_dc and not target_server:
            policy_servers = []
        else:
            policy_servers = [target_server]

        # --- Password history, minimum length and expiration age ---
        max_password_age = None

        for server in policy_servers:
            try:
                policy = win32net.NetUserModalsGet(server, 0)
                if not isinstance(policy, dict):
                    continue

                history = self._safe_int(policy.get("password_hist_len"))
                if history is not None and history >= 0:
                    result["Password History"] = (
                        "Not Enforced" if history == 0 else f"Last {history} Enforced"
                    )

                min_length = self._safe_int(policy.get("min_passwd_len"))
                if min_length is not None and min_length >= 0:
                    result["Password MinLength"] = min_length

                max_password_age = self._safe_int(policy.get("max_passwd_age"))
                break
            except Exception:
                continue

        # --- Lockout policy ---
        for server in policy_servers:
            try:
                lockout = win32net.NetUserModalsGet(server, 3)
                if not isinstance(lockout, dict):
                    continue

                threshold = self._safe_int(lockout.get("lockout_threshold"))
                duration = self._safe_int(lockout.get("lockout_duration"))

                if threshold is not None and threshold >= 0:
                    result["Lockout Threshold"] = str(threshold)
                    result["Lockout Observed"] = "Yes" if threshold > 0 else "No"

                    if threshold == 0:
                        result["Lockout Duration"] = "Not Applicable"
                    elif duration == 0 or self._is_timeq_forever(duration):
                        result["Lockout Duration"] = "Until Admin Unlocks"
                    elif duration is not None and duration > 0:
                        if duration % 60 == 0:
                            result["Lockout Duration"] = f"{duration // 60} minutes"
                        else:
                            result["Lockout Duration"] = f"{duration} seconds"

                break
            except Exception:
                continue

        # --- Password complexity ---
        if is_domain_joined:
            result["Password Complexity"] = self._query_domain_complexity()
        else:
            result["Password Complexity"] = self._query_local_complexity()

        # --- Determine whether the current account is local or domain ---
        username = getpass.getuser()
        user_domain = os.environ.get("USERDOMAIN", "").strip()
        computer_name = os.environ.get("COMPUTERNAME", "").strip()

        account_server = None
        account_username = username
        acct_domain = user_domain

        if "\\" in username:
            acct_domain, account_username = username.split("\\", 1)
            acct_domain = acct_domain.strip()

        is_local_account = (
            not acct_domain
            or (computer_name and acct_domain.casefold() == computer_name.casefold())
        )
        is_cloud_account = acct_domain.casefold() in ("azuread", "microsoftaccount")

        if is_local_account:
            account_server = None
            account_query_allowed = True
        elif is_domain_joined and not is_cloud_account:
            if on_dc and (not name or acct_domain.casefold() == name.split(".")[0].casefold()):
                account_server = None
                account_query_allowed = True
            else:
                account_server = _ds_get_dc_name(acct_domain)
                if not account_server:
                    try:
                        account_server = win32net.NetGetDCName(None, acct_domain)
                    except Exception:
                        account_server = target_server
                account_query_allowed = bool(account_server) or on_dc
        else:
            account_query_allowed = False

        # --- Current user's account information ---
        if account_query_allowed and account_username:
            try:
                user_info = win32net.NetUserGetInfo(
                    account_server,
                    account_username,
                    2,
                )
                flags = self._safe_int(user_info.get("flags"))

                if flags is not None:
                    if flags & win32netcon.UF_PASSWD_NOTREQD:
                        result["Password Required"] = "No"
                    else:
                        result["Password Required"] = "Yes"

                    account_never_expires = bool(
                        flags & win32netcon.UF_DONT_EXPIRE_PASSWD
                    )

                    if account_never_expires:
                        result["Password Expires"] = "No"
                    elif max_password_age == 0 or self._is_timeq_forever(max_password_age):
                        result["Password Expires"] = "No"
                    elif max_password_age is not None and max_password_age > 0:
                        result["Password Expires"] = "Yes"
            except Exception:
                pass

        # --- Windows Hello / PIN ---
        hello_active, result["Windows Hello / PIN"] = self._check_windows_hello_pin()

        # --- Verdict ---
        min_length = result["Password MinLength"]
        complexity = result["Password Complexity"]
        required = result["Password Required"]
        lockout = result["Lockout Observed"]

        if required == "No":
            # Keep blank-password accounts Weak even if Windows Hello / PIN is set
            result["Verdict"] = "Weak"
        elif required == "Yes":
            if min_length is None or min_length < 0:
                result["Verdict"] = "Unknown"
            elif min_length < 8:
                result["Verdict"] = "Moderate" if hello_active else "Weak"
            elif complexity is False:
                result["Verdict"] = "Moderate" if hello_active else "Weak"
            elif complexity == "Unknown":
                result["Verdict"] = "Moderate" if (lockout == "Yes" or hello_active) else "Unknown"
            elif complexity is True:
                if lockout == "Yes":
                    result["Verdict"] = "Strong"
                elif lockout == "No":
                    result["Verdict"] = "Moderate"
                else:
                    result["Verdict"] = "Unknown"
        elif is_cloud_account:
            # Cloud-backed Entra ID / Microsoft Accounts enforce credentials externally; evaluate concrete local signals
            if hello_active and lockout == "Yes":
                result["Verdict"] = "Strong"
            elif hello_active or (min_length is not None and min_length >= 8 and lockout == "Yes"):
                result["Verdict"] = "Moderate"
            elif min_length is not None and 0 <= min_length < 8 and not hello_active:
                result["Verdict"] = "Weak"
            else:
                result["Verdict"] = "Unknown"
        else:
            result["Verdict"] = "Unknown"

        if use_cache:
            _password_policy_cache = result
        return result

    @staticmethod
    def _format_illustration(policy):
        """Build a compact monospace sign-in flow diagram describing the password policy state."""
        if not isinstance(policy, dict):
            policy = {}

        raw_aff = str(policy.get("Policy Affiliation") or "Local").strip() or "Local"
        target = raw_aff if len(raw_aff) <= 24 else raw_aff[:21].rstrip() + "..."

        min_len = policy.get("Password MinLength")
        has_min_len = isinstance(min_len, int) and min_len >= 0
        min_len_str = str(min_len) if has_min_len else "Unknown"

        comp = policy.get("Password Complexity")
        comp_str = "On" if comp is True else ("Off" if comp is False else "Unknown")

        req = str(policy.get("Password Required") or "Unknown")
        lockout = str(policy.get("Lockout Observed") or "Unknown")
        lock_str = "Active" if lockout == "Yes" else ("Off" if lockout == "No" else "Unknown")

        hello_raw = str(policy.get("Windows Hello / PIN") or "Unknown")
        hello_active = hello_raw.startswith(("Enabled", "Active"))
        if hello_active:
            hello_str = "Active"
        elif hello_raw.startswith("N/A"):
            hello_str = "N/A"
        elif hello_raw == "Not Configured":
            hello_str = "Off"
        else:
            hello_str = "Unknown"

        laps_raw = str(policy.get("LAPS") or "Unknown")
        laps = "N/A" if laps_raw.startswith("N/A") else laps_raw
        verdict = str(policy.get("Verdict") or "Unknown").strip()

        pad = " " * 19
        lines = ["Diagram:"]

        if verdict == "Strong":
            lines.append(f"  [ User Sign-In ] ===( Strong Policy )===> [ {target} ]")
            lines.append(f"{pad}├─ Password: >= {min_len_str} chars | Complexity: {comp_str}")
            lines.append(f"{pad}└─ Lockout: {lock_str} | Hello/PIN: {hello_str} | LAPS: {laps}")
        elif verdict == "Moderate":
            weak_baseline = (has_min_len and min_len < 8) or (comp is False)
            mitigated_by_hello = hello_active and (
                weak_baseline or (comp == "Unknown" and lockout != "Yes")
            )
            if mitigated_by_hello:
                lines.append(f"  [ User Sign-In ] ---( Hello / PIN )---> [ {target} ]")
                if weak_baseline:
                    lines.append(
                        f"{pad}├─ Password: Required (MinLen: {min_len_str}, Weak baseline)"
                    )
                else:
                    lines.append(
                        f"{pad}├─ Password: >= {min_len_str} chars | Complexity: {comp_str}"
                    )
                lines.append(
                    f"{pad}└─ Mitigated by Windows Hello / PIN | Lockout: {lock_str}"
                )
            else:
                lines.append(f"  [ User Sign-In ] ---( Moderate Policy )---> [ {target} ]")
                lines.append(f"{pad}├─ Password: >= {min_len_str} chars | Complexity: {comp_str}")
                lines.append(f"{pad}└─ Lockout: {lock_str} | Hello/PIN: {hello_str} | LAPS: {laps}")
        elif verdict == "Weak":
            if hello_active:
                lines.append(f"  [ User Sign-In ] --! ( Hello/PIN ) !--> [ {target} ]")
                if req == "No":
                    lines.append(
                        f"{pad}├─ Password: Not Required (blank password allowed) – Weak Policy"
                    )
                    lines.append(
                        f"{pad}└─ Alert: High risk | Hello/PIN: {hello_str} | Lockout: {lock_str}"
                    )
                else:
                    lines.append(
                        f"{pad}├─ Password: Required (MinLen: {min_len_str} | Complexity: {comp_str}) – Weak Policy"
                    )
                    lines.append(
                        f"{pad}└─ Alert: Weak baseline | Hello/PIN: {hello_str} | Lockout: {lock_str}"
                    )
            else:
                lines.append(f"  [ User Sign-In ] --! ( Weak Policy ) !--> [ {target} ]")
                if req == "No":
                    lines.append(f"{pad}├─ Password: Not Required (blank password allowed)")
                    lines.append(
                        f"{pad}└─ Alert: High risk | Hello/PIN: {hello_str} | Lockout: {lock_str}"
                    )
                else:
                    lines.append(
                        f"{pad}├─ Password: Required (MinLen: {min_len_str} | Complexity: {comp_str})"
                    )
                    lines.append(f"{pad}└─ Alert: Weak baseline | Hello/PIN: {hello_str} | Lockout: {lock_str}")
        else:
            lines.append(f"  [ User Sign-In ] --? ( Unverified Policy ) ?--> [ {target} ]")
            lines.append(f"{pad}└─ Policy attributes unavailable (non-admin / unreadable)")

        return "\n".join(lines)

    def format_password_policy(self, policy):
        """
        Returns a formatted multi-line report for password policy with dashed lines.
        """
        if not isinstance(policy, dict):
            return ""

        report = [""]

        keys = list(policy.keys())
        for i, key in enumerate(keys):
            value = policy[key]

            report.append(f"{key}:")
            if key == "Verdict" and str(value).strip() == "Weak":
                report.append(f"  [!] {value}")
            else:
                report.append(f"  {value}")

            # Add separator only if not the last item
            if i != len(keys) - 1:
                report.append("–" * 50)

        return "\n".join(report)

    def show_password_policy_nonadmin(self):
        raw = self.get_password_policy_nonadmin()            # collect raw data
        formatted = self.format_password_policy(raw)  # format it for display
        return formatted  # only show formatted output

# ===== Credential Integrity =====
class CredentialIntegrity:

    # --- Credential Security Check ---
    def run_hidden_command(self, cmd_list, env=None, timeout=20):
        """
        Run a command completely hidden (no CMD/PowerShell window flashes)
        Returns the command output as a string
        """
        try:
            resolved_cmd = [_system_exe(str(cmd_list[0])), *cmd_list[1:]] if cmd_list else cmd_list
            result = subprocess.run(
                resolved_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=_safe_subproc_env(env),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO
            )
            return result.stdout.strip()
        except Exception:
            return ""

    # --- Hive Access Check ---
    def check_hive_access(self):
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        paths = [
            os.path.join(sys_root, "System32", "config", "SAM"),
            os.path.join(sys_root, "System32", "config", "SECURITY"),
        ]

        # Allowed privileged SIDs: SYSTEM, Builtin Administrators, TrustedInstaller
        allowed_sids = {
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        }
        risky_sids = {
            "S-1-1-0",       # Everyone
            "S-1-5-32-545",  # BUILTIN\Users
            "S-1-5-11",      # Authenticated Users
            "S-1-5-7",       # Anonymous Logon
        }
        allow_types = {win32security.ACCESS_ALLOWED_ACE_TYPE}
        deny_types = {win32security.ACCESS_DENIED_ACE_TYPE}
        object_types = set()
        if hasattr(win32security, "ACCESS_ALLOWED_OBJECT_ACE_TYPE"):
            allow_types.add(win32security.ACCESS_ALLOWED_OBJECT_ACE_TYPE)
            object_types.add(win32security.ACCESS_ALLOWED_OBJECT_ACE_TYPE)
        if hasattr(win32security, "ACCESS_DENIED_OBJECT_ACE_TYPE"):
            deny_types.add(win32security.ACCESS_DENIED_OBJECT_ACE_TYPE)
            object_types.add(win32security.ACCESS_DENIED_OBJECT_ACE_TYPE)
        inherit_only_flag = getattr(win32security, "INHERIT_ONLY_ACE", 0x8)

        results = []
        admin = is_admin()

        for path in paths:
            try:
                sd = win32security.GetFileSecurity(
                    path, win32security.DACL_SECURITY_INFORMATION
                )
                dacl = sd.GetSecurityDescriptorDacl()
                if dacl is None:
                    status = "Accessible ⚠️"
                else:
                    denied_masks = {}
                    has_system = False
                    overly_permissive = False
                    unexpected_principals = False

                    def _expand_hive_mask(raw_m):
                        m = int(raw_m) & 0xFFFFFFFF
                        if m & 0x10000000:  # GENERIC_ALL
                            m |= con.FILE_ALL_ACCESS
                        if m & 0x80000000:  # GENERIC_READ
                            m |= con.FILE_GENERIC_READ
                        if m & 0x40000000:  # GENERIC_WRITE
                            m |= con.FILE_GENERIC_WRITE
                        if m & 0x20000000:  # GENERIC_EXECUTE
                            m |= con.FILE_GENERIC_EXECUTE
                        return m & ~0xF0000000

                    for i in range(dacl.GetAceCount()):
                        try:
                            ace = dacl.GetAce(i)
                            ace_type, ace_flags = ace[0]
                            if ace_flags & inherit_only_flag:
                                continue
                            ace_mask = _expand_hive_mask(ace[1])
                            sid = ace[4] if (ace_type in object_types and len(ace) >= 5) else ace[2]
                            sid_str = win32security.ConvertSidToStringSid(sid)
                        except (TypeError, IndexError, win32security.error):
                            continue

                        if ace_type in deny_types:
                            denied_masks[sid_str] = denied_masks.get(sid_str, 0) | ace_mask
                            continue
                        if ace_type not in allow_types:
                            continue
                        effective_mask = ace_mask & ~denied_masks.get(sid_str, 0)
                        if not effective_mask:
                            continue

                        if sid_str == "S-1-5-18":
                            has_system = True
                        elif sid_str in risky_sids:
                            overly_permissive = True
                        elif sid_str not in allowed_sids:
                            unexpected_principals = True

                    if overly_permissive or unexpected_principals:
                        status = "Accessible ⚠️"
                    elif has_system:
                        status = "Protected (SYSTEM only)"
                    else:
                        status = "Unknown"
            except win32security.error as we:
                # Non-admin ERROR_ACCESS_DENIED (5) reading DACL confirms hive ACL is locked down
                if not admin and getattr(we, "winerror", None) == 5:
                    status = "Protected (SYSTEM only)"
                else:
                    status = "Unknown"
            except Exception:
                status = "Unknown"

            results.append(f"{path}\n    {status}")

        return "\n  ".join(results)

    # --- Windows Credential Manager ---
    def check_credential_manager(self):
        """
        Check whether Windows Credential Manager contains stored credentials.
        Does not access or expose credential contents.
        """
        try:
            output = self.run_hidden_command([
                "cmdkey",
                "/list"
            ])

            if not output:
                return "No stored credentials detected"

            # cmdkey normally reports stored credentials using
            # entries such as "Target:".
            credential_count = output.count("Target:")

            if credential_count > 0:
                return f"{credential_count} stored credentials detected"

            return "No stored credentials detected"

        except Exception:
            return "Unknown"

    # --- Cached Credentials (Policy + Kerberos + Windows Vault) ---
    @staticmethod
    def _run_hidden_cmd_timed(cmd_list, timeout=5):
        """Run a system binary hidden with a hard timeout; return (returncode, stdout) or (None, '')."""
        try:
            resolved_cmd = [_system_exe(str(cmd_list[0])), *cmd_list[1:]] if cmd_list else cmd_list
            res = subprocess.run(
                resolved_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=_safe_subproc_env(),
                creationflags=_CREATE_NO_WINDOW,
                startupinfo=_STARTUPINFO,
            )
            return res.returncode, res.stdout or ""
        except Exception:
            return None, ""

    def check_cached_credentials(self):
        """
        Read-only, non-admin check for cached credential indicators:
        - Domain Logon Cache Policy (Winlogon\\CachedLogonsCount)
        - Kerberos Ticket Cache (klist)
        - Windows Vault (vaultcmd /listcreds for Windows & Web Credentials)
        Never accesses or exposes credential secrets or SYSTEM-only SECURITY\\Cache hashes.
        """
        # 1) Domain Logon Cache Policy (CachedLogonsCount)
        dtype = ""
        host_scope = ""
        try:
            dom = get_domain_settings()
            if isinstance(dom, dict):
                dtype = str(dom.get("Type") or "").strip()
                if dtype == "Workgroup":
                    host_scope = "Workgroup host"
                elif dtype in ("Domain", "Hybrid Azure AD"):
                    host_scope = "Domain host"
                elif dtype == "Azure AD":
                    host_scope = "Entra ID host"
        except Exception:
            pass

        policy_status = "Unknown"
        if is_domain_controller():
            policy_status = "N/A (Domain Controller)"
        elif dtype not in ("Domain", "Hybrid Azure AD"):
            scope_label = host_scope or "Local host"
            policy_status = f"N/A ({scope_label})"
        else:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    raw_val, _ = winreg.QueryValueEx(k, "CachedLogonsCount")
                count = int(str(raw_val).strip())
                if count <= 0:
                    policy_status = f"Disabled (0 allowed{f'; {host_scope}' if host_scope else ''})"
                else:
                    policy_status = f"Enabled ({count} allowed{f'; {host_scope}' if host_scope else ''})"
            except FileNotFoundError:
                policy_status = f"Enabled (10 default{f'; {host_scope}' if host_scope else ''})"
            except (OSError, ValueError, TypeError):
                policy_status = "Unknown"

        # 2) Run klist + vaultcmd concurrently so non-domain hosts stay responsive
        def _query_klist():
            rc, out = self._run_hidden_cmd_timed(["klist"], timeout=5)
            if rc != 0 and not out:
                return "Unknown"
            m = re.search(r"Cached Tickets:\s*\((\d+)\)", out, re.IGNORECASE)
            if m:
                cnt = int(m.group(1))
            else:
                cnt = len(re.findall(r"(?m)^\s*#\d+>", out))
                if cnt == 0 and rc != 0:
                    return "Unknown"
            if cnt > 0:
                return f"Present ({cnt} ticket{'s' if cnt != 1 else ''})"
            return "Not present (0 tickets)"

        def _query_vault(vault_name):
            rc, out = self._run_hidden_cmd_timed(["vaultcmd", f"/listcreds:{vault_name}"], timeout=5)
            if rc != 0:
                return None
            return len(re.findall(r"(?m)^\s*Resource:", out))

        kerberos_status = "Unknown"
        vault_status = "Unknown"
        try:
            with ThreadPoolExecutor(max_workers=3) as ex:
                f_klist = ex.submit(_query_klist)
                f_win_vault = ex.submit(_query_vault, "Windows Credentials")
                f_web_vault = ex.submit(_query_vault, "Web Credentials")

                kerberos_status = f_klist.result(timeout=6)
                win_cnt = f_win_vault.result(timeout=6)
                web_cnt = f_web_vault.result(timeout=6)

            if win_cnt is None and web_cnt is None:
                vault_status = "Unknown"
            else:
                w_n = win_cnt or 0
                b_n = web_cnt or 0
                total = w_n + b_n
                if total > 0:
                    parts = []
                    if w_n > 0:
                        parts.append(f"{w_n} Windows")
                    if b_n > 0:
                        parts.append(f"{b_n} Web")
                    detail = f": {', '.join(parts)}" if parts else ""
                    vault_status = f"Present ({total} entr{'y' if total == 1 else 'ies'}{detail})"
                else:
                    vault_status = "Not present (0 entries)"
        except Exception:
            pass

        return {
            "Domain Logon Cache Policy": policy_status,
            "Kerberos Ticket Cache": kerberos_status,
            "Windows Vault": vault_status,
        }

    # --- Credential Guard ---
    def check_credential_guard(self):
        global _credential_guard_cache
        global run_all_clicked
        global single_check

        if _credential_guard_cache is not None and not run_all_clicked and not single_check:
            return _credential_guard_cache

        if sys.platform != "win32":
            _credential_guard_cache = "Not supported by current Windows edition"
            return "Not supported by current Windows edition"

        # Credential Guard is unsupported by Microsoft on Active Directory Domain Controllers
        if is_domain_controller():
            _credential_guard_cache = "Not supported on Domain Controllers"
            return _credential_guard_cache

        ps_cmd = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle", "Hidden",
            "-Command",
            "$dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard "
            "-ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue; "
            "if ($null -eq $dg) { '{\"supported\": false}' } "
            "else { @{ supported = $true; running = @($dg.SecurityServicesRunning) } | ConvertTo-Json -Compress }"
        ]

        output = self.run_hidden_command(ps_cmd)
        if not output:
            return "Unknown"

        try:
            data = json.loads(output)
            if not data.get("supported"):
                _credential_guard_cache = "Not supported by current Windows edition"
                return _credential_guard_cache

            running = data.get("running") or []
            if not isinstance(running, list):
                running = [running]
            services = {int(x) for x in running if str(x).strip().isdigit()}
            # Win32_DeviceGuard: 1 = Credential Guard, 2 = HVCI (Core Isolation)
            _credential_guard_cache = "Enabled" if 1 in services else "Disabled"
            return _credential_guard_cache
        except Exception:
            return "Unknown"

    # --- WDigest ---
    def check_wdigest(self):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                value, _ = winreg.QueryValueEx(key, "UseLogonCredential")
            if value == 1:
                return "WDigest plaintext logon enabled (INSECURE)"
        except FileNotFoundError:
            return "WDigest key not present (safe)"
        except (PermissionError, OSError):
            return "Unknown"
        return "WDigest plaintext disabled (safe)"

    # --- LSASS Integrity ---
    def hash_file(self, filepath, algo='sha256'):
        h = hashlib.new(algo)
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None

    def verify_signature(self, filepath):
        ps_cmd = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle", "Hidden",
            "-Command",
            "(Get-AuthenticodeSignature -LiteralPath $env:SECUDITOR_SIG_PATH).Status"
        ]
        output = self.run_hidden_command(ps_cmd, env={"SECUDITOR_SIG_PATH": str(filepath)})
        return output.lower() == "valid"

    def check_lsass_integrity(self):
        details = {}
        lsass_path = _system_exe("lsass.exe")

        # Path
        details['Path'] = lsass_path if os.path.exists(lsass_path) else "lsass.exe not found"

        # SHA256
        details['SHA256'] = self.hash_file(lsass_path)

        # Suspicious processes
        suspicious = []
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                if proc.info['pid'] == os.getpid():
                    continue
                proc_name = proc.info.get('name') or ''
                if proc_name.lower() in ['procdump.exe', 'mimikatz.exe', 'dumpertool.exe']:
                    suspicious.append(proc_name)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if suspicious:
            details['SuspiciousProcesses'] = suspicious

        return details

    # --- LSA Protection ---
    def check_lsa_protection(self):
        global _lsass_protection_cache
        global run_all_clicked
        global single_check

        if _lsass_protection_cache is not None and not run_all_clicked and not single_check:
            return _lsass_protection_cache

        # Confirm LSASS is running
        lsass_running = any(
            (proc.info.get('name') or '').lower() == 'lsass.exe'
            for proc in psutil.process_iter(['name'])
        )
        if not lsass_running:
            _lsass_protection_cache = "Disabled (LSASS not running)"
            return _lsass_protection_cache

        # Check RunAsPPL / RunAsPPLBoot registry keys (Win11 22H2+ may use RunAsPPLBoot)
        try:
            key_path = r"SYSTEM\CurrentControlSet\Control\Lsa"
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                key_path,
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                values = []
                for val_name in ("RunAsPPL", "RunAsPPLBoot"):
                    try:
                        val, _ = winreg.QueryValueEx(key, val_name)
                        values.append(val)
                    except FileNotFoundError:
                        continue
                if not values:
                    status = "Disabled (RunAsPPL key not found)"
                elif any(v in (1, 2) for v in values):
                    status = "Enabled (Protected Process Light)"
                else:
                    status = "Disabled (LSASS not PPL-protected)"
        except FileNotFoundError:
            status = "Disabled (RunAsPPL key not found)"
        except Exception as e:
            status = f"Unknown (Error: {e})"

        _lsass_protection_cache = status
        return _lsass_protection_cache

    # --- LSASS Signature ---
    def check_lsass_signature(self):
        lsass_path = _system_exe("lsass.exe")
        if not os.path.exists(lsass_path):
            return "lsass.exe not found"
        return "Valid" if self.verify_signature(lsass_path) else "Invalid"

    # --- Run all credential checks ---
    def run_credential_integrity_checks(self):
        check_hive_access_status = self.check_hive_access()
        credential_guard_status = self.check_credential_guard()
        wdigest_status = self.check_wdigest()
        lsass_details = self.check_lsass_integrity()
        lsass_protection_status = self.check_lsa_protection()
        lsass_signature_status = self.check_lsass_signature()
        credential_manager_status = self.check_credential_manager()
        cached_credentials_status = self.check_cached_credentials()

        report = [""]

        # Cached Credentials
        report.append("Cached Credentials:")
        if isinstance(cached_credentials_status, dict):
            for k, v in cached_credentials_status.items():
                report.append(f"  {k}: {v}")
        else:
            report.append(f"  {cached_credentials_status}")
        report.append("–" * 50)
        
        # Credential Guard
        report.append("Credential Guard:")
        if str(credential_guard_status).strip().startswith("Disabled"):
            report.append(f"  [!] {credential_guard_status}")
        else:
            report.append(f"  {credential_guard_status}")
        report.append("–" * 50)

        # LSASS details
        report.append("LSASS Validation:")
        for key, value in lsass_details.items():
            report.append(f"  {key}:")
            if key == "SuspiciousProcesses" and value:
                report.append(f"    [!] {value}")
            elif key == "Path" and "not found" in str(value).lower():
                report.append(f"    [!] {value}")
            else:
                report.append(f"    {value}")
            if key.lower() == "sha256":
                report.append("  WDigest:")
                if "INSECURE" in str(wdigest_status) or "enabled" in str(wdigest_status).lower():
                    report.append(f"    [!] {wdigest_status}")
                else:
                    report.append(f"    {wdigest_status}")
        report.append("–" * 50)

        # LSASS Signature
        report.append("LSASS Signature:")
        if str(lsass_signature_status).strip() in ("Invalid", "lsass.exe not found"):
            report.append(f"  [!] {lsass_signature_status}")
        else:
            report.append(f"  {lsass_signature_status}")
        report.append("–" * 50)

        # LSA Protection
        report.append("LSA Protection (RunAsPPL):")
        if str(lsass_protection_status).strip().startswith("Disabled"):
            report.append(f"  [!] {lsass_protection_status}")
        else:
            report.append(f"  {lsass_protection_status}")
        report.append("–" * 50)

        # SAM Hive
        report.append("SAM Hive:")
        sam_fmt = str(check_hive_access_status).replace("    Accessible ⚠️", "    [!] Accessible ⚠️")
        report.append(f"  {sam_fmt}")
        report.append("–" * 50)

        # Credential Manager
        report.append("Windows Credential Manager:")
        report.append(f"  {credential_manager_status}")

        return "\n".join(report)

# ===== Windows Events =====
class WindowsEvents:
    """Query and format 24-hour Windows Security and System event log counts."""

    SECURITY_EVENTS = {
        # --- Logon/Logoff ---
        4624: "Successful logon",
        4625: "Failed logon",
        4634: "Logoff",
        4647: "User initiated logoff",
        4648: "Logon with explicit credentials",
        4672: "Special privileges assigned to new logon",

        # --- Account Management ---
        4720: "New user account created",
        4722: "User account enabled",
        4725: "User account disabled",
        4726: "User account deleted",
        4738: "User account changed",
        4740: "User account locked out",

        # --- Group Membership Changes ---
        4727: "Security-enabled global group created",
        4728: "User added to global group",
        4729: "User removed from global group",
        4730: "Global group deleted",
        4731: "Security-enabled local group created",
        4732: "User added to local group",
        4733: "User removed from local group",
        4734: "Local group deleted",
        4756: "Universal group created",
        4757: "User added to universal group",
        4758: "User removed from universal group",
        4759: "Universal group deleted",

        # --- Policy & Privilege Changes ---
        4670: "Permissions on an object changed",
        4719: "System audit policy changed",
        4739: "Domain policy changed",
        4782: "Password hash accessed",

        # --- Service & Scheduled Task Events ---
        4697: "Service installed",
        4698: "Scheduled task created",
        4699: "Scheduled task deleted",
        4700: "Scheduled task enabled",
        4701: "Scheduled task disabled",

        # --- Audit & Log Tampering ---
        1102: "Security log cleared",
        4614: "Security log retention settings changed",
        4713: "Kerberos policy changed",
    }

    SYSTEM_EVENTS = {
        # --- System Startup / Shutdown ---
        12: "Operating system started",
        13: "Operating system shutdown",
        6005: "Event Log service started",
        6006: "Event Log service stopped",
        6008: "Unexpected shutdown",

        # --- Driver / Service Issues ---
        7000: "Service failed to start",
        7001: "Dependent service failed",
        7009: "Service start timeout",
        7011: "Service timeout",
        7022: "Service hung during startup",
        7023: "Service terminated with error",
        7024: "Service terminated (application error)",
        7026: "Boot/system driver failed",
        7031: "Service terminated unexpectedly",
        7034: "Service unexpectedly terminated",
        7036: "Service state changed",

        # --- System Stability ---
        41: "Kernel-Power unexpected restart",
        55: "File system corruption detected",
        98: "Volume mount issue",
        1001: "BugCheck (Blue Screen)",
        1014: "DNS name resolution failure",

        # --- Hardware / Disk ---
        7: "Disk bad block detected",
        11: "Disk controller error",
        15: "Disk not ready",
        51: "Disk paging error",
        129: "Storage reset",
        153: "Disk retry operation",

        # --- Power & Sleep ---
        1: "System resumed from sleep",
        42: "System entering sleep",

        # --- Time Service ---
        35: "Time service synchronization failed",
        36: "Time service synchronized",
        37: "Time provider error",

        # --- Network ---
        4201: "Network adapter connected",
        4202: "Network adapter disconnected",

        # --- User Profile / Registry ---
        1500: "User profile cannot be loaded",
        1501: "User profile restored from backup",
        1508: "Registry file could not be loaded",
        1511: "Temporary user profile loaded",

        # --- NTFS / File System ---
        50: "Delayed write failed",
        57: "File system data corruption detected",

        # --- Storage / Disk ---
        140: "Disk configuration changed",
        157: "Disk has been removed unexpectedly",
        161: "Dump file creation failed",

        # --- Boot / Startup ---
        18: "System boot performance issue",
        27: "Boot device initialization problem",

        # --- Driver Framework ---
        20001: "Driver Framework initialization failed",
        20003: "Device driver failure",

        # --- Windows Update ---
        19: "Windows Update installation successful",
        20: "Windows Update installation failed",
        21: "Windows Update restart required",

        # --- Resource Exhaustion ---
        2004: "Resource exhaustion detected (low memory)",
    }

    _SECURITY_CATEGORIES = {
        1102: ("Audit / Tampering", 0),
        4614: ("Audit / Tampering", 0),
        4713: ("Audit / Tampering", 0),
        4670: ("Policy & Privilege", 1),
        4719: ("Policy & Privilege", 1),
        4739: ("Policy & Privilege", 1),
        4782: ("Policy & Privilege", 1),
        4697: ("Persistence", 2),
        4698: ("Persistence", 2),
        4699: ("Persistence", 2),
        4700: ("Persistence", 2),
        4701: ("Persistence", 2),
        4720: ("Account Mgmt", 3),
        4722: ("Account Mgmt", 3),
        4725: ("Account Mgmt", 3),
        4726: ("Account Mgmt", 3),
        4738: ("Account Mgmt", 3),
        4740: ("Account Mgmt", 3),
        4727: ("Group Changes", 4),
        4728: ("Group Changes", 4),
        4729: ("Group Changes", 4),
        4730: ("Group Changes", 4),
        4731: ("Group Changes", 4),
        4732: ("Group Changes", 4),
        4733: ("Group Changes", 4),
        4734: ("Group Changes", 4),
        4756: ("Group Changes", 4),
        4757: ("Group Changes", 4),
        4758: ("Group Changes", 4),
        4759: ("Group Changes", 4),
        4625: ("Logon / Auth", 5),
        4648: ("Logon / Auth", 5),
        4672: ("Logon / Auth", 5),
        4624: ("Logon / Auth", 5),
        4634: ("Logon / Auth", 5),
        4647: ("Logon / Auth", 5),
    }

    _SYSTEM_CATEGORIES = {
        41: ("System Stability", 0),
        55: ("System Stability", 0),
        98: ("System Stability", 0),
        1001: ("System Stability", 0),
        1014: ("System Stability", 0),
        6008: ("System Stability", 0),
        7: ("Disk & Storage", 1),
        11: ("Disk & Storage", 1),
        15: ("Disk & Storage", 1),
        50: ("Disk & Storage", 1),
        51: ("Disk & Storage", 1),
        57: ("Disk & Storage", 1),
        129: ("Disk & Storage", 1),
        140: ("Disk & Storage", 1),
        153: ("Disk & Storage", 1),
        157: ("Disk & Storage", 1),
        161: ("Disk & Storage", 1),
        7000: ("Driver & Service", 2),
        7001: ("Driver & Service", 2),
        7009: ("Driver & Service", 2),
        7011: ("Driver & Service", 2),
        7022: ("Driver & Service", 2),
        7023: ("Driver & Service", 2),
        7024: ("Driver & Service", 2),
        7026: ("Driver & Service", 2),
        7031: ("Driver & Service", 2),
        7034: ("Driver & Service", 2),
        7036: ("Driver & Service", 2),
        20001: ("Driver & Service", 2),
        20003: ("Driver & Service", 2),
        1500: ("Profile & Registry", 3),
        1501: ("Profile & Registry", 3),
        1508: ("Profile & Registry", 3),
        1511: ("Profile & Registry", 3),
        2004: ("Resources", 4),
        4201: ("Network", 5),
        4202: ("Network", 5),
        19: ("Windows Update", 6),
        20: ("Windows Update", 6),
        21: ("Windows Update", 6),
        1: ("Boot & Power", 7),
        12: ("Boot & Power", 7),
        13: ("Boot & Power", 7),
        18: ("Boot & Power", 7),
        27: ("Boot & Power", 7),
        42: ("Boot & Power", 7),
        6005: ("Boot & Power", 7),
        6006: ("Boot & Power", 7),
        35: ("Time Service", 8),
        36: ("Time Service", 8),
        37: ("Time Service", 8),
    }

    @classmethod
    def _get_event_counts(cls, log_name, event_map, heading, category_map=None, report_widget=None):
        """Query 24-hour event counts in batched 15-ID wevtutil XML queries."""
        result = {"Last 24 Hours": [], "LogName": log_name, "TotalMonitored": len(event_map)}

        def _append_widget(text):
            if report_widget:
                def _do_append():
                    try:
                        if report_widget.winfo_exists():
                            report_widget.config(state="normal")
                            report_widget.insert("end", text)
                            report_widget.see("end")
                            report_widget.config(state="disabled")
                    except Exception:
                        pass
                try:
                    report_widget.after(0, _do_append)
                except Exception:
                    pass

        max_events_per_chunk = 2000
        try:
            counts = {int(eid): 0 for eid in event_map.keys()}
            event_ids = list(counts.keys())
            chunk_size = 15
            capped = False
            capped_eids = set()
            timed_out_chunks = 0
            failed_chunks = 0
            completed_chunks = 0

            # Isolate high-volume Security logon IDs into their own batch so they cannot starve rare critical alerts
            high_vol_sec = {4624, 4634, 4672, 4648}
            if log_name.lower() == "security":
                hi_ids = [eid for eid in event_ids if eid in high_vol_sec]
                lo_ids = [eid for eid in event_ids if eid not in high_vol_sec]
                batches = ([hi_ids] if hi_ids else []) + [
                    lo_ids[s: s + chunk_size] for s in range(0, len(lo_ids), chunk_size)
                ]
            else:
                batches = [event_ids[s: s + chunk_size] for s in range(0, len(event_ids), chunk_size)]

            # Disambiguate colliding System EventIDs by Provider/@Name
            sys_provider_map = {
                1: "Microsoft-Windows-Power-Troubleshooter",
                19: "Microsoft-Windows-WindowsUpdateClient",
                37: "Microsoft-Windows-Time-Service",
            } if log_name.lower() == "system" else {}

            for chunk in batches:
                terms = []
                for eid in chunk:
                    prov = sys_provider_map.get(eid)
                    if prov:
                        terms.append(f"(EventID={eid} and Provider[@Name='{prov}'])")
                    else:
                        terms.append(f"EventID={eid}")
                cond = " or ".join(terms)
                query = f"/q:*[System[({cond}) and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
                cmd = [
                    _system_exe("wevtutil"),
                    "qe",
                    log_name,
                    query,
                    "/f:xml",
                    "/rd:true",
                    f"/c:{max_events_per_chunk}",
                ]
                try:
                    proc = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=25,
                        env=_safe_subproc_env(),
                        creationflags=_CREATE_NO_WINDOW,
                        startupinfo=_STARTUPINFO,
                    )
                except subprocess.TimeoutExpired:
                    timed_out_chunks += 1
                    continue

                if proc.returncode != 0:
                    err_l = (proc.stderr or "").lower()
                    if proc.returncode == 5 or "access is denied" in err_l:
                        _append_widget("  Access denied\n")
                        return None
                    failed_chunks += 1
                    continue

                completed_chunks += 1
                if proc.stdout:
                    matched_ids = re.findall(r"<EventID[^>]*>(\d+)</EventID>", proc.stdout)
                    batch_capped = len(matched_ids) >= max_events_per_chunk
                    if batch_capped:
                        capped = True
                    for raw_eid in matched_ids:
                        eid = int(raw_eid)
                        if eid in counts:
                            counts[eid] += 1
                            if batch_capped:
                                capped_eids.add(eid)

            if completed_chunks == 0:
                if timed_out_chunks > 0:
                    result["Last 24 Hours"] = "Timed out (high event volume)"
                    _append_widget("  Timed out (high event volume)\n")
                    return result
                if failed_chunks > 0:
                    result["Last 24 Hours"] = "Unavailable (Event Log query failed)"
                    _append_widget("  Unavailable (Event Log query failed)\n")
                    return result

            cat_lookup = category_map or {}
            events = []
            for event_id, desc in event_map.items():
                eid = int(event_id)
                cat_name, cat_prio = cat_lookup.get(eid, ("General", 9))
                events.append({
                    "Event ID": eid,
                    "Description": desc,
                    "Category": cat_name,
                    "Priority": cat_prio,
                    "Count": counts.get(eid, 0),
                    "Capped": eid in capped_eids,
                })

            result["Last 24 Hours"] = events
            result["Capped"] = capped
            result["CapLimit"] = max_events_per_chunk
            result["PartialTimeout"] = timed_out_chunks > 0

            if report_widget:
                active = [e for e in events if e["Count"] > 0]
                block = heading + "".join(
                    f"  {e['Description']} ({e['Event ID']}): {e['Count']}\n"
                    for e in active
                )
                if capped:
                    block += f"  [Note: Query capped at {max_events_per_chunk} newest events per batch]\n"
                if timed_out_chunks > 0:
                    block += f"  [Note: {timed_out_chunks} event batch(es) timed out due to high log volume]\n"
                _append_widget(block)

        except Exception as exc:
            err_msg = "Access denied" if "access is denied" in str(exc).lower() else f"Query failed ({type(exc).__name__})"
            result["Last 24 Hours"] = err_msg
            _append_widget(f"  {err_msg}\n")

        return result

    @staticmethod
    def _format_events(data):
        """Format 24-hour event counts as an Option A wide 98-char table (active events + summary)."""
        w_desc, w_id, w_cat, w_cnt = 44, 10, 22, 10
        gap = "    "
        total_w = w_desc + len(gap) + w_id + len(gap) + w_cat + len(gap) + w_cnt  # 98 chars
        sep = " " + ("–" * total_w)

        def _clip(text, width):
            s = str(text or "").strip()
            return s if len(s) <= width else s[: max(1, width - 3)].rstrip() + "..."

        events = data.get("Last 24 Hours", [])
        log_name = str(data.get("LogName") or "Event Log")

        if isinstance(events, str):
            if log_name.lower() == "security" and events.strip().lower() == "access denied":
                return "\n".join([
                    "",
                    " Last 24 Hours  |  Status: Administrator Required",
                    sep,
                    "   Windows Security Event Log (Security.evtx) is restricted by the OS.",
                    "   └─ Run Secuditor Lite as Administrator, or add your account to the",
                    "      local \"Event Log Readers\" group to audit Security Events.",
                ])
            return "\n".join([
                "",
                f" Last 24 Hours  |  Status: {events}",
                sep,
                f"   Unable to query {log_name} event log ({events}).",
            ])

        total_monitored = int(data.get("TotalMonitored") or len(events))
        active_events = [e for e in events if int(e.get("Count") or 0) > 0]
        zero_events = [e for e in events if int(e.get("Count") or 0) <= 0]
        active_events.sort(
            key=lambda e: (int(e.get("Priority", 9)), -int(e.get("Count") or 0), int(e.get("Event ID") or 0))
        )
        zero_events.sort(
            key=lambda e: (int(e.get("Priority", 9)), int(e.get("Event ID") or 0))
        )
        total_cases = sum(int(e.get("Count") or 0) for e in active_events)
        is_capped = bool(data.get("Capped"))
        cap_limit = int(data.get("CapLimit") or 2000)
        partial_timeout = bool(data.get("PartialTimeout"))
        total_label = f"{total_cases}+ (capped)" if is_capped else str(total_cases)

        lines = [
            "",
            f" Last 24 Hours  |  Total Events: {total_label}  |  Active Event Types: {len(active_events)} of {total_monitored}",
            sep,
        ]

        if not events:
            lines.append("   No monitored events configured.")
            return "\n".join(lines)

        lines.append(
            f" {'Event Description':<{w_desc}}{gap}"
            f"{'Event ID':>{w_id}}{gap}"
            f"{'Category':<{w_cat}}{gap}"
            f"{'Cases':>{w_cnt}}"
        )
        lines.append(sep)

        def _append_row(e):
            desc = _clip(e.get("Description", ""), w_desc)
            cat = _clip(e.get("Category", "General"), w_cat)
            eid = int(e.get("Event ID") or 0)
            cnt = int(e.get("Count") or 0)
            row_capped = bool(e.get("Capped")) or (is_capped and cnt >= cap_limit)
            cnt_str = f"{cnt}+" if (row_capped and cnt > 0) else str(cnt)
            lines.append(
                f" {desc:<{w_desc}}{gap}"
                f"{eid:>{w_id}}{gap}"
                f"{cat:<{w_cat}}{gap}"
                f"{cnt_str:>{w_cnt}}"
            )

        for e in active_events:
            _append_row(e)

        if active_events and zero_events:
            lines.append(sep)

        for e in zero_events:
            _append_row(e)

        if is_capped or partial_timeout:
            lines.append(sep)
            if is_capped:
                lines.append(
                    f"   Note: High log volume — capped at {cap_limit:,} most recent events per batch."
                )
            if partial_timeout:
                lines.append(
                    "   Note: One or more event query batches timed out due to high log volume."
                )

        return "\n".join(lines)

    def _collect_and_format(self, log_name, event_map, heading, category_map=None, report_widget=None):
        result = self._get_event_counts(
            log_name,
            event_map,
            heading,
            category_map=category_map,
            report_widget=report_widget,
        )
        if result is None:
            return self._format_events({
                "Last 24 Hours": "Access denied",
                "LogName": log_name,
                "TotalMonitored": len(event_map),
            })
        return self._format_events(result)

    def get_security_events(self, report_widget=None):
        """
        Return security event counts for the last 24 hours.
        Prints live output to report_widget if provided.
        """
        return self._collect_and_format(
            "Security",
            self.SECURITY_EVENTS,
            "  Security Events — Last 24 Hours\n\n",
            category_map=self._SECURITY_CATEGORIES,
            report_widget=report_widget,
        )

    def get_system_events(self, report_widget=None):
        """
        Return system event counts for the last 24 hours.
        Prints live output to report_widget if provided.
        """
        return self._collect_and_format(
            "System",
            self.SYSTEM_EVENTS,
            "  System Events — Last 24 Hours\n\n",
            category_map=self._SYSTEM_CATEGORIES,
            report_widget=report_widget,
        )

# ===== Windows Updates =====
class WindowsUpdates:
    """Query Windows release metadata, latest Microsoft builds, and installed updates."""

    WIN11_RELEASES = {
        22000: "21H2",
        22621: "22H2",
        22631: "23H2",
        26100: "24H2",
        26200: "25H2",
        28000: "26H1",
        26300: "26H2",
    }

    WIN10_RELEASES = {
        10240: "1507",
        10586: "1511",
        14393: "1607",
        15063: "1703",
        16299: "1709",
        17134: "1803",
        17763: "1809",
        18362: "1903",
        18363: "1909",
        19041: "2004",
        19042: "20H2",
        19043: "21H1",
        19044: "21H2",
        19045: "22H2",
    }

    SERVER_RELEASES = {
        14393: "1607",
        17763: "1809",
        20348: "21H2",
        26100: "24H2",
    }

    RELEASE_DATES = {
        # Windows 10
        ("Windows 10", "1507"): "July 29, 2015",
        ("Windows 10", "1511"): "November 10, 2015",
        ("Windows 10", "1607"): "August 2, 2016",
        ("Windows 10", "1703"): "April 11, 2017",
        ("Windows 10", "1709"): "October 17, 2017",
        ("Windows 10", "1803"): "April 30, 2018",
        ("Windows 10", "1809"): "November 13, 2018",
        ("Windows 10", "1903"): "May 21, 2019",
        ("Windows 10", "1909"): "November 12, 2019",
        ("Windows 10", "2004"): "May 27, 2020",
        ("Windows 10", "20H2"): "October 20, 2020",
        ("Windows 10", "21H1"): "May 18, 2021",
        ("Windows 10", "21H2"): "November 16, 2021",
        ("Windows 10", "22H2"): "October 18, 2022",

        # Windows 11
        ("Windows 11", "21H2"): "October 4, 2021",
        ("Windows 11", "22H2"): "September 20, 2022",
        ("Windows 11", "23H2"): "October 31, 2023",
        ("Windows 11", "24H2"): "October 1, 2024",
        ("Windows 11", "25H2"): "September 30, 2025",
        ("Windows 11", "26H1"): "February 10, 2026",
        ("Windows 11", "26H2"): "September 29, 2026",

        # Windows Server
        ("Windows Server 2016", "1607"): "August 2, 2016",
        ("Windows Server 2019", "1809"): "November 13, 2018",
        ("Windows Server 2022", "21H2"): "August 18, 2021",
        ("Windows Server 2025", "24H2"): "November 1, 2024",
    }

    RELEASE_HEALTH_SOURCES = (
        (
            "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information",
            {
                "Windows 11 23H2": r"\b22631\.\d{1,6}\b",
                "Windows 11 24H2": r"\b26100\.\d{1,6}\b",
                "Windows 11 25H2": r"\b26200\.\d{1,6}\b",
                "Windows 11 26H1": r"\b28000\.\d{1,6}\b",
                "Windows 11 26H2": r"\b26300\.\d{1,6}\b",
            },
        ),
        (
            "https://learn.microsoft.com/en-us/windows/release-health/release-information",
            {
                "Windows 10 21H2": r"\b19044\.\d{1,6}\b",
                "Windows 10 22H2": r"\b19045\.\d{1,6}\b",
            },
        ),
        (
            "https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info",
            {
                "Server 2016": r"\b14393\.\d{1,6}\b",
                "Server 2019": r"\b17763\.\d{1,6}\b",
                "Server 2022": r"\b20348\.\d{1,6}\b",
                "Server 2025": r"\b26100\.\d{1,6}\b",
            },
        ),
    )

    SERVER_BUILD_KEYS = {
        "Windows Server 2016": "Server 2016",
        "Windows Server 2019": "Server 2019",
        "Windows Server 2022": "Server 2022",
        "Windows Server 2025": "Server 2025",
    }

    @classmethod
    def get_windows_11_release(cls, build):
        """Determine Windows 11 release from OS build."""
        return cls.WIN11_RELEASES.get(build)

    @classmethod
    def get_windows_10_release(cls, build):
        """Determine Windows 10 release from OS build."""
        return cls.WIN10_RELEASES.get(build)

    @classmethod
    def get_windows_release_date(cls, os_name, release):
        """Return initial release date string for a Windows OS release."""
        return cls.RELEASE_DATES.get((os_name, release))

    @classmethod
    def _select_sources_for_os(cls, os_name=None):
        """Filter RELEASE_HEALTH_SOURCES to the URL(s) matching os_name, or all sources when unspecified."""
        if not os_name:
            return cls.RELEASE_HEALTH_SOURCES
        low = str(os_name).strip().casefold()
        if low.startswith("windows 11"):
            prefix = "windows 11"
        elif low.startswith("windows 10"):
            prefix = "windows 10"
        elif low.startswith("windows server"):
            prefix = "server "
        else:
            return cls.RELEASE_HEALTH_SOURCES
        filtered = tuple(
            (url, patterns)
            for url, patterns in cls.RELEASE_HEALTH_SOURCES
            if any(k.casefold().startswith(prefix) for k in patterns)
        )
        return filtered or cls.RELEASE_HEALTH_SOURCES

    @staticmethod
    def _is_hotpatch_host():
        """Return True if this Windows Server host is enrolled in Hotpatch updates."""
        for subkey, val_name in (
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Update\TargetingInfo\Installed\Server.OS.amd64", "Hotpatch"),
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "HotpatchEnabled"),
        ):
            try:
                val = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, val_name)
                if val in (1, True, "1", "true", "True"):
                    return True
            except Exception:
                continue
        return False

    @classmethod
    def _extract_builds_for_pattern(cls, name, pattern, text, hotpatch_host=False):
        """Extract build matches, separating Server 2025 Hotpatch UBRs from standard LCU UBRs when HTML rows are present."""
        if name == "Server 2025" and "<tr" in text.lower():
            rows = re.findall(r"<tr\b[^>]*>.*?</tr>", text, flags=re.IGNORECASE | re.DOTALL)
            std_matches = []
            hp_matches = []
            for row in rows:
                row_builds = re.findall(pattern, row)
                if not row_builds:
                    continue
                if "hotpatch" in row.lower():
                    hp_matches.extend(row_builds)
                else:
                    std_matches.extend(row_builds)
            if hotpatch_host and hp_matches:
                return hp_matches
            if not hotpatch_host and std_matches:
                return std_matches
        return re.findall(pattern, text)

    @classmethod
    def fetch_latest_builds(cls, os_name=None):
        """Fetch latest Windows builds from Microsoft's release-health pages with per-URL fault isolation."""
        builds = {}
        sources = cls._select_sources_for_os(os_name)
        hotpatch_host = cls._is_hotpatch_host() if (not os_name or "server" in str(os_name).lower()) else False

        for url, patterns in sources:
            try:
                import secuditor_loader
                with secuditor_loader._new_hybrid_session() as sess:
                    sess.headers.update({"User-Agent": secuditor_loader.get_client_user_agent()})
                    resp = sess.get(url, timeout=6)
                    resp.raise_for_status()
                    text = resp.text

                for name, pattern in patterns.items():
                    matches = cls._extract_builds_for_pattern(name, pattern, text, hotpatch_host=hotpatch_host)
                    if matches:
                        builds[name] = max(
                            matches,
                            key=lambda x: tuple(int(v) for v in x.split(".")),
                        )
            except Exception as e:
                print(f"[Windows Build Fetch] Error ({url}): {e}")

        return builds

    @classmethod
    def _parse_release_date(cls, os_name, release):
        date_str = cls.RELEASE_DATES.get((os_name, release))
        if not date_str:
            return datetime.min
        try:
            return datetime.strptime(date_str, "%B %d, %Y")
        except ValueError:
            return datetime.min

    @classmethod
    def _select_latest_build(cls, os_name, builds, release=None):
        if os_name in ("Windows 11", "Windows 10"):
            prefix = f"{os_name} "
            matching = {
                key: value
                for key, value in builds.items()
                if key.startswith(prefix)
            }
            if not matching:
                return None

            # Compare within the host's own serviced release channel when available
            if release:
                own_key = f"{os_name} {release}"
                if own_key in matching:
                    return matching[own_key]

            # Fallback for EOL/unlisted releases: pick the chronologically newest release
            # rather than max build number (Win11 26H1=28000 Feb 2026 vs 26H2=26300 Sept 2026)
            _, latest_build = max(
                matching.items(),
                key=lambda item: (
                    cls._parse_release_date(os_name, item[0][len(prefix):]),
                    tuple(int(v) for v in item[1].split(".")),
                ),
            )
            return latest_build

        server_key = cls.SERVER_BUILD_KEYS.get(os_name)
        return builds.get(server_key) if server_key else None

    @classmethod
    def _determine_status(cls, local_build, local_ubr, latest_build, os_name=None):
        if not latest_build:
            # Local information is still valid; only the online comparison failed.
            return "Unable to check online"

        try:
            latest_base, latest_ubr = [int(x) for x in latest_build.split(".")]

            if local_build != latest_base:
                # Compare release chronology first when both builds map to known releases
                # (handles Win11 26H1=28000 Feb 2026 vs 26H2=26300 Sept 2026)
                if os_name in ("Windows 11", "Windows 10"):
                    rel_map = cls.WIN11_RELEASES if os_name == "Windows 11" else cls.WIN10_RELEASES
                    local_rel = rel_map.get(local_build)
                    latest_rel = rel_map.get(latest_base)
                    if local_rel and latest_rel:
                        local_dt = cls._parse_release_date(os_name, local_rel)
                        latest_dt = cls._parse_release_date(os_name, latest_rel)
                        if local_dt != datetime.min and latest_dt != datetime.min and local_dt != latest_dt:
                            return "Outdated" if local_dt < latest_dt else "Updated"

                if local_build < latest_base:
                    return "Outdated"
                return "Updated"

            # Same base build -- compare revision.
            return "Outdated" if local_ubr < latest_ubr else "Updated"

        except Exception as e:
            print(f"[Windows Version Compare] Error: {e}")
            return "Unknown"

    def check_windows_version_status(self, run_all_clicked=None, single_check=None):
        """Check local Windows version/build against latest Microsoft builds."""
        global _windows_version_cache

        if run_all_clicked is None:
            run_all_clicked = globals()["run_all_clicked"]
        if single_check is None:
            single_check = globals()["single_check"]

        if (
            _windows_version_cache is not None
            and not run_all_clicked
            and not single_check
        ):
            return _windows_version_cache

        # Get local Windows information
        local_info = get_local_windows_info()

        if not local_info:
            _windows_version_cache = {
                "OS": None,
                "Version": None,
                "Local Build": None,
                "Latest Build": None,
                "Status": "Unknown",
            }
            return _windows_version_cache

        product_name = local_info["ProductName"]
        display_version = local_info["DisplayVersion"]
        edition_id = local_info["EditionID"]
        edition = get_windows_edition(edition_id)
        local_build = local_info["Build"]
        local_ubr = local_info["UBR"]
        local_build_full = local_info["FullBuild"]

        # Determine OS
        os_name = get_windows_os_name(product_name, local_build)

        # Determine release
        release = None
        if os_name == "Windows 11":
            release = self.get_windows_11_release(local_build)
        elif os_name == "Windows 10":
            release = self.get_windows_10_release(local_build)
        elif os_name and os_name.startswith("Windows Server"):
            release = self.SERVER_RELEASES.get(local_build)

        # Fetch Microsoft information (scoped to the host OS family with per-URL isolation)
        builds = self.fetch_latest_builds(os_name=os_name)
        latest_build = self._select_latest_build(os_name, builds, release=release or display_version)
        status = self._determine_status(local_build, local_ubr, latest_build, os_name=os_name)

        # Combine OS and edition into one row
        os_edition = f"{os_name} {edition}" if edition else os_name

        # Format Windows release and initial release date
        version = release or display_version
        release_date = self.get_windows_release_date(os_name, version)

        if release_date:
            version = f"{version} (Released {release_date})"

        # Cache result
        _windows_version_cache = {
            "OS": os_edition,
            "Version": version,
            "Local Build": local_build_full,
            "Latest Build": latest_build,
            "Status": status,
        }

        return _windows_version_cache

    @staticmethod
    def get_windows_updates():
        """Get installed Windows updates."""
        installed_updates = []
        com_initialized = False

        def _collect_updates():
            import win32com.client
            collected = []
            svc = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
            for hotfix in svc.ExecQuery("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"):
                hotfix_id = str(getattr(hotfix, "HotFixID", "") or "")
                installed_on = str(getattr(hotfix, "InstalledOn", "") or "") or "Unknown"
                if hotfix_id:
                    collected.append(f"{hotfix_id} {installed_on}")
            return collected

        try:
            try:
                pythoncom.CoInitialize()
                com_initialized = True
            except pythoncom.com_error as ce:
                # RPC_E_CHANGED_MODE: thread already initialized with another apartment model
                if ce.hresult != -2147417850:
                    raise

            installed_updates = _collect_updates()

        except Exception as e:
            installed_updates.append(f"Error retrieving installed updates: {e}")

        finally:
            try:
                import gc
                gc.collect()
            except Exception:
                pass
            if com_initialized:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

        return installed_updates

    def display_windows_update_info(self):
        """
        Retrieves Windows updates, version status,
        and returns a formatted multi-line report.
        """
        updates = self.get_windows_updates()
        version_status = self.check_windows_version_status()

        info = {
            "Version Status": version_status,
            "Installed Updates": updates,
        }

        report = [""]
        keys = list(info.keys())

        for i, key in enumerate(keys):
            value = info[key]
            report.append(f"{key}:")

            if isinstance(value, dict):
                subkeys = list(value.keys())

                for j, (k, v) in enumerate(value.items()):
                    report.append(f"  {k}:")

                    if isinstance(v, dict):
                        subsubkeys = list(v.keys())
                        for subk_i, (subk, subv) in enumerate(v.items()):
                            report.append(f"    {subk}:")
                            for item in subv:
                                report.append(f"      - {item}")
                            if subk_i != len(subsubkeys) - 1:
                                report.append("–" * 50)
                    elif isinstance(v, list):
                        for item in v:
                            report.append(f"    - {item}")
                    else:
                        if k == "Status" and str(v).strip() == "Outdated":
                            report.append(f"    [!] {v}")
                        else:
                            report.append(f"    {v}")

                    if j != len(subkeys) - 1:
                        report.append("–" * 50)

            elif isinstance(value, list):
                for item in value:
                    report.append(f"  - {item}")

            else:
                report.append(f"  {value}")

            if i != len(keys) - 1:
                report.append("–" * 50)

        return "\n".join(report)


# ===== Windows Environment Integrity =====
class WindowsEnvironment:
    """Read-only audit of Windows registry environment hives, PATH integrity, critical variables, and runtime overrides."""

    _SYS_ENV_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    _USER_ENV_KEY = r"Environment"
    _VOL_ENV_KEY = r"Volatile Environment"

    _CRITICAL_OVERRIDE_NAMES = frozenset({
        "windir", "systemroot", "comspec", "pathext", "systemdrive",
        "programfiles", "programfiles(x86)", "commonprogramfiles", "psmodulepath",
    })
    _SUSPICIOUS_CMD_PATTERNS = (
        re.compile(r"\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)\b", re.IGNORECASE),
        re.compile(r"\bcmd(?:\.exe)?\s*/[ck]\b", re.IGNORECASE),
        re.compile(r"https?://", re.IGNORECASE),
        re.compile(r"(?:&&|\|\|)"),
    )
    _PS_SUSPICIOUS_RE = re.compile(
        r"(?:\b(?:Invoke-Expression|iex|DownloadString|DownloadFile|WebClient|FromBase64String|Net\.Sockets)\b"
        r"|-[Ee](?:nc|ncodedCommand)?\s+[A-Za-z0-9+/=]{20,}"
        r"|-WindowStyle\s+Hidden"
        r"|https?://)",
        re.IGNORECASE,
    )
    _UNRESOLVED_VAR_RE = re.compile(r"%([A-Za-z0-9_() -]{1,64})%")

    # Concrete write/ownership bits only (GENERIC_ALL / GENERIC_WRITE expanded accurately in _check_dacl_writable)
    _WRITE_DIR_MASK = 0x00000002 | 0x00000004 | 0x00040000 | 0x00080000
    _WRITE_REG_MASK = 0x00000002 | 0x00000004 | 0x00040000 | 0x00080000

    _NON_ADMIN_SIDS = {
        "S-1-1-0": "Everyone",
        "S-1-5-32-545": "BUILTIN\\Users",
        "S-1-5-11": "Authenticated Users",
        "S-1-5-4": "Interactive",
    }
    _USER_PATH_RISKY_SIDS = {
        "S-1-1-0": "Everyone",
        "S-1-5-32-545": "BUILTIN\\Users",
    }

    @staticmethod
    def _read_env_hive(root, subkey):
        """Read all string environment values from a registry hive key. Returns (accessible, values_list, err)."""
        entries = []
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                idx = 0
                while True:
                    try:
                        name, val, reg_type = winreg.EnumValue(key, idx)
                        idx += 1
                        if reg_type in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(val, str):
                            entries.append((name, val, reg_type))
                    except OSError:
                        break
            return True, entries, None
        except FileNotFoundError:
            return False, [], "Not found"
        except PermissionError:
            return False, [], "Access Denied"
        except Exception as e:
            return False, [], str(e)

    @classmethod
    def _check_dacl_writable(cls, dacl, write_mask, sid_map):
        """Return list of human-readable principal labels from sid_map that have write access in dacl."""
        if dacl is None:
            return ["Everyone (NULL DACL)"] if "S-1-1-0" in sid_map else []
        allow_types = {win32security.ACCESS_ALLOWED_ACE_TYPE}
        deny_types = {win32security.ACCESS_DENIED_ACE_TYPE}
        object_types = set()
        if hasattr(win32security, "ACCESS_ALLOWED_OBJECT_ACE_TYPE"):
            allow_types.add(win32security.ACCESS_ALLOWED_OBJECT_ACE_TYPE)
            object_types.add(win32security.ACCESS_ALLOWED_OBJECT_ACE_TYPE)
        if hasattr(win32security, "ACCESS_DENIED_OBJECT_ACE_TYPE"):
            deny_types.add(win32security.ACCESS_DENIED_OBJECT_ACE_TYPE)
            object_types.add(win32security.ACCESS_DENIED_OBJECT_ACE_TYPE)
        inherit_only_flag = getattr(win32security, "INHERIT_ONLY_ACE", 0x08)

        denied_masks = {}
        allowed = []
        try:
            ace_count = dacl.GetAceCount()
        except Exception:
            return []
        for i in range(ace_count):
            try:
                ace = dacl.GetAce(i)
                ace_type, ace_flags = ace[0]
                if ace_type not in allow_types and ace_type not in deny_types:
                    continue
                if ace_flags & inherit_only_flag:
                    continue
                mask = ace[1]
                sid_obj = ace[4] if (ace_type in object_types and len(ace) >= 5) else ace[2]
                sid_str = win32security.ConvertSidToStringSid(sid_obj)
            except (TypeError, IndexError, win32security.error):
                continue
            if sid_str not in sid_map:
                continue
            # Expand GENERIC_ALL (full write + DAC/owner) and GENERIC_WRITE (data/subkey write only),
            # then clear generic bits so concrete allow/deny bitmasks cancel accurately.
            eff_bits = int(mask) & 0xFFFFFFFF
            if eff_bits & 0x10000000:  # GENERIC_ALL
                eff_bits |= write_mask
            if eff_bits & 0x40000000:  # GENERIC_WRITE
                eff_bits |= (0x00000002 | 0x00000004)
            eff_bits &= ~0xF0000000
            if ace_type in deny_types:
                denied_masks[sid_str] = denied_masks.get(sid_str, 0) | eff_bits
            elif ace_type in allow_types:
                effective = eff_bits & ~denied_masks.get(sid_str, 0)
                if (effective & write_mask) and sid_map[sid_str] not in allowed:
                    allowed.append(sid_map[sid_str])
        return allowed

    @classmethod
    def _is_dir_writable_by_non_admins(cls, dir_path, sid_map):
        """Check directory NTFS DACL read-only for write access granted to any SID in sid_map."""
        try:
            sd = win32security.GetFileSecurity(dir_path, win32security.DACL_SECURITY_INFORMATION)
            dacl = sd.GetSecurityDescriptorDacl()
            return cls._check_dacl_writable(dacl, cls._WRITE_DIR_MASK, sid_map)
        except Exception:
            return []

    @classmethod
    def _check_sys_env_reg_acl(cls):
        """Verify HKLM System Environment registry key is not writable by non-admin principals."""
        try:
            sd = win32security.GetNamedSecurityInfo(
                r"MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                win32security.SE_REGISTRY_KEY,
                win32security.DACL_SECURITY_INFORMATION,
            )
            dacl = sd.GetSecurityDescriptorDacl()
            return cls._check_dacl_writable(dacl, cls._WRITE_REG_MASK, cls._NON_ADMIN_SIDS)
        except Exception:
            return []

    @staticmethod
    def _is_network_path(path_str):
        """Detect UNC paths or mapped remote drives without triggering slow SMB disk I/O."""
        s = (path_str or "").strip().strip('"')
        if not s:
            return False
        if s.startswith(("\\\\", "//")):
            return True
        if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
            try:
                k32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)
                k32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
                k32.GetDriveTypeW.restype = ctypes.c_uint
                if k32.GetDriveTypeW(f"{s[0]}:\\") == 4:  # DRIVE_REMOTE
                    return True
            except Exception:
                pass
        return False

    @classmethod
    def _has_network_path_entry(cls, raw_val):
        """Return True if raw_val (single path or semicolon-delimited list) contains a UNC/remote path."""
        return any(cls._is_network_path(p) for p in str(raw_val or "").split(";") if p.strip())

    @staticmethod
    def _is_relative_path(path_str):
        """Return True if a non-empty PATH entry is relative (not drive-anchored and not UNC)."""
        s = (path_str or "").strip().strip('"')
        if not s:
            return False
        if s.startswith(("\\\\", "//")):
            return False
        if len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("\\", "/"):
            return False
        if len(s) == 2 and s[0].isalpha() and s[1] == ":":
            return True  # e.g. 'C:' without trailing slash is CWD-relative on Windows
        return True

    @classmethod
    def _expand_env_with_map(cls, raw_val, env_lookup):
        """Expand %VAR% references case-insensitively using env_lookup + os.environ; return (expanded, unresolved_list)."""
        unresolved = []

        def _repl(match):
            token = match.group(1)
            kl = token.lower()
            if kl in env_lookup:
                return env_lookup[kl]
            for ek, ev in os.environ.items():
                if ek.lower() == kl:
                    return ev
            unresolved.append(f"%{token}%")
            return match.group(0)

        expanded = cls._UNRESOLVED_VAR_RE.sub(_repl, raw_val)
        return expanded, unresolved

    @staticmethod
    def _get_documents_dir():
        """Resolve current user's Documents folder (handling OneDrive Known Folder Move)."""
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as k:
                val, _ = winreg.QueryValueEx(k, "Personal")
                if isinstance(val, str) and val.strip():
                    expanded = os.path.expandvars(val.strip())
                    if os.path.isdir(expanded):
                        return expanded
        except Exception:
            pass
        return os.path.join(os.path.expanduser("~"), "Documents")

    def get_windows_environment(self):
        """Run all Windows Environment Integrity checks (cached cleanly across audit scoring)."""
        global _windows_env_cache
        if _windows_env_cache is not None and not run_all_clicked and not single_check:
            return _windows_env_cache

        if sys.platform != "win32":
            _windows_env_cache = {"verdict": "Unknown", "error": "Windows only"}
            return _windows_env_cache

        detections = []
        informational = []

        # 1. Read Registry Environment Hives
        sys_ok, sys_entries, sys_err = self._read_env_hive(winreg.HKEY_LOCAL_MACHINE, self._SYS_ENV_KEY)
        usr_ok, usr_entries, usr_err = self._read_env_hive(winreg.HKEY_CURRENT_USER, self._USER_ENV_KEY)
        vol_ok, vol_entries, vol_err = self._read_env_hive(winreg.HKEY_CURRENT_USER, self._VOL_ENV_KEY)

        if not sys_ok and not usr_ok:
            _windows_env_cache = {"verdict": "Unknown", "error": sys_err or usr_err or "Registry unavailable"}
            return _windows_env_cache

        sys_map = {k.lower(): (k, v, t) for k, v, t in sys_entries}
        usr_map = {k.lower(): (k, v, t) for k, v, t in usr_entries}
        vol_map = {k.lower(): (k, v, t) for k, v, t in vol_entries}

        # Combined expansion lookup (process env + System + User + Volatile)
        expand_lookup = {k.lower(): v for k, v in os.environ.items()}
        for src_map in (sys_map, usr_map, vol_map):
            for kl, (_orig_k, val, _t) in src_map.items():
                if "%" not in val:
                    expand_lookup[kl] = val

        # Check System Environment registry ACL
        sys_reg_writers = self._check_sys_env_reg_acl() if sys_ok else []
        sys_reg_issues = []
        if not sys_ok:
            sys_reg_issues.append(f"Unreadable ({sys_err})")
        elif sys_reg_writers:
            msg = f"Writable by non-admin principal(s): {', '.join(sys_reg_writers)}"
            sys_reg_issues.append(msg)
            detections.append(f"System Environment registry key {msg}")

        usr_reg_issues = []
        if not usr_ok and usr_err != "Not found":
            usr_reg_issues.append(f"Unreadable ({usr_err})")

        vol_reg_issues = []
        if not vol_ok and vol_err != "Not found":
            vol_reg_issues.append(f"Unreadable ({vol_err})")

        # 2. PATH Integrity (from Registry, avoiding PyInstaller _MEIPASS process PATH pollution)
        writable_dirs = []
        relative_paths = []
        network_paths = []
        unresolved_vars = []
        sys_path_info_notes = []
        usr_path_info_notes = []

        def _audit_path_value(scope_label, raw_path, sid_map, info_notes):
            if raw_path is None or not str(raw_path).strip():
                if scope_label == "System":
                    detections.append("System PATH is missing or empty")
                    return "Missing"
                return "Not configured"
            raw_parts = raw_path.split(";")
            seen_norm = set()
            empty_cnt = 0
            dup_cnt = 0
            missing_cnt = 0
            scope_has_finding = False

            for idx_p, part in enumerate(raw_parts):
                stripped = part.strip()
                if not stripped:
                    # Trailing semicolon is benign; internal ';;' is an empty entry
                    if idx_p < len(raw_parts) - 1:
                        empty_cnt += 1
                    continue

                expanded, unres = self._expand_env_with_map(stripped, expand_lookup)
                for tok in unres:
                    unresolved_vars.append((f"{scope_label} PATH", tok, stripped))

                cleaned = expanded.strip().strip('"')
                if not cleaned:
                    continue

                # Skip path-form and disk checks when an unresolved %VAR% token remains
                if unres or cleaned.startswith("%"):
                    continue

                norm_key = os.path.normcase(os.path.normpath(cleaned))
                if norm_key in seen_norm:
                    dup_cnt += 1
                    continue
                seen_norm.add(norm_key)

                # Check network / UNC BEFORE os.path.isdir() so unreachable shares never hang
                if self._is_network_path(cleaned):
                    entry_desc = f"[{scope_label}] {cleaned}"
                    network_paths.append(entry_desc)
                    detections.append(f"Network path in {scope_label} PATH: {cleaned}")
                    scope_has_finding = True
                    continue

                if self._is_relative_path(cleaned):
                    entry_desc = f"[{scope_label}] {cleaned}"
                    relative_paths.append(entry_desc)
                    detections.append(f"Relative path in {scope_label} PATH: {cleaned}")
                    scope_has_finding = True
                    continue

                if not os.path.isdir(cleaned):
                    missing_cnt += 1
                    continue

                writers = self._is_dir_writable_by_non_admins(cleaned, sid_map)
                if writers:
                    entry_desc = f"[{scope_label}] {cleaned} ({', '.join(writers)})"
                    writable_dirs.append(entry_desc)
                    detections.append(f"Writable {scope_label} PATH directory: {cleaned} ({', '.join(writers)})")
                    scope_has_finding = True

            if empty_cnt:
                info_notes.append(f"{empty_cnt} empty entry(ies)")
            if dup_cnt:
                info_notes.append(f"{dup_cnt} duplicate entry(ies)")
            if missing_cnt:
                info_notes.append(f"{missing_cnt} nonexistent directory(ies)")
            if info_notes:
                informational.append(f"{scope_label} PATH: {', '.join(info_notes)}")

            if scope_has_finding:
                return "Review (Exposure Detected)"
            if info_notes:
                return f"Valid ({', '.join(info_notes)})"
            return "Valid"

        raw_sys_path = sys_map["path"][1] if "path" in sys_map else None
        raw_usr_path = usr_map["path"][1] if "path" in usr_map else None

        sys_path_status = (
            _audit_path_value("System", raw_sys_path, self._NON_ADMIN_SIDS, sys_path_info_notes)
            if sys_ok
            else "Unreadable"
        )
        usr_path_status = (
            _audit_path_value("User", raw_usr_path, self._USER_PATH_RISKY_SIDS, usr_path_info_notes)
            if (usr_ok or usr_err == "Not found")
            else "Unreadable"
        )

        # 3. Critical Windows Variables
        sys_root = (os.environ.get("SystemRoot") or "").strip()
        windir_val = (os.environ.get("WINDIR") or "").strip()
        sys_drive = (os.environ.get("SystemDrive") or "").strip()
        comspec_raw = (sys_map["comspec"][1] if "comspec" in sys_map else os.environ.get("ComSpec") or "").strip()
        comspec_exp, comspec_unres = self._expand_env_with_map(comspec_raw, expand_lookup)
        pathext_raw = (sys_map["pathext"][1] if "pathext" in sys_map else os.environ.get("PATHEXT") or "").strip()

        sys_root_ok = bool(sys_root) and os.path.isdir(sys_root)
        windir_ok = bool(windir_val) and os.path.isdir(windir_val) and (
            not sys_root_ok or os.path.normcase(os.path.normpath(windir_val)) == os.path.normcase(os.path.normpath(sys_root))
        )
        sys_drive_ok = bool(re.fullmatch(r"[A-Za-z]:", sys_drive)) and os.path.isdir(sys_drive + "\\")
        expected_cmd = os.path.normcase(os.path.join(sys_root, "System32", "cmd.exe")) if sys_root else ""
        comspec_ok = (
            bool(comspec_exp)
            and os.path.isfile(comspec_exp)
            and (not expected_cmd or os.path.normcase(os.path.normpath(comspec_exp)) == expected_cmd)
        )
        pathext_items = [x.strip().upper() for x in pathext_raw.split(";") if x.strip()]
        required_exts = {".COM", ".EXE", ".BAT", ".CMD"}
        bad_pathext_items = [x for x in pathext_items if not re.fullmatch(r"\.[A-Z0-9_]{1,10}", x)]
        pathext_ok = required_exts.issubset(set(pathext_items)) and not bad_pathext_items

        critical_vars = {
            "SystemRoot": (sys_root or "Missing", sys_root_ok),
            "WINDIR": (windir_val or "Missing", windir_ok),
            "SystemDrive": (sys_drive or "Missing", sys_drive_ok),
            "ComSpec": (comspec_exp or "Missing", comspec_ok),
            "PATHEXT": (pathext_raw or "Missing", pathext_ok),
        }
        for cname, (cval, cok) in critical_vars.items():
            if not cok:
                detections.append(f"Invalid critical variable {cname}: {cval}")
        for tok in comspec_unres:
            unresolved_vars.append(("System ComSpec", tok, comspec_raw))

        # 4. Execution and Runtime Overrides
        # 4a. CMD AutoRun (HKLM, HKCU, WOW6432Node)
        cmd_autorun = []
        for root, scope_name, subk in (
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Command Processor"),
            (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Command Processor"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM (WOW6432)", r"Software\WOW6432Node\Microsoft\Command Processor"),
        ):
            try:
                with winreg.OpenKey(root, subk, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    val, _ = winreg.QueryValueEx(k, "AutoRun")
                    if isinstance(val, str) and val.strip():
                        cmd_autorun.append((scope_name, val.strip()))
                        detections.append(f"CMD AutoRun configured ({scope_name}): {val.strip()[:100]}")
            except OSError:
                continue

        # 4b. PowerShell AutoRun (6 startup profile paths)
        docs_dir = self._get_documents_dir()
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        ps_profile_candidates = [
            ("AllUsersAllHosts (WinPS)", os.path.join(sys_root or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "profile.ps1"), True),
            ("AllUsersCurrentHost (WinPS)", os.path.join(sys_root or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "Microsoft.PowerShell_profile.ps1"), True),
            ("AllUsersAllHosts (PS7)", os.path.join(prog_files, "PowerShell", "7", "profile.ps1"), True),
            ("CurrentUserAllHosts (WinPS)", os.path.join(docs_dir, "WindowsPowerShell", "profile.ps1"), False),
            ("CurrentUserCurrentHost (WinPS)", os.path.join(docs_dir, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"), False),
            ("CurrentUserAllHosts (PS7)", os.path.join(docs_dir, "PowerShell", "profile.ps1"), False),
            ("CurrentUserCurrentHost (PS7)", os.path.join(docs_dir, "PowerShell", "Microsoft.PowerShell_profile.ps1"), False),
        ]
        ps_autorun = []
        for p_scope, p_path, is_machine_scope in ps_profile_candidates:
            try:
                if os.path.isfile(p_path) and os.path.getsize(p_path) > 0:
                    susp = False
                    try:
                        with open(p_path, "rb") as pf:
                            raw_bytes = pf.read(32768)
                        if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                            sample = raw_bytes.decode("utf-16", errors="replace")
                        elif b"\x00" in raw_bytes[:256]:
                            sample = raw_bytes.decode("utf-16-le", errors="replace")
                        else:
                            sample = raw_bytes.decode("utf-8-sig", errors="replace")
                        susp = bool(self._PS_SUSPICIOUS_RE.search(sample))
                    except OSError:
                        pass
                    ps_autorun.append((p_scope, p_path, is_machine_scope or susp))
                    if is_machine_scope or susp:
                        detections.append(f"PowerShell profile detected ({p_scope}): {p_path}")
                    else:
                        informational.append(f"User PowerShell profile present ({p_scope}): {p_path}")
            except OSError:
                continue

        # 4c. Runtime Injection / Startup Variables across HKLM, HKCU, Volatile, and Process Env
        def _collect_vars(var_names):
            found = []
            seen_kv = set()
            sources = [
                ("HKLM", sys_map),
                ("HKCU", usr_map),
                ("Volatile", vol_map),
            ]
            for vname in var_names:
                vl = vname.lower()
                reg_vals = set()
                for s_label, s_map in sources:
                    if vl in s_map:
                        orig_k, val, _ = s_map[vl]
                        val_s = val.strip()
                        if val_s:
                            key_id = (s_label, orig_k.lower(), val_s)
                            if key_id not in seen_kv:
                                seen_kv.add(key_id)
                                found.append((s_label, orig_k, val_s))
                            reg_vals.add(val_s)
                proc_v = (os.environ.get(vname) or "").strip()
                if proc_v and proc_v not in reg_vals:
                    found.append(("Process", vname, proc_v))
            return found

        dotnet_prof = _collect_vars(["COR_ENABLE_PROFILING", "COR_PROFILER", "COR_PROFILER_PATH", "COR_PROFILER_PATH_32", "COR_PROFILER_PATH_64"])
        coreclr_prof = _collect_vars(["CORECLR_ENABLE_PROFILING", "CORECLR_PROFILER", "CORECLR_PROFILER_PATH", "CORECLR_PROFILER_PATH_32", "CORECLR_PROFILER_PATH_64"])
        python_ov = _collect_vars(["PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME"])
        node_ov = _collect_vars(["NODE_OPTIONS", "NODE_PATH"])
        java_ov = _collect_vars(["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"])

        if any(k.upper() != "COR_ENABLE_PROFILING" or v == "1" for _, k, v in dotnet_prof):
            detections.append(".NET Profiling environment variable configured")
        if any(k.upper() != "CORECLR_ENABLE_PROFILING" or v == "1" for _, k, v in coreclr_prof):
            detections.append("CoreCLR Profiling environment variable configured")
        for s_lbl, k, v in python_ov:
            if k.upper() == "PYTHONSTARTUP" or self._has_network_path_entry(v):
                detections.append(f"Python runtime override ({s_lbl} {k}={v[:80]})")
            else:
                informational.append(f"Python override ({s_lbl} {k})")
        for s_lbl, k, v in node_ov:
            if re.search(r"(?:--require|-r\b|--import|--inspect)", v, re.IGNORECASE) or self._has_network_path_entry(v):
                detections.append(f"Node.js startup injection option ({s_lbl} {k}={v[:80]})")
            else:
                informational.append(f"Node.js option ({s_lbl} {k})")
        for s_lbl, k, v in java_ov:
            if re.search(r"(?:-javaagent|-agentlib|-agentpath)", v, re.IGNORECASE):
                detections.append(f"Java agent startup option ({s_lbl} {k}={v[:80]})")
            else:
                informational.append(f"Java option ({s_lbl} {k})")

        # 5. Environment Variable Anomalies
        suspicious_exec_refs = []
        unexpected_overrides = []
        skip_exec_scan = {"path", "comspec", "psmodulepath", "pathext", "prompt"}

        for scope_name, entries in (("System", sys_entries), ("User", usr_entries), ("Volatile", vol_entries)):
            for var_name, val, reg_type in entries:
                vl = var_name.lower()
                val_s = val.strip()
                if not val_s:
                    continue

                # Unresolved %VAR% in REG_EXPAND_SZ (outside PATH/ComSpec already scanned)
                if reg_type == winreg.REG_EXPAND_SZ and vl not in ("path", "comspec"):
                    _, unres = self._expand_env_with_map(val_s, expand_lookup)
                    for tok in unres:
                        unresolved_vars.append((f"{scope_name} {var_name}", tok, val_s[:80]))

                # Unexpected User / Volatile overrides of critical System variables (e.g. HKCU\Environment\windir UAC bypass)
                if scope_name in ("User", "Volatile") and vl in self._CRITICAL_OVERRIDE_NAMES:
                    # Allow harmless Volatile SystemDrive/PSModulePath only if identical to System (after expansion); otherwise flag
                    sys_ref = sys_map[vl][1].strip() if vl in sys_map else (os.environ.get(var_name) or "").strip()
                    val_exp, _ = self._expand_env_with_map(val_s, expand_lookup)
                    ref_exp, _ = self._expand_env_with_map(sys_ref, expand_lookup) if sys_ref else ("", [])
                    val_norm = os.path.normcase(os.path.normpath(val_exp.strip())) if val_exp.strip() else ""
                    ref_norm = os.path.normcase(os.path.normpath(ref_exp.strip())) if ref_exp.strip() else ""
                    if scope_name == "User" or (not ref_norm) or (val_norm != ref_norm):
                        unexpected_overrides.append((scope_name, var_name, val_s))
                        detections.append(f"Critical variable overridden in {scope_name} hive: {var_name}={val_s[:80]}")
                        if scope_name == "User":
                            usr_reg_issues.append(f"Overrides critical variable {var_name}")
                        else:
                            vol_reg_issues.append(f"Overrides critical variable {var_name}")

                # Suspicious executable / command-chaining / URL references in non-standard env vars
                if vl not in skip_exec_scan:
                    # Skip well-known benign URL-holding proxy/config vars handled by SuspiciousProxy
                    if vl in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
                        continue
                    if any(pat.search(val_s) for pat in self._SUSPICIOUS_CMD_PATTERNS):
                        snippet = val_s if len(val_s) <= 90 else val_s[:87] + "..."
                        suspicious_exec_refs.append((scope_name, var_name, snippet))
                        detections.append(f"Suspicious command reference in {scope_name} {var_name}")

        if unresolved_vars:
            informational.append(f"{len(unresolved_vars)} unresolved environment variable token(s)")

        verdict = "Detected" if detections else "Default"

        _windows_env_cache = {
            "verdict": verdict,
            "detections": detections,
            "informational": informational,
            "registry_hives": {
                "system": {
                    "path": f"HKLM\\{self._SYS_ENV_KEY}",
                    "status": "Valid" if not sys_reg_issues else f"Warning ({'; '.join(sys_reg_issues)})",
                },
                "user": {
                    "path": f"HKCU\\{self._USER_ENV_KEY}",
                    "status": "Valid" if not usr_reg_issues else f"Warning ({'; '.join(usr_reg_issues)})",
                },
                "volatile": {
                    "path": f"HKCU\\{self._VOL_ENV_KEY}",
                    "status": "Valid" if not vol_reg_issues else f"Warning ({'; '.join(vol_reg_issues)})",
                },
            },
            "path_integrity": {
                "system_path": sys_path_status,
                "user_path": usr_path_status,
                "writable_dirs": writable_dirs,
                "relative_paths": relative_paths,
                "network_paths": network_paths,
            },
            "critical_vars": critical_vars,
            "execution_overrides": {
                "cmd_autorun": cmd_autorun,
                "powershell_autorun": ps_autorun,
                "dotnet_profiling": dotnet_prof,
                "coreclr_profiling": coreclr_prof,
                "python_overrides": python_ov,
                "node_options": node_ov,
                "java_options": java_ov,
            },
            "anomalies": {
                "unresolved_vars": unresolved_vars,
                "suspicious_exec_refs": suspicious_exec_refs,
                "unexpected_overrides": unexpected_overrides,
            },
        }
        return _windows_env_cache

    def format_windows_environment(self, data):
        """Render Windows Environment Integrity report in structured sections."""
        if not isinstance(data, dict) or data.get("verdict") == "Unknown":
            err = data.get("error", "Unavailable") if isinstance(data, dict) else "Unavailable"
            return f"\n  Unable to inspect environment ({err})"

        sep = "–" * 50
        lines = [""]

        # 1. Registry Environment Variables
        hives = data.get("registry_hives") or {}
        lines.append("Registry Environment Variables:")
        for label, key in (
            ("System Environment", "system"),
            ("User Environment", "user"),
            ("Volatile Environment", "volatile"),
        ):
            h = hives.get(key) or {}
            h_status = h.get("status", "Unknown")
            lines.append(f"  {label}:")
            lines.append(f"    {h.get('path', 'N/A')}")
            if str(h_status).startswith("Warning"):
                lines.append(f"    [!] {h_status}")
            else:
                lines.append(f"    {h_status}")
            if key != "volatile":
                lines.append("")

        lines.append("")
        lines.append(sep)

        # 2. PATH Integrity
        pi = data.get("path_integrity") or {}
        lines.append("PATH Integrity:")
        sys_p = pi.get("system_path", "Unknown")
        usr_p = pi.get("user_path", "Unknown")
        lines.append("  System PATH:")
        lines.append(f"    [!] {sys_p}" if str(sys_p).startswith(("Review", "Missing")) else f"    {sys_p}")
        lines.append("  User PATH:")
        lines.append(f"    [!] {usr_p}" if str(usr_p).startswith("Review") else f"    {usr_p}")

        for lbl, key in (
            ("Writable PATH Directories", "writable_dirs"),
            ("Relative Paths", "relative_paths"),
            ("Network Paths", "network_paths"),
        ):
            items = pi.get(key) or []
            lines.append(f"  {lbl}:")
            if not items:
                lines.append("    None detected")
            else:
                for it in items[:15]:
                    lines.append(f"    [!] {it}")
                if len(items) > 15:
                    lines.append(f"    ... (+{len(items) - 15} more)")

        lines.append("")
        lines.append(sep)

        # 3. Critical Windows Variables
        cv = data.get("critical_vars") or {}
        lines.append("Critical Windows Variables:")
        for cname in ("SystemRoot", "WINDIR", "SystemDrive", "ComSpec", "PATHEXT"):
            val, is_ok = cv.get(cname, ("Missing", False))
            lines.append(f"  {cname}:")
            if cname == "PATHEXT":
                lines.append("    Valid" if is_ok else f"    [!] Invalid ({val})")
            else:
                state = "Valid" if is_ok else "Invalid"
                prefix = "    " if is_ok else "    [!] "
                lines.append(f"{prefix}{val} ({state})")

        lines.append("")
        lines.append(sep)

        # 4. Execution and Runtime Overrides
        eo = data.get("execution_overrides") or {}
        lines.append("Execution and Runtime Overrides:")

        def _redact_env(raw_val, max_len=220):
            s = str(raw_val or "")
            # Redact URL-embedded credentials (scheme://user:pass@host)
            s = re.sub(
                r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@\"']+:)([^\s@\"']+)(@)",
                r"\1[REDACTED]\3",
                s,
            )
            # Redact JVM/CLI secret options (e.g. -Djavax.net.ssl.keyStorePassword=..., --token=..., secret=...)
            s = re.sub(
                r"(?i)((?:-D[\w.]*?(?:password|passwd|pwd|secret|token|key)|(?:--?|/)?(?:password|passwd|pwd|secret|token|api[-_]?key|auth[-_]?token))(?:\s*[=:]\s*|\s+))(?:\"[^\"]*\"|'[^']*'|\S+)",
                r"\1[REDACTED]",
                s,
            )
            if len(s) > max_len:
                return s[: max_len - 3].rstrip() + "..."
            return s

        cmd_ar = eo.get("cmd_autorun") or []
        lines.append("  CMD AutoRun:")
        if not cmd_ar:
            lines.append("    Not configured")
        else:
            for sc, val in cmd_ar:
                lines.append(f"    [!] {sc}: {_redact_env(val)}")

        ps_ar = eo.get("powershell_autorun") or []
        lines.append("  PowerShell AutoRun:")
        if not ps_ar:
            lines.append("    Not configured")
        else:
            for p_scope, p_path, is_risky in ps_ar:
                if is_risky:
                    lines.append(f"    [!] {p_scope}: {p_path}")
                else:
                    lines.append(f"    Configured (Informational) — {p_scope}: {p_path}")

        for lbl, key in (
            (".NET Profiling", "dotnet_profiling"),
            ("CoreCLR Profiling", "coreclr_profiling"),
            ("Python Runtime Overrides", "python_overrides"),
            ("Node.js Startup Options", "node_options"),
            ("Java Startup Options", "java_options"),
        ):
            items = eo.get(key) or []
            lines.append(f"  {lbl}:")
            if not items:
                lines.append("    Not configured")
            else:
                for sc, vname, vval in items:
                    is_risky = False
                    if key in ("dotnet_profiling", "coreclr_profiling"):
                        is_risky = (vname.upper() not in ("COR_ENABLE_PROFILING", "CORECLR_ENABLE_PROFILING") or vval == "1")
                    elif key == "python_overrides":
                        is_risky = (vname.upper() == "PYTHONSTARTUP" or self._has_network_path_entry(vval))
                    elif key == "node_options":
                        is_risky = bool(re.search(r"(?:--require|-r\b|--import|--inspect)", vval, re.IGNORECASE)) or self._has_network_path_entry(vval)
                    elif key == "java_options":
                        is_risky = bool(re.search(r"(?:-javaagent|-agentlib|-agentpath)", vval, re.IGNORECASE))
                    prefix = "    [!] " if is_risky else "    "
                    lines.append(f"{prefix}{sc}: {vname}={_redact_env(vval)}")

        lines.append("")
        lines.append(sep)

        # 5. Environment Variable Anomalies
        an = data.get("anomalies") or {}
        lines.append("Environment Variable Anomalies:")

        unres = an.get("unresolved_vars") or []
        lines.append("  Unresolved Variables:")
        if not unres:
            lines.append("    None detected")
        else:
            for sc, tok, raw_s in unres[:15]:
                lines.append(f"    {sc}: {tok} (in {_redact_env(raw_s)})")
            if len(unres) > 15:
                lines.append(f"    ... (+{len(unres) - 15} more)")

        srefs = an.get("suspicious_exec_refs") or []
        lines.append("  Suspicious Executable References:")
        if not srefs:
            lines.append("    None detected")
        else:
            for sc, vname, snip in srefs[:15]:
                lines.append(f"    [!] {sc} {vname}: {_redact_env(snip)}")
            if len(srefs) > 15:
                lines.append(f"    ... (+{len(srefs) - 15} more)")

        uov = an.get("unexpected_overrides") or []
        lines.append("  Unexpected Overrides:")
        if not uov:
            lines.append("    None detected")
        else:
            for sc, vname, vval in uov[:15]:
                lines.append(f"    [!] {sc} overrides {vname}={_redact_env(vval)}")
            if len(uov) > 15:
                lines.append(f"    ... (+{len(uov) - 15} more)")

        return "\n".join(lines)

    def show_windows_environment(self):
        data = self.get_windows_environment()
        return self.format_windows_environment(data)
