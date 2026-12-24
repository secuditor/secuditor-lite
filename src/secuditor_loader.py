# Secuditor Database Loader – Copyright (c) 2026 Menahem Levinski

import contextlib
import csv
import hashlib
import io
import json
import os
import posixpath
import re
import sqlite3
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, unquote, urljoin

import requests
from requests.adapters import HTTPAdapter


class _LoaderHybridSSLAdapter(HTTPAdapter):
    """Verify HTTPS against both the Windows OS trust store and certifi CA bundle."""

    def _build_ssl_context(self):
        ctx = ssl.create_default_context()
        try:
            import certifi
            ctx.load_verify_locations(cafile=certifi.where())
        except Exception:
            pass
        return ctx

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self._build_ssl_context()
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = self._build_ssl_context()
        return super().proxy_manager_for(*args, **kwargs)


def _new_hybrid_session():
    session = requests.Session()
    session.mount("https://", _LoaderHybridSSLAdapter())
    return session


# ===== CENTRAL APP CONFIGURATION (data/configuration.json) =====
_DEFAULT_CONFIG = {
    "app": {
        "name": "Secuditor Lite",
        "version": "2.5.1",
        "copyright": "Copyright © 2026 Menahem Levinski. All rights reserved.",
        "default_theme": "light",
    },
    "links": {
        "website_url": "https://secuditor.com",
        "website_display": "www.secuditor.com",
        "contact_email": "info@secuditor.com",
        "privacy_policy_url": "https://github.com/secuditor/secuditor-lite/blob/main/PRIVACY.md",
        "license_url": "https://github.com/secuditor/secuditor-lite/blob/main/LICENSE.txt",
    },
    "updates": {
        "version_url": "https://updates.secuditor.com/version.json",
        "oui_version_url": "https://updates.secuditor.com/oui-version.json",
        "oui_csv_url": "https://updates.secuditor.com/oui.csv",
    },
}

_ALLOWED_OUI_HOSTS = {"updates.secuditor.com", "secuditor.com", "www.secuditor.com"}
_CONFIG_CACHE = None


def _resolve_data_file(relative_path):
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), relative_path)


def load_app_config(force_reload=False):
    """Load data/configuration.json with safe built-in defaults on missing or malformed JSON."""
    global _CONFIG_CACHE
    if _CONFIG_CACHE is not None and not force_reload:
        return _CONFIG_CACHE

    merged = {sec: dict(vals) for sec, vals in _DEFAULT_CONFIG.items()}
    cfg_path = _resolve_data_file(os.path.join("data", "configuration.json"))
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            for sec, defaults in _DEFAULT_CONFIG.items():
                sec_data = raw.get(sec)
                if isinstance(sec_data, dict):
                    for key, default_val in defaults.items():
                        val = sec_data.get(key)
                        if isinstance(val, type(default_val)) and (not isinstance(val, str) or val.strip()):
                            merged[sec][key] = val.strip() if isinstance(val, str) else val
    except Exception:
        pass

    _CONFIG_CACHE = merged
    return _CONFIG_CACHE


def get_config_value(section, key, default=None):
    """Return a validated value from data/configuration.json with built-in fallback."""
    cfg = load_app_config()
    sec_dict = cfg.get(section)
    if isinstance(sec_dict, dict) and key in sec_dict:
        return sec_dict[key]
    fallback_sec = _DEFAULT_CONFIG.get(section, {})
    if key in fallback_sec:
        return fallback_sec[key]
    return default


def _is_safe_oui_url(url):
    """Enforce HTTPS + allowlisted Secuditor host for OUI update URLs."""
    if not isinstance(url, str):
        return False
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        return False
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _ALLOWED_OUI_HOSTS:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    try:
        if parsed.port not in (None, 443):
            return False
    except ValueError:
        return False
    raw_path = parsed.path or ""
    if not raw_path or raw_path == "/":
        return False
    decoded = unquote(raw_path)
    decoded_twice = unquote(decoded)
    for candidate in (raw_path, decoded, decoded_twice):
        if "\\" in candidate or ".." in candidate.split("/"):
            return False
    norm_p = posixpath.normpath(decoded)
    return bool(norm_p and norm_p not in (".", "/"))


def _safe_get_validated(session, url, validator, headers=None, timeout=4, max_redirects=3, max_bytes=16 * 1024 * 1024):
    """Perform an HTTPS GET while re-validating every redirect hop against `validator` and capping response size."""
    current_url = url.strip() if isinstance(url, str) else ""
    if not validator(current_url):
        raise ValueError(f"Blocked unsafe URL: {current_url}")
    for _hop in range(max_redirects + 1):
        resp = session.get(
            current_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        if resp.status_code in (301, 302, 303, 307, 308):
            location = (resp.headers.get("Location") or "").strip()
            resp.close()
            if not location:
                raise ValueError("Redirect missing Location header")
            next_url = urljoin(current_url, location)
            if not validator(next_url):
                raise ValueError(f"Blocked unsafe redirect target: {next_url}")
            current_url = next_url
            continue
        try:
            resp.raise_for_status()
            chunks = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Response exceeded maximum allowed size ({max_bytes} bytes)")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            resp.close()
    raise ValueError("Too many HTTP redirects")


_raw_oui_ver_url = get_config_value("updates", "oui_version_url", _DEFAULT_CONFIG["updates"]["oui_version_url"])
_raw_oui_csv_url = get_config_value("updates", "oui_csv_url", _DEFAULT_CONFIG["updates"]["oui_csv_url"])

UPVER = get_config_value("app", "version", _DEFAULT_CONFIG["app"]["version"])


def get_client_user_agent():
    """Return the canonical Secuditor-Lite/x.x.x User-Agent using app.version (stripping build suffixes like _debug)."""
    ver = str(
        get_config_value(
            "app",
            "version",
            UPVER or _DEFAULT_CONFIG["app"]["version"],
        )
    ).strip()
    m = re.match(r"(\d+\.\d+(?:\.\d+)?)", ver)
    clean_ver = m.group(1) if m else ver
    return f"Secuditor-Lite/{clean_ver}" if clean_ver else "Secuditor-Lite"
OUI_RESOURCE_URL = _raw_oui_ver_url if _is_safe_oui_url(_raw_oui_ver_url) else _DEFAULT_CONFIG["updates"]["oui_version_url"]
OUI_CSV_URL = _raw_oui_csv_url if _is_safe_oui_url(_raw_oui_csv_url) else _DEFAULT_CONFIG["updates"]["oui_csv_url"]
def _resolve_oui_db_path():
    """Return the OuiCache.db path under AppData\\Local\\Secuditor Lite\\Cache."""
    local_app_data = os.getenv("LOCALAPPDATA") or os.path.join(
        os.path.expanduser("~"), "AppData", "Local"
    )
    cache_dir = os.path.join(local_app_data, "Secuditor Lite", "Cache")
    try:
        os.makedirs(cache_dir, exist_ok=True)
    except OSError:
        pass
    return os.path.join(cache_dir, "OuiCache.db")


OUI_DB_PATH = _resolve_oui_db_path()

def _connect():
    os.makedirs(os.path.dirname(OUI_DB_PATH), exist_ok=True)
    conn = sqlite3.connect(OUI_DB_PATH, timeout=10)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS oui_vendor (
            mac_prefix TEXT PRIMARY KEY,
            vendor_name TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS oui_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn

def _read_resource (timeout=4):
    headers = {
        "User-Agent": get_client_user_agent(),
    }

    with _new_hybrid_session() as session:
        raw_body = _safe_get_validated(
            session,
            OUI_RESOURCE_URL,
            _is_safe_oui_url,
            headers=headers,
            timeout=timeout,
            max_bytes=256 * 1024,
        )
        resource = json.loads(raw_body.decode("utf-8"))
    if not isinstance(resource, dict):
        raise ValueError("Invalid OUI resource payload")

    version = resource.get("oui_version")
    raw_hash = resource.get("sha256")
    if not isinstance(raw_hash, str):
        raise ValueError("Invalid OUI SHA-256 in resource")
    expected_hash = raw_hash.strip().lower()
    url = resource.get("url")

    if not isinstance(version, str) or not version.strip():
        raise ValueError("Invalid OUI version in resource")

    if not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
        raise ValueError("Invalid OUI SHA-256 in resource")

    if url != OUI_CSV_URL or not _is_safe_oui_url(url):
        raise ValueError("Unexpected OUI download URL")

    print(f"[+] OUI resource retrieved successfully (version {version}).")

    return version, expected_hash, url

def _parse_csv(content):
    text = content.decode("utf-8-sig")
    reader = csv.reader(io.StringIO(text, newline=""))

    # Expected CSV format: first column = MAC prefix,
    # second column = vendor name.
    next(reader, None)

    records = {}
    prefix_pattern = re.compile(
        r"^(?:[0-9A-F]{2}[:-]){2,7}[0-9A-F]{2}$"
    )

    for row in reader:
        if len(row) < 2:
            continue

        prefix = row[0].strip().upper().replace(":", "-")
        vendor = row[1].strip()

        if not prefix or not vendor:
            continue

        # Support OUI prefixes such as 00-00-0C.
        if not prefix_pattern.fullmatch(prefix):
            continue

        records[prefix] = vendor

    # Do not replace a valid cache with an empty or malformed file.
    if not records:
        raise ValueError("CSV contains no valid OUI records")

    return records

def _get_programdata_oui_db_path():
    """Return read-only shared fallback path under %ProgramData%\\Secuditor Lite\\Cache\\OuiCache.db."""
    prog_data = os.getenv("ProgramData") or r"C:\ProgramData"
    return os.path.join(prog_data, "Secuditor Lite", "Cache", "OuiCache.db")


def _sqlite_readonly_uri(db_path):
    """Build an SQLite file:...?mode=ro URI compatible with both local paths and Windows UNC shares."""
    uri = Path(db_path).resolve().as_uri()
    if uri.startswith("file://") and not uri.startswith("file:///"):
        # SQLite rejects file://server/share (invalid uri authority); UNC requires 4 slashes: file:////server/share
        uri = "file:////" + uri[len("file://"):]
    return uri + "?mode=ro"


def _connect_readonly(db_path):
    """Open an existing SQLite OUI database strictly read-only without running DDL or creating files."""
    if not db_path or not os.path.isfile(db_path):
        return None
    return sqlite3.connect(_sqlite_readonly_uri(db_path), uri=True, timeout=5)


def _iter_readonly_oui_paths():
    """Yield primary per-user cache path followed by shared ProgramData fallback (deduplicated)."""
    seen = set()
    for path in (OUI_DB_PATH, _get_programdata_oui_db_path()):
        norm = os.path.normcase(os.path.abspath(path))
        if norm not in seen:
            seen.add(norm)
            yield path


def load_oui_cache():
    """Load the current local vendor mapping read-only. Never requires internet or write access."""
    for db_path in _iter_readonly_oui_paths():
        conn = None
        try:
            conn = _connect_readonly(db_path)
            if conn is None:
                continue
            with contextlib.closing(conn) as ro_conn:
                rows = ro_conn.execute(
                    "SELECT mac_prefix, vendor_name FROM oui_vendor"
                ).fetchall()
            if rows:
                return dict(rows)
        except (sqlite3.Error, OSError):
            continue
    return {}

def get_oui_version():
    """Return the cached version read-only, or None if not initialized."""
    for db_path in _iter_readonly_oui_paths():
        conn = None
        try:
            conn = _connect_readonly(db_path)
            if conn is None:
                continue
            with contextlib.closing(conn) as ro_conn:
                row = ro_conn.execute(
                    "SELECT value FROM oui_metadata WHERE key = 'version'"
                ).fetchone()
            if row and row[0]:
                return row[0]
        except (sqlite3.Error, OSError):
            continue
    return None

def update_oui_cache(timeout=4):
    """
    Update the local OUI database if the remote version differs.
    Returns True if an update was installed, False otherwise.
    """
    try:
        version, expected_hash, url = _read_resource(timeout)

        cached_version = get_oui_version()

        if cached_version == version:
            print("[=] OUI database is already up to date.")
            return False

        print(
            f"[*] OUI database update available "
            f"(cached: {cached_version or 'none'}, server: {version})."
        )

        with _new_hybrid_session() as session:
            content = _safe_get_validated(
                session,
                url,
                _is_safe_oui_url,
                headers={"User-Agent": get_client_user_agent()},
                timeout=timeout,
                max_bytes=16 * 1024 * 1024,
            )

        actual_hash = hashlib.sha256(content).hexdigest()
        if actual_hash != expected_hash:
            raise ValueError("OUI CSV SHA-256 verification failed")

        records = _parse_csv(content)

        with contextlib.closing(_connect()) as conn:
            with conn:
                # Both changes commit together. On failure, SQLite rolls back.
                conn.execute("DELETE FROM oui_vendor")
                conn.executemany(
                    """
                    INSERT INTO oui_vendor (mac_prefix, vendor_name)
                    VALUES (?, ?)
                    """,
                    records.items(),
                )
                conn.execute("""
                    INSERT INTO oui_metadata (key, value)
                    VALUES ('version', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """, (version,))
                conn.execute("""
                    INSERT INTO oui_metadata (key, value)
                    VALUES ('sha256', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """, (actual_hash,))
                conn.execute("""
                    INSERT INTO oui_metadata (key, value)
                    VALUES ('updated_at', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """, (str(int(time.time())),))

        return True

    except (requests.RequestException, ValueError, TypeError, AttributeError,
            UnicodeError, csv.Error, sqlite3.Error, OSError) as exc:
        print(f"[!] OUI update failed; retaining local cache: {exc}")
        return False
