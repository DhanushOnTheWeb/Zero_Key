import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vault_v3.db"
BLOBS_DIR = BASE_DIR / "vault_blobs"
STAGING_DIR = BLOBS_DIR / "_staging"

HOST = "127.0.0.1"
PORT = 8000

MAX_JSON_BYTES = 16 * 1024  # 16 KB cap for JSON API requests
MAX_META_CT_BYTES = 8 * 1024  # 8 KB cap for encrypted metadata
MAX_FILE_BYTES = 500 * 1024 * 1024  # 500 MiB per file
CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB plaintext chunk size
MAX_CHUNKS = math.ceil(MAX_FILE_BYTES / CHUNK_SIZE)  # 32 chunks for 500 MiB
AES_GCM_IV_BYTES = 12
AES_GCM_TAG_BYTES = 16
MIN_ENC_CHUNK_BYTES = AES_GCM_IV_BYTES + AES_GCM_TAG_BYTES  # 28 bytes (0-byte file chunk)
MAX_ENC_CHUNK_BYTES = CHUNK_SIZE + AES_GCM_IV_BYTES + AES_GCM_TAG_BYTES
AUTH_TOKEN_BYTES = 32
SERVER_PBKDF2_ITERS = 100_000
STALE_STAGING_SECONDS = 24 * 60 * 60
VAULT_INACTIVITY_DAYS = 30
VAULT_INACTIVITY_SECONDS = VAULT_INACTIVITY_DAYS * 24 * 60 * 60
CLEANUP_INTERVAL_SECONDS = 60 * 60  # check hourly in background

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FILE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def safe_subdir(base: Path, *parts: str) -> Path:
    base_resolved = base.resolve()
    target = base_resolved.joinpath(*parts).resolve()
    try:
        target.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError("Invalid storage path") from exc
    return target


def chunk_path(folder: Path, index: int) -> Path:
    return folder / f"{index:06d}.chk"


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def cleanup_stale_staging():
    if not STAGING_DIR.exists():
        return
    cutoff = time.time() - STALE_STAGING_SECONDS
    for vault_dir in STAGING_DIR.iterdir():
        if not vault_dir.is_dir():
            continue
        for file_dir in vault_dir.iterdir():
            if not file_dir.is_dir():
                continue
            try:
                if file_dir.stat().st_mtime < cutoff:
                    shutil.rmtree(file_dir, ignore_errors=True)
            except OSError:
                pass
        try:
            if not any(vault_dir.iterdir()):
                vault_dir.rmdir()
        except OSError:
            pass


def purge_expired_vaults() -> int:
    cutoff = int(time.time()) - VAULT_INACTIVITY_SECONDS
    expired_ids = []
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "DELETE FROM vaults WHERE last_visited_at < ? RETURNING vault_id",
            (cutoff,),
        ).fetchall()
        expired_ids = [r[0] for r in rows]
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    for vid in expired_ids:
        if not isinstance(vid, str) or not HEX64_RE.fullmatch(vid):
            continue
        for root in (BLOBS_DIR, STAGING_DIR):
            try:
                shutil.rmtree(safe_subdir(root, vid), ignore_errors=True)
            except ValueError:
                pass

    if expired_ids:
        print(
            f"[ZERO_KEY] Purged {len(expired_ids)} inactive vault(s) (>{VAULT_INACTIVITY_DAYS} days without visit).",
            file=sys.stderr,
        )
    return len(expired_ids)


def _cleanup_loop(stop_event: threading.Event):
    while not stop_event.wait(CLEANUP_INTERVAL_SECONDS):
        try:
            cleanup_stale_staging()
            purge_expired_vaults()
        except Exception as exc:
            print(f"[ZERO_KEY] Cleanup error: {type(exc).__name__}", file=sys.stderr)


def init_db():
    BLOBS_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    cleanup_stale_staging()

    conn = get_db()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vaults (
                vault_id TEXT PRIMARY KEY,
                auth_salt BLOB NOT NULL,
                auth_hash BLOB NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL,
                last_visited_at INTEGER NOT NULL,
                layer2_kdf_salt BLOB,
                layer2_salt BLOB,
                layer2_hash BLOB
            )
            """
        )
        # Migrate existing vault_v3.db tables created before last_visited_at / layer2 existed
        cols = {r[1] for r in conn.execute("PRAGMA table_info(vaults)").fetchall()}
        if "last_visited_at" not in cols:
            conn.execute("ALTER TABLE vaults ADD COLUMN last_visited_at INTEGER NOT NULL DEFAULT 0")
            conn.execute("UPDATE vaults SET last_visited_at = updated_at WHERE last_visited_at = 0")
        for col_name in ("layer2_kdf_salt", "layer2_salt", "layer2_hash"):
            if col_name not in cols:
                conn.execute(f"ALTER TABLE vaults ADD COLUMN {col_name} BLOB")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vaults_last_visited ON vaults(last_visited_at)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vault_files (
                vault_id TEXT NOT NULL,
                id TEXT NOT NULL,
                meta_iv BLOB NOT NULL,
                meta_ct BLOB NOT NULL,
                chunk_count INTEGER NOT NULL,
                enc_bytes INTEGER NOT NULL,
                PRIMARY KEY (vault_id, id),
                FOREIGN KEY (vault_id) REFERENCES vaults(vault_id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vault_files_vid ON vault_files(vault_id)"
        )
    finally:
        conn.close()

    purge_expired_vaults()


def hash_auth_token(auth_token: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", auth_token, salt, SERVER_PBKDF2_ITERS)


def decode_b64_strict(value: str, max_bytes: int, exact_bytes: int | None = None) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("Missing base64 field")
    if len(value) > ((max_bytes + 2) // 3) * 4 + 4:
        raise ValueError("Encoded field too large")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 encoding") from exc
    if exact_bytes is not None and len(raw) != exact_bytes:
        raise ValueError("Unexpected field length")
    if len(raw) > max_bytes:
        raise ValueError("Decoded field too large")
    return raw


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ZERO_KEY // Tactical Vault Console</title>
  <style>
    :root {
      --bg: #020604;
      --bg-elev: #050d09;
      --panel: rgba(5, 14, 10, 0.90);
      --panel-2: rgba(3, 10, 7, 0.92);
      --surface: rgba(0, 255, 65, 0.035);
      --surface-hover: rgba(0, 255, 65, 0.08);
      --border: rgba(0, 255, 65, 0.20);
      --border-strong: rgba(0, 255, 65, 0.55);
      --green: #00ff41;
      --neon: #00ff9d;
      --cyan: #00e5ff;
      --warn: #ffb020;
      --danger: #ff3b5c;
      --text: #d9ffe5;
      --muted: #5d8a6f;
      --dim: #365944;
      --mono: 'JetBrains Mono', 'Fira Code', 'Cascadia Code', Consolas, monospace;
      --sans: system-ui, -apple-system, 'Segoe UI', sans-serif;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      min-height: 100vh;
      background-color: var(--bg);
      background-image:
        linear-gradient(rgba(0, 255, 65, 0.035) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0, 255, 65, 0.035) 1px, transparent 1px),
        radial-gradient(ellipse at 14% 12%, rgba(0, 255, 65, 0.12), transparent 44%),
        radial-gradient(ellipse at 86% 88%, rgba(0, 229, 255, 0.08), transparent 46%);
      background-size: 32px 32px, 32px 32px, 100% 100%, 100% 100%;
      color: var(--text);
      font-family: var(--mono);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 18px;
      position: relative;
      overflow-x: hidden;
    }

    /* Subtle CRT scanline texture */
    body::after {
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      background: repeating-linear-gradient(
        0deg,
        rgba(0, 0, 0, 0.18),
        rgba(0, 0, 0, 0.18) 1px,
        transparent 1px,
        transparent 3px
      );
      opacity: 0.36;
      z-index: 60;
    }

    /* Custom hacker scrollbar */
    ::-webkit-scrollbar { width: 7px; height: 7px; }
    ::-webkit-scrollbar-track { background: rgba(0, 0, 0, 0.35); }
    ::-webkit-scrollbar-thumb { background: rgba(0, 255, 65, 0.28); border-radius: 4px; }
    ::-webkit-scrollbar-thumb:hover { background: rgba(0, 255, 65, 0.5); }

    .hidden { display: none !important; }

    /* Main tactical shell with corner brackets */
    .shell {
      width: 100%;
      max-width: 500px;
      background: var(--panel);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      border: 1px solid var(--border);
      border-radius: 10px;
      box-shadow:
        0 20px 60px rgba(0, 0, 0, 0.75),
        0 0 36px rgba(0, 255, 65, 0.08),
        inset 0 1px 0 rgba(0, 255, 65, 0.12);
      overflow: hidden;
      position: relative;
      z-index: 2;
      transition: max-width 0.28s ease, box-shadow 0.2s ease, border-color 0.2s ease;
    }
    .shell.wide { max-width: 1180px; }
    .shell.drag-active {
      border-color: var(--green);
      box-shadow:
        0 0 0 2px rgba(0, 255, 65, 0.35),
        0 0 48px rgba(0, 255, 65, 0.28);
    }

    .corner {
      position: absolute;
      width: 12px;
      height: 12px;
      pointer-events: none;
      z-index: 5;
      border-color: var(--green);
      border-style: solid;
      opacity: 0.75;
    }
    .corner.tl { top: 0; left: 0; border-width: 2px 0 0 2px; border-top-left-radius: 10px; }
    .corner.tr { top: 0; right: 0; border-width: 2px 2px 0 0; border-top-right-radius: 10px; }
    .corner.bl { bottom: 0; left: 0; border-width: 0 0 2px 2px; border-bottom-left-radius: 10px; }
    .corner.br { bottom: 0; right: 0; border-width: 0 2px 2px 0; border-bottom-right-radius: 10px; }

    /* Top HUD bar */
    .topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      padding: 11px 18px;
      background: rgba(0, 8, 4, 0.78);
      border-bottom: 1px solid var(--border);
      font-size: 0.72rem;
      letter-spacing: 0.06em;
      color: var(--muted);
    }
    .topbar-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .topbar-right { display: flex; align-items: center; gap: 12px; }
    .pulse-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 10px var(--green);
      animation: statusPulse 2s ease-in-out infinite;
      flex-shrink: 0;
    }
    .pulse-dot.locked {
      background: var(--warn);
      box-shadow: 0 0 10px var(--warn);
    }
    @keyframes statusPulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.35; }
    }
    .topbar-title { color: var(--text); font-weight: 600; white-space: nowrap; }
    .topbar-title span { color: var(--green); }
    .clock { color: var(--neon); opacity: 0.85; }
    .id-btn {
      background: rgba(0, 255, 65, 0.07);
      border: 1px solid var(--border);
      color: var(--neon);
      padding: 3px 9px;
      border-radius: 4px;
      font-size: 0.68rem;
      font-weight: 600;
      letter-spacing: 0.06em;
      cursor: pointer;
    }
    .id-btn:hover { border-color: var(--green); background: rgba(0, 255, 65, 0.14); }

    /* Buttons */
    button {
      font-family: var(--mono);
      font-size: 0.78rem;
      font-weight: 600;
      border-radius: 6px;
      padding: 9px 14px;
      cursor: pointer;
      transition: 0.15s ease;
      letter-spacing: 0.04em;
      white-space: nowrap;
    }
    button:disabled { opacity: 0.42; cursor: not-allowed; transform: none; filter: none; }

    .btn-primary {
      background: var(--green);
      color: #021206;
      border: 1px solid var(--green);
      box-shadow: 0 0 18px rgba(0, 255, 65, 0.30);
    }
    .btn-primary:hover:not(:disabled) {
      filter: brightness(1.08);
      transform: translateY(-1px);
      box-shadow: 0 0 24px rgba(0, 255, 65, 0.45);
    }

    .btn-ghost {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .btn-ghost:hover:not(:disabled) {
      border-color: var(--border-strong);
      background: var(--surface-hover);
    }

    .btn-cyan {
      background: rgba(0, 229, 255, 0.10);
      color: var(--cyan);
      border: 1px solid rgba(0, 229, 255, 0.35);
    }
    .btn-cyan:hover:not(:disabled) { background: rgba(0, 229, 255, 0.20); border-color: var(--cyan); }

    .btn-warn {
      background: rgba(255, 176, 32, 0.10);
      color: var(--warn);
      border: 1px solid rgba(255, 176, 32, 0.38);
    }
    .btn-warn:hover:not(:disabled) { background: rgba(255, 176, 32, 0.20); }

    .btn-danger {
      background: rgba(255, 59, 92, 0.10);
      color: #ff8298;
      border: 1px solid rgba(255, 59, 92, 0.35);
    }
    .btn-danger:hover:not(:disabled) { background: rgba(255, 59, 92, 0.22); border-color: var(--danger); }

    .btn-sm { padding: 6px 10px; font-size: 0.72rem; }

    /* ---------- LOGIN VIEW ---------- */
    .login-body { padding: 30px 28px 26px; }
    .login-badge {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid rgba(255, 176, 32, 0.35);
      background: rgba(255, 176, 32, 0.08);
      color: var(--warn);
      font-size: 0.68rem;
      letter-spacing: 0.09em;
      margin-bottom: 16px;
    }
    .brand {
      font-size: 2rem;
      font-weight: 800;
      letter-spacing: 0.08em;
      color: var(--green);
      text-shadow: 0 0 18px rgba(0, 255, 65, 0.40);
      margin-bottom: 8px;
    }
    .brand span { color: var(--cyan); }
    .sub {
      color: var(--muted);
      font-family: var(--sans);
      font-size: 0.88rem;
      line-height: 1.5;
      margin-bottom: 24px;
    }
    .prompt-line {
      font-size: 0.76rem;
      color: var(--cyan);
      margin-bottom: 8px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .strength-label { font-size: 0.68rem; color: var(--muted); }
    .input-wrap { display: flex; gap: 8px; margin-bottom: 8px; }

    input[type="password"], input[type="text"], input[type="search"], select {
      background: rgba(1, 7, 4, 0.92);
      border: 1px solid var(--border);
      color: var(--neon);
      font-family: var(--mono);
      font-size: 0.90rem;
      padding: 11px 13px;
      border-radius: 6px;
      outline: none;
      letter-spacing: 0.03em;
      transition: 0.15s ease;
    }
    input[type="password"], input[type="text"] { flex: 1; min-width: 0; }
    input::placeholder { color: var(--dim); }
    input:focus, select:focus {
      border-color: var(--green);
      box-shadow: 0 0 14px rgba(0, 255, 65, 0.20);
    }

    .strength-track {
      height: 4px;
      width: 100%;
      background: rgba(0, 255, 65, 0.09);
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 18px;
    }
    .strength-fill {
      height: 100%;
      width: 0%;
      background: var(--danger);
      transition: width 0.18s ease, background 0.18s ease;
    }

    .login-actions { display: flex; gap: 8px; }
    .login-actions .btn-cyan { flex: 1; }
    .login-actions .btn-primary { flex: 2; }

    .err {
      font-size: 0.76rem;
      color: var(--danger);
      min-height: 18px;
      margin-top: 10px;
    }

    .login-specs {
      margin-top: 18px;
      padding-top: 14px;
      border-top: 1px dashed rgba(0, 255, 65, 0.20);
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
      font-size: 0.66rem;
      text-align: center;
      color: var(--muted);
    }
    .login-specs div {
      padding: 6px 4px;
      border: 1px solid rgba(0, 255, 65, 0.12);
      border-radius: 5px;
      background: rgba(0, 255, 65, 0.025);
    }
    .login-specs strong { display: block; color: var(--neon); font-size: 0.72rem; margin-bottom: 2px; }

    /* ---------- VAULT COMMAND CENTER ---------- */
    .vault-grid {
      display: grid;
      grid-template-columns: 280px minmax(0, 1fr);
      min-height: 540px;
    }

    /* Left sidebar */
    .sidebar {
      background: var(--panel-2);
      border-right: 1px solid var(--border);
      padding: 18px 16px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .side-section-label {
      font-size: 0.66rem;
      letter-spacing: 0.12em;
      color: var(--muted);
      margin-bottom: 8px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    .metrics {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }
    .metric-card {
      padding: 10px 10px 9px;
      background: rgba(0, 255, 65, 0.03);
      border: 1px solid rgba(0, 255, 65, 0.16);
      border-radius: 6px;
    }
    .metric-label { font-size: 0.62rem; color: var(--muted); letter-spacing: 0.08em; }
    .metric-val { font-size: 0.96rem; font-weight: 700; color: var(--green); margin-top: 4px; }
    .metric-val.cyan { color: var(--cyan); }
    .metric-val.warn { color: var(--warn); }

    .nav-filters { display: flex; flex-direction: column; gap: 5px; }
    .filter-btn {
      width: 100%;
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 8px 10px;
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--muted);
      background: transparent;
      border: 1px solid transparent;
      border-radius: 6px;
      text-align: left;
    }
    .filter-btn:hover { color: var(--text); background: var(--surface); border-color: rgba(0, 255, 65, 0.18); }
    .filter-btn.active {
      color: var(--green);
      background: rgba(0, 255, 65, 0.10);
      border-color: rgba(0, 255, 65, 0.42);
      box-shadow: inset 3px 0 0 var(--green);
    }
    .filter-count {
      font-size: 0.68rem;
      padding: 1px 6px;
      border-radius: 4px;
      background: rgba(0, 0, 0, 0.45);
      border: 1px solid rgba(0, 255, 65, 0.18);
      color: var(--neon);
    }
    .filter-btn.has-warn .filter-count {
      color: var(--warn);
      border-color: rgba(255, 176, 32, 0.45);
    }

    .drop {
      border: 1.5px dashed var(--border-strong);
      border-radius: 8px;
      padding: 18px 12px;
      text-align: center;
      cursor: pointer;
      background: rgba(0, 255, 65, 0.028);
      transition: 0.18s ease;
    }
    .drop:hover, .drop.drag {
      background: rgba(0, 255, 65, 0.09);
      border-color: var(--green);
      box-shadow: inset 0 0 22px rgba(0, 255, 65, 0.14);
    }
    .drop-icon {
      font-size: 1.35rem;
      color: var(--green);
      margin-bottom: 6px;
      line-height: 1;
      text-shadow: 0 0 12px rgba(0, 255, 65, 0.55);
    }
    .drop strong { display: block; color: var(--neon); font-size: 0.78rem; letter-spacing: 0.05em; }
    .drop small { display: block; color: var(--muted); font-size: 0.66rem; margin-top: 5px; line-height: 1.4; }

    .sidebar-foot {
      margin-top: auto;
      padding-top: 12px;
      border-top: 1px dashed rgba(0, 255, 65, 0.18);
      font-size: 0.65rem;
      color: var(--muted);
      line-height: 1.55;
    }
    .sidebar-foot strong { color: var(--neon); }

    /* Right payload deck */
    .main-deck {
      padding: 18px 20px 14px;
      display: flex;
      flex-direction: column;
      min-width: 0;
    }

    .deck-toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-bottom: 14px;
    }
    .search-wrap {
      flex: 1;
      min-width: 190px;
      position: relative;
      display: flex;
      align-items: center;
    }
    .search-prefix {
      position: absolute;
      left: 11px;
      font-size: 0.76rem;
      color: var(--green);
      pointer-events: none;
    }
    .search-input {
      width: 100%;
      padding: 8px 12px 8px 28px !important;
      font-size: 0.78rem !important;
    }
    .sort-select {
      padding: 8px 10px;
      font-size: 0.74rem;
      color: var(--text);
      cursor: pointer;
    }

    /* Chunked transfer progress card */
    .transfer-box {
      padding: 11px 14px;
      margin-bottom: 12px;
      border: 1px solid rgba(0, 229, 255, 0.45);
      border-radius: 7px;
      background: rgba(0, 24, 30, 0.85);
      box-shadow: 0 0 18px rgba(0, 229, 255, 0.12);
    }
    .transfer-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }
    .transfer-label {
      font-size: 0.76rem;
      color: var(--cyan);
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .transfer-bar {
      width: 100%;
      height: 7px;
      background: rgba(0, 255, 65, 0.12);
      border: 1px solid rgba(0, 255, 65, 0.30);
      border-radius: 999px;
      overflow: hidden;
    }
    .transfer-fill {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, var(--cyan), var(--green));
      box-shadow: 0 0 10px rgba(0, 255, 65, 0.65);
      transition: width 0.08s linear;
    }
    .transfer-meta {
      display: flex;
      justify-content: space-between;
      font-size: 0.70rem;
      color: var(--muted);
      margin-top: 6px;
    }

    /* List header & items */
    .list-head {
      display: grid;
      grid-template-columns: 54px minmax(0, 1fr) 100px auto;
      gap: 12px;
      padding: 0 14px 8px;
      font-size: 0.64rem;
      letter-spacing: 0.10em;
      color: var(--dim);
      border-bottom: 1px solid rgba(0, 255, 65, 0.14);
      margin-bottom: 8px;
    }
    .list {
      display: flex;
      flex-direction: column;
      gap: 7px;
      max-height: 390px;
      min-height: 220px;
      overflow-y: auto;
      padding-right: 2px;
      flex: 1;
    }

    .item {
      display: grid;
      grid-template-columns: 54px minmax(0, 1fr) 100px auto;
      align-items: center;
      gap: 12px;
      padding: 10px 14px;
      background: rgba(1, 9, 5, 0.80);
      border: 1px solid rgba(0, 255, 65, 0.16);
      border-left: 3px solid var(--neon);
      border-radius: 6px;
      transition: 0.14s ease;
    }
    .item:hover {
      background: rgba(0, 255, 65, 0.055);
      border-color: rgba(0, 255, 65, 0.36);
    }
    .item.cat-ZIP { border-left-color: var(--cyan); }
    .item.cat-IMG { border-left-color: var(--green); }
    .item.cat-DOC { border-left-color: #7ee8c4; }
    .item.staged {
      border-color: rgba(255, 176, 32, 0.42);
      border-left-color: var(--warn);
      background: rgba(255, 176, 32, 0.035);
    }

    .ext-badge {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 34px;
      border-radius: 5px;
      font-size: 0.68rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      background: rgba(0, 255, 65, 0.08);
      border: 1px solid rgba(0, 255, 65, 0.28);
      color: var(--green);
    }
    .item.cat-ZIP .ext-badge {
      background: rgba(0, 229, 255, 0.09);
      border-color: rgba(0, 229, 255, 0.35);
      color: var(--cyan);
    }
    .item.staged .ext-badge {
      background: rgba(255, 176, 32, 0.10);
      border-color: rgba(255, 176, 32, 0.45);
      color: var(--warn);
    }

    .item-meta { min-width: 0; }
    .item-name {
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .item-sub {
      font-size: 0.68rem;
      color: var(--muted);
      margin-top: 3px;
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      align-items: center;
    }
    .pill {
      padding: 1px 6px;
      border-radius: 3px;
      font-size: 0.60rem;
      letter-spacing: 0.06em;
      border: 1px solid rgba(0, 255, 65, 0.25);
      color: var(--neon);
      background: rgba(0, 255, 65, 0.06);
    }
    .pill.warn {
      color: var(--warn);
      border-color: rgba(255, 176, 32, 0.45);
      background: rgba(255, 176, 32, 0.10);
    }
    .item-size {
      font-size: 0.78rem;
      color: var(--neon);
      font-weight: 600;
      text-align: right;
      white-space: nowrap;
    }
    .item-actions { display: flex; gap: 5px; justify-content: flex-end; }

    /* Upgraded Empty State */
    .empty-state {
      flex: 1;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 10px;
      text-align: center;
      padding: 40px 20px;
      border: 1px dashed rgba(0, 255, 65, 0.20);
      border-radius: 8px;
      background: radial-gradient(circle, rgba(0, 255, 65, 0.045), transparent 68%);
    }
    .empty-title {
      font-size: 0.90rem;
      color: var(--green);
      letter-spacing: 0.10em;
    }
    .empty-sub {
      font-family: var(--sans);
      font-size: 0.82rem;
      color: var(--muted);
      max-width: 380px;
      line-height: 1.45;
    }
    .type-chips {
      display: flex;
      flex-wrap: wrap;
      justify-content: center;
      gap: 5px;
      margin-top: 4px;
    }
    .type-chip {
      font-size: 0.62rem;
      padding: 2px 7px;
      border-radius: 3px;
      border: 1px solid rgba(0, 255, 65, 0.20);
      color: var(--muted);
      background: rgba(0, 0, 0, 0.35);
    }

    /* Sticky bottom command bar */
    .command-bar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      padding: 12px 18px;
      background: rgba(0, 8, 4, 0.82);
      border-top: 1px solid var(--border);
    }
    .console-log {
      font-size: 0.74rem;
      color: var(--muted);
      word-break: break-word;
      flex: 1;
      min-width: 200px;
    }
    .console-log.dirty { color: var(--warn); }
    .console-log.ok { color: var(--green); }
    .console-log.err { color: var(--danger); margin-top: 0; min-height: 0; }
    .command-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .dirty-badge {
      font-size: 0.66rem;
      padding: 4px 8px;
      border-radius: 4px;
      border: 1px solid rgba(255, 176, 32, 0.45);
      background: rgba(255, 176, 32, 0.10);
      color: var(--warn);
      letter-spacing: 0.06em;
    }

    /* Image preview modal */
    .modal {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.88);
      backdrop-filter: blur(6px);
      -webkit-backdrop-filter: blur(6px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 120;
    }
    .modal-box {
      background: #030a06;
      border: 1px solid var(--border-strong);
      border-radius: 10px;
      padding: 14px;
      max-width: 90vw;
      max-height: 90vh;
      text-align: center;
      box-shadow: 0 0 36px rgba(0, 255, 65, 0.22);
    }
    .modal-box img { max-width: 82vw; max-height: 75vh; border-radius: 6px; }

    /* Hacker binary rain unlock overlay (min 15s) */
    .matrix-overlay {
      position: fixed;
      inset: 0;
      background: #000000;
      z-index: 200;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
    }
    .matrix-canvas {
      position: absolute;
      inset: 0;
      width: 100%;
      height: 100%;
      display: block;
    }
    .matrix-hud {
      position: relative;
      z-index: 2;
      font-family: var(--mono);
      text-align: center;
      padding: 20px 30px;
      min-width: min(360px, 88vw);
      background: rgba(0, 0, 0, 0.78);
      border: 1px solid rgba(0, 255, 65, 0.45);
      border-radius: 8px;
      box-shadow: 0 0 32px rgba(0, 255, 65, 0.25);
    }
    .matrix-progress {
      margin-top: 14px;
      width: 100%;
      height: 8px;
      background: rgba(0, 255, 65, 0.12);
      border: 1px solid rgba(0, 255, 65, 0.4);
      border-radius: 999px;
      overflow: hidden;
    }
    .matrix-progress-fill {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, #00cc33, #00ff41, #b8ffda);
      box-shadow: 0 0 12px rgba(0, 255, 65, 0.85);
    }
    .matrix-meta {
      margin-top: 8px;
      display: flex;
      justify-content: space-between;
      font-size: 0.72rem;
      letter-spacing: 0.08em;
      color: #00ff41;
    }
    .matrix-title {
      color: #00ff41;
      font-size: 1.05rem;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-shadow: 0 0 12px rgba(0, 255, 65, 0.8);
    }
    .matrix-sub {
      color: rgba(0, 255, 157, 0.75);
      font-size: 0.74rem;
      letter-spacing: 0.08em;
      margin-top: 8px;
    }
    .matrix-cursor {
      display: inline-block;
      width: 8px;
      height: 1em;
      background: #00ff41;
      vertical-align: -2px;
      margin-left: 6px;
      animation: matrixBlink 0.7s steps(1) infinite;
    }
    @keyframes matrixBlink { 50% { opacity: 0; } }

    /* Hacker welcome popup modal (modern dark terminal / glassmorphism) */
    .welcome-overlay {
      position: fixed;
      inset: 0;
      background:
        radial-gradient(circle at 22% 24%, rgba(0, 255, 65, 0.12), transparent 46%),
        radial-gradient(circle at 78% 76%, rgba(0, 229, 255, 0.08), transparent 48%),
        rgba(1, 5, 3, 0.86);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 180;
    }
    .welcome-box {
      width: min(580px, 92vw);
      background: rgba(4, 14, 9, 0.72);
      backdrop-filter: blur(22px);
      -webkit-backdrop-filter: blur(22px);
      border: 1px solid rgba(0, 255, 65, 0.48);
      border-radius: 12px;
      box-shadow:
        0 24px 64px rgba(0, 0, 0, 0.78),
        0 0 42px rgba(0, 255, 65, 0.18),
        inset 0 1px 0 rgba(255, 255, 255, 0.07);
      overflow: hidden;
    }
    .welcome-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 11px 16px;
      background: rgba(0, 255, 65, 0.06);
      border-bottom: 1px solid rgba(0, 255, 65, 0.24);
      font-size: 0.72rem;
      color: #00ff41;
      letter-spacing: 0.08em;
    }
    .welcome-body { padding: 30px 28px 26px; text-align: left; }
    .welcome-prompt { font-size: 0.8rem; color: rgba(0, 255, 157, 0.72); margin-bottom: 16px; }
    .welcome-text {
      font-size: 1.24rem;
      line-height: 1.7;
      color: #00ff41;
      text-shadow: 0 0 14px rgba(0, 255, 65, 0.5);
      min-height: 3.4em;
      white-space: pre-line;
      word-break: break-word;
    }
    .welcome-cursor {
      display: inline-block;
      width: 10px;
      height: 22px;
      background: #00ff41;
      vertical-align: -4px;
      margin-left: 4px;
      box-shadow: 0 0 10px rgba(0, 255, 65, 0.85);
      animation: matrixBlink 1.06s steps(1) infinite;
    }
    .welcome-foot {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-top: 24px;
      padding-top: 16px;
      border-top: 1px dashed rgba(0, 255, 65, 0.22);
    }
    .welcome-tag { font-size: 0.74rem; color: rgba(0, 255, 157, 0.72); letter-spacing: 0.06em; }
    .btn-hacker {
      background: #00ff41;
      color: #021106;
      border: 1px solid #00ff41;
      box-shadow: 0 0 18px rgba(0, 255, 65, 0.35);
      font-size: 0.8rem;
      font-weight: 700;
      letter-spacing: 0.06em;
    }
    .btn-hacker:hover:not(:disabled) { filter: brightness(1.1); transform: translateY(-1px); }

    /* Optional Layer-2 security controls */
    .sec-card {
      padding: 10px;
      border-radius: 6px;
      border: 1px solid rgba(0, 229, 255, 0.22);
      background: rgba(0, 229, 255, 0.03);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .sec-card.active {
      border-color: rgba(0, 255, 65, 0.42);
      background: rgba(0, 255, 65, 0.05);
    }
    .sec-note {
      font-size: 0.65rem;
      color: var(--muted);
      line-height: 1.45;
    }
    .sec-actions { display: flex; gap: 6px; }
    .sec-actions button { flex: 1; }

    /* Layer-2 modals (glassmorphism dark terminal) */
    .l2-overlay {
      position: fixed;
      inset: 0;
      background:
        radial-gradient(circle at 20% 20%, rgba(0, 229, 255, 0.10), transparent 46%),
        radial-gradient(circle at 80% 80%, rgba(0, 255, 65, 0.10), transparent 48%),
        rgba(1, 5, 3, 0.88);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 190;
    }
    .l2-box {
      width: min(500px, 94vw);
      background: rgba(4, 14, 9, 0.78);
      backdrop-filter: blur(22px);
      -webkit-backdrop-filter: blur(22px);
      border: 1px solid rgba(0, 229, 255, 0.45);
      border-radius: 12px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.78), 0 0 36px rgba(0, 229, 255, 0.14);
      overflow: hidden;
    }
    .l2-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 15px;
      background: rgba(0, 229, 255, 0.07);
      border-bottom: 1px solid rgba(0, 229, 255, 0.25);
      font-size: 0.72rem;
      color: var(--cyan);
      letter-spacing: 0.08em;
    }
    .l2-body { padding: 22px 22px 20px; display: flex; flex-direction: column; gap: 12px; }
    .l2-desc { font-family: var(--sans); font-size: 0.83rem; color: var(--muted); line-height: 1.45; }
    .l2-label { font-size: 0.70rem; color: var(--cyan); letter-spacing: 0.06em; margin-bottom: 5px; display: block; }
    .l2-checks {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px;
      font-size: 0.68rem;
      padding: 10px;
      border-radius: 6px;
      border: 1px solid rgba(0, 255, 65, 0.16);
      background: rgba(0, 0, 0, 0.35);
    }
    .l2-check { color: var(--muted); }
    .l2-check.ok { color: var(--green); }
    .l2-foot {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      margin-top: 6px;
    }

    /* Responsive collapse */
    @media (max-width: 860px) {
      .vault-grid { grid-template-columns: 1fr; }
      .sidebar { border-right: none; border-bottom: 1px solid var(--border); }
      .nav-filters { flex-direction: row; flex-wrap: wrap; }
      .filter-btn { width: auto; flex: 1 1 120px; }
      .list-head { display: none; }
      .item { grid-template-columns: 48px minmax(0, 1fr); }
      .item-size { grid-column: 1 / -1; text-align: left; }
      .item-actions { grid-column: 1 / -1; justify-content: flex-start; }
    }
  </style>
</head>
<body>

  <div id="shell" class="shell">
    <span class="corner tl"></span>
    <span class="corner tr"></span>
    <span class="corner bl"></span>
    <span class="corner br"></span>

    <!-- TOP HUD BAR -->
    <div class="topbar">
      <div class="topbar-left">
        <span id="hudDot" class="pulse-dot locked"></span>
        <span class="topbar-title">ZERO_KEY // <span>COMMAND_DECK</span> v3</span>
        <button id="copyIdBtn" type="button" class="id-btn hidden" title="Copy full Vault ID">ID: --------</button>
      </div>
      <div class="topbar-right">
        <span id="clock" class="clock">--:--:--</span>
        <button id="lockBtn" type="button" class="btn-ghost btn-sm hidden">[LOCK]</button>
      </div>
    </div>

    <!-- LOGIN VIEW -->
    <div id="loginView" class="login-body">
      <div class="login-badge">● NODE_SEALED // AUTH_REQUIRED</div>
      <div class="brand">ZERO_<span>KEY</span></div>
      <p class="sub">Zero-knowledge encrypted vault with streaming 16 MB chunked AES-256-GCM. Store images, documents, and ZIP archives up to 500 MB each.</p>

      <div class="prompt-line">
        <span>$ auth --key &lt;passphrase&gt;</span>
        <span id="strengthLabel" class="strength-label">ENTROPY: --</span>
      </div>
      <div class="input-wrap">
        <input id="passInput" type="password" placeholder="Enter vault key (min 3 chars)..." autocomplete="off" />
        <button id="toggleMaskBtn" type="button" class="btn-ghost">SHOW</button>
      </div>
      <div class="strength-track">
        <div id="strengthFill" class="strength-fill"></div>
      </div>

      <div class="login-actions">
        <button id="genKeyBtn" type="button" class="btn-cyan">GEN_KEY</button>
        <button id="enterBtn" type="button" class="btn-primary">UNLOCK_VAULT()</button>
      </div>
      <div id="err" class="err"></div>

      <div class="login-specs">
        <div><strong>AES-256-GCM</strong>CLIENT-SIDE</div>
        <div><strong>PBKDF2 600K</strong>KEY DERIVE</div>
        <div><strong>500 MB MAX</strong>16 MB CHUNKS</div>
      </div>
    </div>

    <!-- VAULT VIEW -->
    <div id="vaultView" class="hidden">
      <div class="vault-grid">
        <!-- LEFT TACTICAL SIDEBAR -->
        <aside class="sidebar">
          <div>
            <div class="side-section-label"><span>// TELEMETRY</span><span id="syncDotLabel" style="color:var(--green);">SYNCED</span></div>
            <div class="metrics">
              <div class="metric-card">
                <div class="metric-label">OBJECTS</div>
                <div id="countVal" class="metric-val">0</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">STORAGE</div>
                <div id="sizeVal" class="metric-val cyan">0 B</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">REVISION</div>
                <div id="verVal" class="metric-val">v1</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">STAGED</div>
                <div id="stagedVal" class="metric-val">0</div>
              </div>
            </div>
          </div>

          <div>
            <div class="side-section-label"><span>// SECURITY (OPTIONAL)</span><span id="l2StateLabel" style="color:var(--muted);">L2: OFF</span></div>
            <div id="secCard" class="sec-card">
              <div id="secNote" class="sec-note">Add an optional 2nd key (letters + digits + symbol) required on unlock and file operations.</div>
              <div id="secOffActions" class="sec-actions">
                <button id="addL2Btn" type="button" class="btn-cyan btn-sm">+ ADD LAYER-2 KEY</button>
              </div>
              <div id="secOnActions" class="sec-actions hidden">
                <button id="changeL2Btn" type="button" class="btn-ghost btn-sm">CHANGE</button>
                <button id="removeL2Btn" type="button" class="btn-danger btn-sm">REMOVE</button>
              </div>
            </div>
          </div>

          <div>
            <div class="side-section-label"><span>// FILTERS</span></div>
            <div id="filterNav" class="nav-filters">
              <button type="button" class="filter-btn active" data-filter="ALL">
                <span>ALL_PAYLOADS</span><span id="fcAll" class="filter-count">0</span>
              </button>
              <button type="button" class="filter-btn" data-filter="IMG">
                <span>IMAGES</span><span id="fcImg" class="filter-count">0</span>
              </button>
              <button type="button" class="filter-btn" data-filter="ZIP">
                <span>ARCHIVES (.ZIP)</span><span id="fcZip" class="filter-count">0</span>
              </button>
              <button type="button" class="filter-btn" data-filter="DOC">
                <span>DOCUMENTS</span><span id="fcDoc" class="filter-count">0</span>
              </button>
              <button type="button" class="filter-btn" data-filter="STAGED">
                <span>PENDING_SYNC</span><span id="fcStaged" class="filter-count">0</span>
              </button>
            </div>
          </div>

          <div id="dropZone" class="drop">
            <div class="drop-icon">[ + ]</div>
            <strong>ADD / DROP FILES</strong>
            <small>Up to 500 MB each · Encrypted in 16 MB chunks on SAVE</small>
            <input id="fileInput" type="file" multiple class="hidden"
              accept=".jpg,.jpeg,.png,.webp,.gif,.pdf,.docx,.txt,.csv,.zip,application/zip,application/x-zip-compressed" />
          </div>

          <div class="sidebar-foot">
            <div><strong>CIPHER:</strong> AES-256-GCM + AAD</div>
            <div><strong>DB:</strong> vault_v3.db + vault_blobs/</div>
            <div><strong>AUTO-PURGE:</strong> 30 days inactive</div>
            <div><strong>TIP:</strong> Drop files anywhere on deck</div>
          </div>
        </aside>

        <!-- RIGHT PAYLOAD DECK -->
        <main class="main-deck">
          <div class="deck-toolbar">
            <div class="search-wrap">
              <span class="search-prefix">$</span>
              <input id="searchInput" class="search-input" type="search" placeholder="grep filename..." autocomplete="off" />
            </div>
            <select id="sortSelect" class="sort-select" aria-label="Sort files">
              <option value="recent">SORT: RECENT</option>
              <option value="name">SORT: NAME A-Z</option>
              <option value="size-desc">SORT: LARGEST</option>
              <option value="size-asc">SORT: SMALLEST</option>
            </select>
            <button id="quickAddBtn" type="button" class="btn-cyan btn-sm">+ STAGE</button>
          </div>

          <div id="transferBox" class="transfer-box hidden">
            <div class="transfer-top">
              <span id="transferLabel" class="transfer-label">Encrypting...</span>
              <button id="cancelTransferBtn" type="button" class="btn-danger btn-sm">CANCEL</button>
            </div>
            <div class="transfer-bar">
              <div id="transferFill" class="transfer-fill"></div>
            </div>
            <div class="transfer-meta">
              <span id="transferBytes">0 B / 0 B</span>
              <span id="transferStats">0%</span>
            </div>
          </div>

          <div id="listHead" class="list-head hidden">
            <span>TYPE</span>
            <span>PAYLOAD</span>
            <span style="text-align:right;">SIZE</span>
            <span style="text-align:right;">ACTIONS</span>
          </div>

          <div id="fileList" class="list"></div>
        </main>
      </div>

      <!-- STICKY BOTTOM COMMAND BAR -->
      <div class="command-bar">
        <span id="status" class="console-log">&gt; Ready.</span>
        <div class="command-actions">
          <span id="dirtyBadge" class="dirty-badge hidden">UNSAVED</span>
          <button id="discardBtn" type="button" class="btn-warn btn-sm hidden">DISCARD</button>
          <button id="saveBtn" type="button" class="btn-cyan">SAVE</button>
          <button id="saveExitBtn" type="button" class="btn-primary">SAVE &amp; EXIT</button>
        </div>
      </div>
    </div>
  </div>

  <!-- IMAGE PREVIEW MODAL -->
  <div id="previewModal" class="modal hidden">
    <div id="previewBox" class="modal-box">
      <img id="previewImg" alt="Decrypted Preview" />
      <div style="margin-top:10px;">
        <button id="closePreviewBtn" type="button" class="btn-ghost">CLOSE_PREVIEW</button>
      </div>
    </div>
  </div>

  <!-- BINARY RAIN UNLOCK OVERLAY -->
  <div id="matrixOverlay" class="matrix-overlay hidden" aria-live="polite">
    <canvas id="matrixCanvas" class="matrix-canvas"></canvas>
    <div class="matrix-hud">
      <div class="matrix-title">UNLOCKING_VAULT<span class="matrix-cursor"></span></div>
      <div id="matrixStatus" class="matrix-sub">DERIVING KEY // PBKDF2-SHA256</div>
      <div class="matrix-progress">
        <div id="matrixBar" class="matrix-progress-fill"></div>
      </div>
      <div class="matrix-meta">
        <span id="matrixPct">0%</span>
        <span id="matrixTimer">15s</span>
      </div>
    </div>
  </div>

  <!-- HACKER WELCOME POPUP -->
  <div id="welcomeModal" class="welcome-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="welcomeMsg">
    <div id="welcomeBox" class="welcome-box">
      <div class="welcome-bar">
        <div class="dots">
          <span class="dot r"></span>
          <span class="dot y"></span>
          <span class="dot g"></span>
          <span style="margin-left:6px;">ACCESS_GRANTED // SESSION_INIT</span>
        </div>
        <span>ENC: AES-256-GCM</span>
      </div>
      <div class="welcome-body">
        <div class="welcome-prompt">root@zero_key:~$ ./welcome.sh</div>
        <div class="welcome-text">
          <span id="welcomeMsg"></span><span class="welcome-cursor"></span>
        </div>
        <div class="welcome-foot">
          <span id="welcomeSub" class="welcome-tag">&gt; session secured // ready.</span>
          <button id="welcomeOkBtn" type="button" class="btn-hacker">[ ENTER_VAULT ]</button>
        </div>
      </div>
    </div>
  </div>

  <!-- LAYER-2 UNLOCK GATE MODAL -->
  <div id="l2UnlockModal" class="l2-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="l2UnlockTitle">
    <div id="l2UnlockBox" class="l2-box">
      <div class="l2-bar">
        <span id="l2UnlockTitle">LAYER_2 // SECURITY_CHECK</span>
        <span>REQUIRED</span>
      </div>
      <div class="l2-body">
        <p class="l2-desc">This vault has optional Layer-2 protection enabled. Enter your alphanumeric + special symbol key to continue.</p>
        <div>
          <label class="l2-label" for="l2UnlockInput">$ verify --layer2-key</label>
          <div class="input-wrap" style="margin-bottom:0;">
            <input id="l2UnlockInput" type="password" placeholder="Enter Layer-2 key..." autocomplete="off" />
            <button id="l2UnlockEyeBtn" type="button" class="btn-ghost btn-sm">SHOW</button>
          </div>
        </div>
        <div id="l2UnlockErr" class="err" style="margin-top:0;"></div>
        <div class="l2-foot">
          <button id="l2UnlockCancelBtn" type="button" class="btn-ghost">CANCEL</button>
          <button id="l2UnlockSubmitBtn" type="button" class="btn-primary">VERIFY_LAYER_2()</button>
        </div>
      </div>
    </div>
  </div>

  <!-- LAYER-2 CONFIG MODAL (ENABLE / CHANGE / DISABLE) -->
  <div id="l2ConfigModal" class="l2-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="l2ConfigTitle">
    <div id="l2ConfigBox" class="l2-box">
      <div class="l2-bar">
        <span id="l2ConfigTitle">LAYER_2 // CONFIGURE</span>
        <span>OPTIONAL</span>
      </div>
      <div class="l2-body">
        <p id="l2ConfigDesc" class="l2-desc">Create an alphanumeric + special symbol second key for extra protection. Leave disabled if you only want your main key.</p>

        <div id="l2CurrentWrap" class="hidden">
          <label class="l2-label" for="l2CurrentInput">$ current --layer2-key</label>
          <input id="l2CurrentInput" type="password" placeholder="Enter current Layer-2 key..." autocomplete="off" style="width:100%;" />
        </div>

        <div id="l2NewWrap" style="display:flex; flex-direction:column; gap:10px;">
          <div>
            <label class="l2-label" for="l2NewInput">$ new --layer2-key</label>
            <div class="input-wrap" style="margin-bottom:0;">
              <input id="l2NewInput" type="password" placeholder="e.g. Str0ng!Vault#9" autocomplete="off" />
              <button id="l2NewEyeBtn" type="button" class="btn-ghost btn-sm">SHOW</button>
              <button id="l2GenBtn" type="button" class="btn-cyan btn-sm">GEN</button>
            </div>
          </div>
          <div>
            <label class="l2-label" for="l2ConfirmInput">$ confirm --layer2-key</label>
            <input id="l2ConfirmInput" type="password" placeholder="Re-enter Layer-2 key..." autocomplete="off" style="width:100%;" />
          </div>
          <div class="l2-checks">
            <span id="chkLen" class="l2-check">[ ] 8+ characters</span>
            <span id="chkAlpha" class="l2-check">[ ] letter (A-Z / a-z)</span>
            <span id="chkNum" class="l2-check">[ ] digit (0-9)</span>
            <span id="chkSym" class="l2-check">[ ] symbol (!@#$...)</span>
            <span id="chkMatch" class="l2-check" style="grid-column:1 / -1;">[ ] keys match</span>
          </div>
        </div>

        <div id="l2ConfigErr" class="err" style="margin-top:0;"></div>
        <div class="l2-foot">
          <button id="l2ConfigCancelBtn" type="button" class="btn-ghost">CANCEL</button>
          <button id="l2ConfigSaveBtn" type="button" class="btn-primary">ENABLE_LAYER_2()</button>
        </div>
      </div>
    </div>
  </div>

<script nonce="__CSP_NONCE__">
'use strict';

const ALLOWED_EXTS = new Set(['jpg','jpeg','png','webp','gif','pdf','docx','txt','csv','zip']);
const ALLOWED_LIST = ['.JPG','.PNG','.WEBP','.GIF','.PDF','.DOCX','.TXT','.CSV','.ZIP'];
const SAFE_IMG_MIME = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  gif: 'image/gif',
};
const DEFAULT_MIME = {
  ...SAFE_IMG_MIME,
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  txt: 'text/plain',
  csv: 'text/csv',
  zip: 'application/zip',
};

const MAX_FILE_BYTES = 500 * 1024 * 1024; // 500 MiB per file
const CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB plaintext chunks
const MAX_PREVIEW_BYTES = 100 * 1024 * 1024; // 100 MiB inline image preview cap
const STREAM_SAVE_THRESHOLD = 50 * 1024 * 1024; // use showSaveFilePicker above 50 MiB
const FALLBACK_BLOB_MAX = 512 * 1024 * 1024; // cap in-memory Blob fallback
const PBKDF2_ITERS = 600000;
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const enc = new TextEncoder();
const dec = new TextDecoder();

let vaultId = null;
let authTokenB64 = null;
let aesKey = null;
let layer2Enabled = false;
let layer2TokenB64 = null;
let layer2Mode = 'enable'; // 'enable' | 'change' | 'disable'
let pendingLayer2 = null; // { creds, kdfSaltB64 } while waiting for Layer-2 login input
let vaultVersion = 0;
let files = []; // { id, name, mime, category, size, chunkCount, chunkSize, saved, addedAt, fileHandle? }
let pendingDeletes = [];
let deletedSavedBackup = []; // allows instant DISCARD of staged removals
let activeFilter = 'ALL';
let searchQuery = '';
let sortMode = 'recent';
let previewUrl = null;
let busy = false;
let transferAbort = false;
let dragDepth = 0;

const $ = (id) => document.getElementById(id);

function updateClock() {
  const d = new Date();
  $('clock').textContent = d.toTimeString().slice(0, 8);
}
updateClock();
setInterval(updateClock, 1000);

function pendingCount() {
  return pendingDeletes.length + files.filter(f => !f.saved).length;
}

function isDirty() {
  return pendingCount() > 0;
}

function setBusy(flag) {
  busy = flag;
  ['enterBtn','genKeyBtn','toggleMaskBtn','passInput','lockBtn','saveBtn','saveExitBtn','discardBtn','quickAddBtn','addL2Btn','changeL2Btn','removeL2Btn','l2UnlockSubmitBtn','l2ConfigSaveBtn']
    .forEach(id => { const el = $(id); if (el) el.disabled = flag; });
}

function generateLayer2Key() {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+?';
  const all = upper + lower + digits + symbols;
  const pick = (pool) => pool[crypto.getRandomValues(new Uint32Array(1))[0] % pool.length];
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  while (chars.length < 16) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
  }
  return chars.join('');
}

function validateLayer2Key(k) {
  return {
    len: k.length >= 8 && k.length <= 128,
    alpha: /[A-Za-z]/.test(k),
    num: /[0-9]/.test(k),
    sym: /[^A-Za-z0-9\s]/.test(k),
  };
}

async function deriveLayer2Token(pass2, saltBytes) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(pass2), 'PBKDF2', false, ['deriveBits']
  );
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: PBKDF2_ITERS,
      hash: 'SHA-256',
    },
    baseKey,
    256
  ));
  return bufToB64(bits);
}

function updateLayer2UI() {
  const active = Boolean(layer2Enabled);
  $('secCard').classList.toggle('active', active);
  $('l2StateLabel').textContent = active ? 'L2: ACTIVE' : 'L2: OFF';
  $('l2StateLabel').style.color = active ? 'var(--green)' : 'var(--muted)';
  $('secNote').textContent = active
    ? 'Layer-2 alphanumeric + symbol key is active and required on every login and file operation.'
    : 'Add an optional 2nd key (letters + digits + symbol) required on unlock and file operations.';
  $('secOffActions').classList.toggle('hidden', active);
  $('secOnActions').classList.toggle('hidden', !active);
}

function updateLayer2Checks() {
  const k = $('l2NewInput').value;
  const c = $('l2ConfirmInput').value;
  const v = validateLayer2Key(k);
  const match = k.length > 0 && k === c;
  const apply = (id, ok, text) => {
    const el = $(id);
    el.classList.toggle('ok', ok);
    el.textContent = (ok ? '[✓] ' : '[ ] ') + text;
  };
  apply('chkLen', v.len, '8+ characters');
  apply('chkAlpha', v.alpha, 'letter (A-Z / a-z)');
  apply('chkNum', v.num, 'digit (0-9)');
  apply('chkSym', v.sym, 'symbol (!@#$...)');
  apply('chkMatch', match, 'keys match');
  return v.len && v.alpha && v.num && v.sym && match;
}

function openLayer2Config(mode) {
  if (busy || !vaultId) return;
  layer2Mode = mode;
  $('l2CurrentInput').value = '';
  $('l2NewInput').value = '';
  $('l2ConfirmInput').value = '';
  $('l2NewInput').type = 'password';
  $('l2NewEyeBtn').textContent = 'SHOW';
  $('l2ConfigErr').textContent = '';

  if (mode === 'enable') {
    $('l2ConfigTitle').textContent = 'LAYER_2 // ENABLE_OPTIONAL_KEY';
    $('l2ConfigDesc').textContent = 'Set an optional second key containing letters, digits, and a special symbol. Keep it safe—you will need both keys to unlock this vault.';
    $('l2CurrentWrap').classList.add('hidden');
    $('l2NewWrap').classList.remove('hidden');
    $('l2ConfigSaveBtn').textContent = 'ENABLE_LAYER_2()';
    $('l2ConfigSaveBtn').className = 'btn-primary';
  } else if (mode === 'change') {
    $('l2ConfigTitle').textContent = 'LAYER_2 // CHANGE_KEY';
    $('l2ConfigDesc').textContent = 'Confirm your current Layer-2 key and enter a new alphanumeric + special symbol key.';
    $('l2CurrentWrap').classList.remove('hidden');
    $('l2NewWrap').classList.remove('hidden');
    $('l2ConfigSaveBtn').textContent = 'UPDATE_KEY()';
    $('l2ConfigSaveBtn').className = 'btn-primary';
  } else {
    $('l2ConfigTitle').textContent = 'LAYER_2 // REMOVE_PROTECTION';
    $('l2ConfigDesc').textContent = 'Enter your current Layer-2 key to remove the extra lock layer. Your vault will remain protected by your main key.';
    $('l2CurrentWrap').classList.remove('hidden');
    $('l2NewWrap').classList.add('hidden');
    $('l2ConfigSaveBtn').textContent = 'REMOVE_LAYER_2()';
    $('l2ConfigSaveBtn').className = 'btn-danger';
  }
  updateLayer2Checks();
  $('l2ConfigModal').classList.remove('hidden');
  (mode === 'enable' ? $('l2NewInput') : $('l2CurrentInput')).focus();
}

function closeLayer2Config() {
  $('l2ConfigModal').classList.add('hidden');
  $('l2CurrentInput').value = '';
  $('l2NewInput').value = '';
  $('l2ConfirmInput').value = '';
  $('l2ConfigErr').textContent = '';
}

async function submitLayer2Config() {
  if (busy || !vaultId) return;
  const errEl = $('l2ConfigErr');
  errEl.textContent = '';

  if (layer2Mode === 'disable') {
    const curPass = $('l2CurrentInput').value;
    if (!curPass) { errEl.textContent = '[ERR] Enter current Layer-2 key.'; return; }
    if (!layer2TokenB64) { errEl.textContent = '[ERR] Missing active Layer-2 session token.'; return; }
    setBusy(true);
    try {
      const saltRes = await fetch('/api/vault/open', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_id: vaultId, auth_token: authTokenB64 }),
      });
      if (!saltRes.ok) { errEl.textContent = '[ERR] Could not verify current vault.'; return; }
      const saltData = await saltRes.json();
      if (!saltData.layer2_required || !saltData.layer2_kdf_salt) {
        layer2Enabled = false;
        layer2TokenB64 = null;
        updateLayer2UI();
        closeLayer2Config();
        return;
      }
      const curTok = await deriveLayer2Token(curPass, b64ToBytes(saltData.layer2_kdf_salt));
      const res = await fetch('/api/vault/layer2/disable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_id: vaultId, auth_token: authTokenB64, current_layer2_token: curTok }),
      });
      if (!res.ok) {
        errEl.textContent = `[ERR] ${await readErrorMessage(res, `HTTP ${res.status}`)}`;
        return;
      }
      layer2Enabled = false;
      layer2TokenB64 = null;
      updateLayer2UI();
      closeLayer2Config();
      logStatus('Layer-2 protection removed. Vault uses main key only.', 'ok');
    } catch (_) {
      errEl.textContent = '[ERR] Backend unreachable.';
    } finally {
      setBusy(false);
    }
    return;
  }

  // enable or change
  if (!updateLayer2Checks()) {
    errEl.textContent = '[ERR] Meet all Layer-2 key requirements above.';
    return;
  }
  const newPass = $('l2NewInput').value;
  setBusy(true);
  try {
    let curTok = null;
    if (layer2Mode === 'change') {
      const curPass = $('l2CurrentInput').value;
      if (!curPass) { errEl.textContent = '[ERR] Enter current Layer-2 key.'; return; }
      const saltRes = await fetch('/api/vault/open', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_id: vaultId, auth_token: authTokenB64 }),
      });
      if (!saltRes.ok) { errEl.textContent = '[ERR] Could not fetch Layer-2 salt.'; return; }
      const saltData = await saltRes.json();
      curTok = await deriveLayer2Token(curPass, b64ToBytes(saltData.layer2_kdf_salt));
    }

    const kdfSalt = crypto.getRandomValues(new Uint8Array(16));
    const newTok = await deriveLayer2Token(newPass, kdfSalt);
    const payload = {
      vault_id: vaultId,
      auth_token: authTokenB64,
      layer2_kdf_salt: bufToB64(kdfSalt),
      layer2_token: newTok,
    };
    if (curTok) payload.current_layer2_token = curTok;

    const res = await fetch('/api/vault/layer2/set', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      errEl.textContent = `[ERR] ${await readErrorMessage(res, `HTTP ${res.status}`)}`;
      return;
    }
    layer2Enabled = true;
    layer2TokenB64 = newTok;
    updateLayer2UI();
    closeLayer2Config();
    logStatus(
      layer2Mode === 'change'
        ? 'Layer-2 key updated successfully.'
        : 'Optional Layer-2 protection enabled!',
      'ok'
    );
  } catch (_) {
    errEl.textContent = '[ERR] Backend unreachable.';
  } finally {
    setBusy(false);
  }
}

function closeLayer2Unlock() {
  pendingLayer2 = null;
  $('l2UnlockModal').classList.add('hidden');
  $('l2UnlockInput').value = '';
  $('l2UnlockInput').type = 'password';
  $('l2UnlockEyeBtn').textContent = 'SHOW';
  $('l2UnlockErr').textContent = '';
}

async function submitLayer2Unlock() {
  if (busy || !pendingLayer2) return;
  const errEl = $('l2UnlockErr');
  errEl.textContent = '';
  const pass2 = $('l2UnlockInput').value;
  if (!pass2) { errEl.textContent = '[ERR] Enter your Layer-2 key.'; return; }

  setBusy(true);
  try {
    const { creds, kdfSaltB64 } = pendingLayer2;
    const tok2 = await deriveLayer2Token(pass2, b64ToBytes(kdfSaltB64));
    const res = await fetch('/api/vault/unlock-layer2', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vault_id: creds.vaultId,
        auth_token: creds.authTokenB64,
        layer2_token: tok2,
      }),
    });
    if (!res.ok) {
      errEl.textContent = `[ERR] ${await readErrorMessage(res, `HTTP ${res.status}`)}`;
      return;
    }
    const data = await res.json();
    closeLayer2Unlock();
    await finalizeVaultOpen(creds, data, true, tok2);
  } catch (_) {
    errEl.textContent = '[ERR] Backend unreachable.';
  } finally {
    setBusy(false);
  }
}

function updateKeyStrength() {
  const val = $('passInput').value;
  const fill = $('strengthFill');
  const label = $('strengthLabel');
  if (!val) {
    fill.style.width = '0%';
    label.textContent = 'ENTROPY: --';
    label.style.color = 'var(--muted)';
    return;
  }
  let score = 0;
  if (val.length >= 3) score += 1;
  if (val.length >= 8) score += 1;
  if (val.length >= 14) score += 1;
  if (/[a-z]/.test(val) && /[A-Z]/.test(val)) score += 1;
  if (/\d/.test(val)) score += 1;
  if (/[^a-zA-Z0-9]/.test(val)) score += 1;

  if (score <= 2) {
    fill.style.width = '28%';
    fill.style.background = 'var(--danger)';
    label.textContent = 'STRENGTH: WEAK';
    label.style.color = 'var(--danger)';
  } else if (score <= 4) {
    fill.style.width = '62%';
    fill.style.background = 'var(--warn)';
    label.textContent = 'STRENGTH: MODERATE';
    label.style.color = 'var(--warn)';
  } else {
    fill.style.width = '100%';
    fill.style.background = 'var(--green)';
    label.textContent = 'STRENGTH: STRONG';
    label.style.color = 'var(--green)';
  }
}

function showTransfer(label, doneBytes, totalBytes, startedAt) {
  $('transferBox').classList.remove('hidden');
  $('transferLabel').textContent = label;
  const pct = totalBytes > 0 ? Math.min(100, (doneBytes / totalBytes) * 100) : 100;
  $('transferFill').style.width = `${pct.toFixed(1)}%`;
  $('transferBytes').textContent = `${fmtBytes(doneBytes)} / ${fmtBytes(totalBytes)}`;
  const elapsedSec = Math.max(0.05, (performance.now() - startedAt) / 1000);
  const speed = fmtBytes(doneBytes / elapsedSec) + '/s';
  $('transferStats').textContent = `${pct.toFixed(1)}% · ${speed}`;
}

function hideTransfer() {
  $('transferBox').classList.add('hidden');
  $('transferFill').style.width = '0%';
}

function bufToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  const chunk = 0x4000;
  for (let i = 0; i < arr.length; i += chunk) {
    bin += String.fromCharCode(...arr.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function deriveCredentials(pass) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']
  );
  const masterBits = new Uint8Array(await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode('ZERO_KEY_MASTER_V2'),
      iterations: PBKDF2_ITERS,
      hash: 'SHA-256',
    },
    baseKey,
    512
  ));

  const authHalf = masterBits.subarray(0, 32);
  const encHalf = masterBits.subarray(32, 64);

  const idBytes = await sha256Bytes(concatBytes(enc.encode('vault_id:'), authHalf));
  const authBytes = await sha256Bytes(concatBytes(enc.encode('auth:'), authHalf));
  const key = await crypto.subtle.importKey(
    'raw', encHalf, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );

  masterBits.fill(0);

  return {
    vaultId: bytesToHex(idBytes),
    authTokenB64: bufToB64(authBytes),
    aesKey: key,
  };
}

function getExt(name) {
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || dot === name.length - 1) return '';
  return name.slice(dot + 1).toLowerCase();
}

function catOf(ext) {
  if (Object.prototype.hasOwnProperty.call(SAFE_IMG_MIME, ext)) return 'IMG';
  return ext === 'zip' ? 'ZIP' : 'DOC';
}

function safeMimeFor(name, declared) {
  const ext = getExt(name);
  if (Object.prototype.hasOwnProperty.call(SAFE_IMG_MIME, ext)) return SAFE_IMG_MIME[ext];
  if (Object.prototype.hasOwnProperty.call(DEFAULT_MIME, ext)) return DEFAULT_MIME[ext];
  return declared || 'application/octet-stream';
}

function fmtBytes(b) {
  const n = Number(b) || 0;
  if (n < 1024) return Math.round(n) + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
  return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

function logStatus(msg, cls = '') {
  const el = $('status');
  el.textContent = '> ' + msg;
  el.className = 'console-log ' + cls;
}

function toggleMask() {
  const el = $('passInput');
  const show = el.type === 'password';
  el.type = show ? 'text' : 'password';
  $('toggleMaskBtn').textContent = show ? 'HIDE' : 'SHOW';
}

function genKey() {
  const rand = crypto.getRandomValues(new Uint8Array(25));
  const chars = Array.from(rand, b => KEY_ALPHABET[b & 31]).join('');
  const el = $('passInput');
  el.type = 'text';
  $('toggleMaskBtn').textContent = 'HIDE';
  el.value = chars.match(/.{1,5}/g).join('-');
  $('err').textContent = '';
  updateKeyStrength();
}

async function copyVaultId() {
  if (!vaultId) return;
  try {
    await navigator.clipboard.writeText(vaultId);
    const btn = $('copyIdBtn');
    const old = btn.textContent;
    btn.textContent = 'COPIED!';
    logStatus('Copied full Vault ID to clipboard.', 'ok');
    setTimeout(() => { if (vaultId) btn.textContent = old; }, 1200);
  } catch (_) {
    logStatus('Clipboard copy unavailable.', 'dirty');
  }
}

async function encryptWithAad(key, plaintextBytes, aadString) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(aadString) },
    key,
    plaintextBytes
  ));
  return { iv, ct };
}

async function decryptWithAad(key, iv, ct, aadString) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(aadString) },
    key,
    ct
  ));
}

async function readErrorMessage(res, fallback) {
  try {
    const data = await res.json();
    if (data && typeof data.error === 'string') return data.error;
  } catch (_) {}
  return fallback;
}

// ---------- Binary rain unlock screen (min 15s) ----------
let matrixRaf = null;
let matrixLastFrame = 0;
let matrixStartAt = 0;
let matrixDrops = [];
let matrixOnResize = null;
let matrixCycleTimer = null;
let matrixCompleting = false;
const MATRIX_FONT_SIZE = 16;
const MATRIX_MIN_MS = 15000;
const MATRIX_PHASES = [
  'VERIFYING CHECKSUMS // SHA-256',
  'MOUNTING ENCRYPTED BLOCKS',
  'ESTABLISHING ZERO-KNOWLEDGE SESSION',
  'SYNCHRONIZING VAULT INDEX',
  'VALIDATING GCM AUTH TAGS',
  'PREPARING SECURE WORKSPACE',
];

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function initMatrixColumns(canvas) {
  const w = window.innerWidth;
  const h = window.innerHeight;
  canvas.width = w;
  canvas.height = h;
  const cols = Math.max(1, Math.ceil(w / MATRIX_FONT_SIZE));
  const maxRow = Math.ceil(h / MATRIX_FONT_SIZE);
  matrixDrops = Array.from({ length: cols }, () => Math.floor(Math.random() * maxRow) - maxRow);
}

function startMatrixRain(message = 'DERIVING KEY // PBKDF2-SHA256') {
  stopMatrixRain();
  const overlay = $('matrixOverlay');
  const canvas = $('matrixCanvas');
  const ctx = canvas.getContext('2d');
  const barEl = $('matrixBar');
  const pctEl = $('matrixPct');
  const timerEl = $('matrixTimer');

  $('matrixStatus').textContent = message;
  barEl.style.width = '0%';
  pctEl.textContent = '0%';
  timerEl.textContent = `${Math.ceil(MATRIX_MIN_MS / 1000)}s`;
  overlay.classList.remove('hidden');

  initMatrixColumns(canvas);
  ctx.fillStyle = '#000000';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  matrixOnResize = () => {
    initMatrixColumns(canvas);
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
  };
  window.addEventListener('resize', matrixOnResize);
  matrixStartAt = performance.now();
  matrixLastFrame = 0;
  matrixCompleting = false;

  const draw = (ts) => {
    if (!matrixRaf) return;
    if (!matrixCompleting) {
      const elapsed = performance.now() - matrixStartAt;
      const ratio = Math.min(0.99, elapsed / MATRIX_MIN_MS);
      const pct = Math.floor(ratio * 100);
      const secsLeft = Math.max(0, Math.ceil((MATRIX_MIN_MS - elapsed) / 1000));
      barEl.style.width = `${(ratio * 100).toFixed(1)}%`;
      pctEl.textContent = `${pct}%`;
      timerEl.textContent = secsLeft > 0 ? `${secsLeft}s` : 'FINALIZING...';
    }

    if (ts - matrixLastFrame >= 38) {
      matrixLastFrame = ts;
      ctx.fillStyle = 'rgba(0, 0, 0, 0.09)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `700 ${MATRIX_FONT_SIZE}px "JetBrains Mono", "Fira Code", Consolas, monospace`;

      for (let i = 0; i < matrixDrops.length; i++) {
        const y = matrixDrops[i] * MATRIX_FONT_SIZE;
        if (y >= 0) {
          const x = i * MATRIX_FONT_SIZE;
          const prevY = y - MATRIX_FONT_SIZE;
          if (prevY >= 0) {
            ctx.fillStyle = Math.random() > 0.2 ? '#00ff41' : '#00cc33';
            ctx.fillText(Math.random() < 0.5 ? '0' : '1', x, prevY);
          }
          ctx.fillStyle = '#d7ffe8';
          ctx.fillText(Math.random() < 0.5 ? '0' : '1', x, y);
        }
        if (y > canvas.height && Math.random() > 0.965) {
          matrixDrops[i] = Math.floor(Math.random() * -12);
        } else {
          matrixDrops[i]++;
        }
      }
    }
    matrixRaf = requestAnimationFrame(draw);
  };

  matrixRaf = requestAnimationFrame(draw);
}

function stopMatrixRain() {
  if (matrixCycleTimer !== null) {
    clearInterval(matrixCycleTimer);
    matrixCycleTimer = null;
  }
  if (matrixRaf !== null) {
    cancelAnimationFrame(matrixRaf);
    matrixRaf = null;
  }
  if (matrixOnResize) {
    window.removeEventListener('resize', matrixOnResize);
    matrixOnResize = null;
  }
  $('matrixOverlay').classList.add('hidden');
}

// ---------- Welcome typewriter popup ----------
let welcomeTimer = null;
const WELCOME_MESSAGE = '> welcome to zero_key.\nkeep it locked, keep it yours.';

function showWelcomePopup() {
  closeWelcomePopup();
  const msgEl = $('welcomeMsg');
  const subEl = $('welcomeSub');
  msgEl.textContent = '';
  subEl.textContent = '> session secured // ready.';
  $('welcomeModal').classList.remove('hidden');

  let i = 0;
  welcomeTimer = setInterval(() => {
    i++;
    msgEl.textContent = WELCOME_MESSAGE.slice(0, i);
    if (i >= WELCOME_MESSAGE.length) {
      clearInterval(welcomeTimer);
      welcomeTimer = null;
    }
  }, 44);
}

function closeWelcomePopup() {
  if (welcomeTimer !== null) {
    clearInterval(welcomeTimer);
    welcomeTimer = null;
  }
  $('welcomeModal').classList.add('hidden');
}

// ---------- Vault lifecycle ----------
async function enterVault() {
  if (busy) return;
  const err = $('err');
  err.textContent = '';

  if (!window.crypto || !window.crypto.subtle || !window.crypto.randomUUID) {
    err.textContent = '[ERR] Web Crypto requires http://127.0.0.1, localhost, or HTTPS.';
    return;
  }

  const pass = $('passInput').value;
  if (pass.length < 3) {
    err.textContent = '[ERR] Key must be at least 3 characters.';
    return;
  }

  setBusy(true);
  const startedAt = performance.now();
  startMatrixRain('DERIVING KEY // PBKDF2-SHA256');
  try {
    await new Promise(resolve => requestAnimationFrame(resolve));
    const creds = await deriveCredentials(pass);
    $('matrixStatus').textContent = 'AUTHENTICATING // LOADING VAULT';

    const res = await fetch('/api/vault/open', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vault_id: creds.vaultId, auth_token: creds.authTokenB64 }),
    });
    if (!res.ok) {
      const msg = await readErrorMessage(res, `HTTP ${res.status}`);
      err.textContent = `[ERR] ${msg}`;
      return;
    }

    const data = await res.json();

    const remaining = MATRIX_MIN_MS - (performance.now() - startedAt);
    if (remaining > 0) {
      let phaseIdx = 0;
      $('matrixStatus').textContent = MATRIX_PHASES[phaseIdx];
      matrixCycleTimer = setInterval(() => {
        phaseIdx = (phaseIdx + 1) % MATRIX_PHASES.length;
        $('matrixStatus').textContent = MATRIX_PHASES[phaseIdx];
      }, 3200);
      await sleep(remaining);
      clearInterval(matrixCycleTimer);
      matrixCycleTimer = null;
    }
    matrixCompleting = true;
    $('matrixBar').style.width = '100%';
    $('matrixPct').textContent = '100%';
    $('matrixTimer').textContent = '0s';
    $('matrixStatus').textContent = data.layer2_required ? 'LAYER-2 CHECK REQUIRED' : 'ACCESS GRANTED';
    await sleep(300);

    if (data.layer2_required) {
      pendingLayer2 = { creds, kdfSaltB64: data.layer2_kdf_salt };
      stopMatrixRain();
      $('l2UnlockErr').textContent = '';
      $('l2UnlockInput').value = '';
      $('l2UnlockModal').classList.remove('hidden');
      $('l2UnlockInput').focus();
      return;
    }

    await finalizeVaultOpen(creds, data, false, null);
  } catch (e) {
    err.textContent = '[ERR] Backend unreachable or request failed.';
  } finally {
    stopMatrixRain();
    setBusy(false);
  }
}

async function finalizeVaultOpen(creds, data, l2Active, l2Tok) {
  const loadedFiles = [];
  let corruptCount = 0;
  let idx = 0;

  for (const row of (data.files || [])) {
    try {
      const metaIv = b64ToBytes(row.meta_iv);
      const metaCt = b64ToBytes(row.meta_ct);
      const metaBytes = await decryptWithAad(
        creds.aesKey, metaIv, metaCt, `${creds.vaultId}:${row.id}:meta`
      );
      const meta = JSON.parse(dec.decode(metaBytes));
      const ext = getExt(String(meta.name || ''));
      loadedFiles.push({
        id: String(row.id),
        name: String(meta.name || 'unnamed'),
        mime: safeMimeFor(String(meta.name || ''), String(meta.mime || '')),
        category: catOf(ext),
        size: Number(meta.size) || 0,
        chunkCount: Number(row.chunk_count) || Number(meta.chunkCount) || 1,
        chunkSize: Number(meta.chunkSize) || CHUNK_SIZE,
        saved: true,
        addedAt: idx++,
      });
    } catch (_) {
      corruptCount++;
    }
  }

  vaultId = creds.vaultId;
  authTokenB64 = creds.authTokenB64;
  aesKey = creds.aesKey;
  layer2Enabled = Boolean(l2Active);
  layer2TokenB64 = l2Tok || null;
  vaultVersion = Number(data.version) || 1;
  files = loadedFiles;
  pendingDeletes = [];
  deletedSavedBackup = [];
  activeFilter = 'ALL';
  searchQuery = '';
  sortMode = 'recent';
  $('searchInput').value = '';
  $('sortSelect').value = 'recent';

  $('copyIdBtn').textContent = 'ID: ' + vaultId.slice(0, 12).toUpperCase();
  $('copyIdBtn').classList.remove('hidden');
  $('lockBtn').classList.remove('hidden');
  $('hudDot').classList.remove('locked');
  $('shell').classList.add('wide');
  $('loginView').classList.add('hidden');
  $('vaultView').classList.remove('hidden');
  $('passInput').value = '';
  updateKeyStrength();
  updateLayer2UI();

  render();
  if (corruptCount > 0) {
    logStatus(`Loaded ${files.length} item(s); skipped ${corruptCount} corrupted entry(ies).`, 'dirty');
  } else if (files.length > 0) {
    logStatus(`Session active · ${files.length} payload(s) decrypted.`, 'ok');
  } else {
    logStatus('Initialized empty vault.', 'ok');
  }
  showWelcomePopup();
}

function ingestFiles(fileList) {
  if (busy || !aesKey) return;
  let added = 0;
  const skipped = [];

  for (const f of fileList) {
    const ext = getExt(f.name);
    if (!ext || !ALLOWED_EXTS.has(ext)) {
      skipped.push(`${f.name} (unsupported)`);
      continue;
    }
    if (f.size > MAX_FILE_BYTES) {
      skipped.push(`${f.name} (> 500 MB)`);
      continue;
    }

    const id = crypto.randomUUID();
    const mime = safeMimeFor(f.name, f.type);
    const category = catOf(ext);
    const chunkCount = Math.max(1, Math.ceil(f.size / CHUNK_SIZE));

    files.push({
      id,
      name: f.name,
      mime,
      category,
      size: f.size,
      chunkCount,
      chunkSize: CHUNK_SIZE,
      saved: false,
      addedAt: Date.now() + added,
      fileHandle: f,
    });
    added++;
  }

  render();
  if (added > 0 && skipped.length > 0) {
    logStatus(`Staged +${added}; skipped ${skipped.length}: ${skipped.join(', ')}`, 'dirty');
  } else if (added > 0) {
    logStatus(`Staged +${added} file(s). Click SAVE to encrypt & upload.`, 'dirty');
  } else if (skipped.length > 0) {
    logStatus(`Skipped: ${skipped.join(', ')}`, 'dirty');
  }
}

function getVisibleFiles() {
  const q = searchQuery.trim().toLowerCase();
  const filtered = files.filter(f => {
    if (activeFilter === 'STAGED' && f.saved) return false;
    if (activeFilter !== 'ALL' && activeFilter !== 'STAGED' && f.category !== activeFilter) return false;
    if (q && !f.name.toLowerCase().includes(q)) return false;
    return true;
  });

  if (sortMode === 'name') {
    filtered.sort((a, b) => a.name.localeCompare(b.name));
  } else if (sortMode === 'size-desc') {
    filtered.sort((a, b) => b.size - a.size);
  } else if (sortMode === 'size-asc') {
    filtered.sort((a, b) => a.size - b.size);
  } else {
    filtered.sort((a, b) => (b.addedAt || 0) - (a.addedAt || 0));
  }
  return filtered;
}

function render() {
  const totalBytes = files.reduce((a, f) => a + (Number(f.size) || 0), 0);
  const imgCount = files.filter(f => f.category === 'IMG').length;
  const zipCount = files.filter(f => f.category === 'ZIP').length;
  const docCount = files.filter(f => f.category === 'DOC').length;
  const stagedFiles = files.filter(f => !f.saved).length;
  const dirtyTotal = pendingDeletes.length + stagedFiles;

  $('countVal').textContent = String(files.length);
  $('sizeVal').textContent = fmtBytes(totalBytes);
  $('verVal').textContent = 'v' + vaultVersion;
  $('stagedVal').textContent = String(dirtyTotal);
  $('stagedVal').className = dirtyTotal > 0 ? 'metric-val warn' : 'metric-val';

  $('syncDotLabel').textContent = dirtyTotal > 0 ? 'DIRTY' : 'SYNCED';
  $('syncDotLabel').style.color = dirtyTotal > 0 ? 'var(--warn)' : 'var(--green)';

  $('fcAll').textContent = String(files.length);
  $('fcImg').textContent = String(imgCount);
  $('fcZip').textContent = String(zipCount);
  $('fcDoc').textContent = String(docCount);
  $('fcStaged').textContent = String(stagedFiles);

  $('filterNav').querySelectorAll('button[data-filter]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.filter === activeFilter);
    if (btn.dataset.filter === 'STAGED') {
      btn.classList.toggle('has-warn', stagedFiles > 0);
    }
  });

  $('dirtyBadge').textContent = `UNSAVED (${dirtyTotal})`;
  $('dirtyBadge').classList.toggle('hidden', dirtyTotal === 0);
  $('discardBtn').classList.toggle('hidden', dirtyTotal === 0);

  const visible = getVisibleFiles();
  $('listHead').classList.toggle('hidden', visible.length === 0);

  const listEl = $('fileList');
  listEl.replaceChildren();

  if (!visible.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';

    const title = document.createElement('div');
    title.className = 'empty-title';
    title.textContent = files.length === 0
      ? '[ EMPTY_VAULT :: NO_PAYLOADS_STORED ]'
      : '[ NO_MATCHING_PAYLOADS ]';

    const sub = document.createElement('div');
    sub.className = 'empty-sub';
    sub.textContent = files.length === 0
      ? 'Drop files anywhere in this deck or click below to stage them for 16 MB chunked AES-256-GCM encryption.'
      : 'Try clearing your search query or switching the active filter.';

    empty.append(title, sub);

    if (files.length === 0) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-cyan btn-sm';
      btn.textContent = '+ SELECT_FILES_TO_STAGE';
      btn.addEventListener('click', () => { if (!busy) $('fileInput').click(); });

      const chips = document.createElement('div');
      chips.className = 'type-chips';
      for (const t of ALLOWED_LIST) {
        const c = document.createElement('span');
        c.className = 'type-chip';
        c.textContent = t;
        chips.appendChild(c);
      }
      empty.append(btn, chips);
    }

    listEl.appendChild(empty);
    return;
  }

  for (const f of visible) {
    const item = document.createElement('div');
    item.className = `item cat-${f.category}${f.saved ? '' : ' staged'}`;

    const ext = getExt(f.name).toUpperCase() || f.category;
    const badge = document.createElement('div');
    badge.className = 'ext-badge';
    badge.textContent = '.' + ext.slice(0, 4);

    const meta = document.createElement('div');
    meta.className = 'item-meta';

    const nameEl = document.createElement('div');
    nameEl.className = 'item-name';
    nameEl.textContent = f.name;
    nameEl.title = f.name;

    const subEl = document.createElement('div');
    subEl.className = 'item-sub';

    const catPill = document.createElement('span');
    catPill.className = 'pill';
    catPill.textContent = f.category;
    subEl.appendChild(catPill);

    const statePill = document.createElement('span');
    statePill.className = f.saved ? 'pill' : 'pill warn';
    statePill.textContent = f.saved ? 'ENCRYPTED' : 'STAGED';
    subEl.appendChild(statePill);

    const chunkSpan = document.createElement('span');
    chunkSpan.textContent = f.chunkCount > 1 ? `${f.chunkCount} chunks · AES-GCM` : 'AES-256-GCM';
    subEl.appendChild(chunkSpan);

    meta.append(nameEl, subEl);

    const sizeEl = document.createElement('div');
    sizeEl.className = 'item-size';
    sizeEl.textContent = fmtBytes(f.size);

    const actions = document.createElement('div');
    actions.className = 'item-actions';

    if (f.category === 'IMG' && f.size <= MAX_PREVIEW_BYTES) {
      const viewBtn = document.createElement('button');
      viewBtn.type = 'button';
      viewBtn.className = 'btn-ghost btn-sm';
      viewBtn.textContent = 'VIEW';
      viewBtn.dataset.action = 'view';
      viewBtn.dataset.id = f.id;
      actions.appendChild(viewBtn);
    }

    const dlBtn = document.createElement('button');
    dlBtn.type = 'button';
    dlBtn.className = 'btn-cyan btn-sm';
    dlBtn.textContent = 'GET';
    dlBtn.dataset.action = 'get';
    dlBtn.dataset.id = f.id;

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn-danger btn-sm';
    delBtn.textContent = 'DEL';
    delBtn.dataset.action = 'del';
    delBtn.dataset.id = f.id;

    actions.append(dlBtn, delBtn);
    item.append(badge, meta, sizeEl, actions);
    listEl.appendChild(item);
  }
}

async function fetchAndDecryptChunk(f, index) {
  const payload = {
    vault_id: vaultId,
    auth_token: authTokenB64,
    id: f.id,
    index,
  };
  if (layer2TokenB64) payload.layer2_token = layer2TokenB64;
  const res = await fetch('/api/file/chunk/get', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, `HTTP ${res.status}`));
  }
  const raw = new Uint8Array(await res.arrayBuffer());
  if (raw.length < IV_BYTES + TAG_BYTES) {
    throw new Error(`Corrupted chunk ${index}`);
  }
  const iv = raw.subarray(0, IV_BYTES);
  const ct = raw.subarray(IV_BYTES);
  const isFinal = index === f.chunkCount - 1 ? 1 : 0;
  return decryptWithAad(aesKey, iv, ct, `${vaultId}:${f.id}:chunk:${index}:${isFinal}`);
}

async function previewFile(id) {
  if (busy) return;
  const f = files.find(x => x.id === id);
  if (!f || f.category !== 'IMG') return;
  if (f.size > MAX_PREVIEW_BYTES) {
    logStatus('Image is larger than 100 MB preview limit; use GET instead.', 'dirty');
    return;
  }

  setBusy(true);
  transferAbort = false;
  try {
    let blob;
    if (!f.saved && f.fileHandle) {
      blob = f.fileHandle;
    } else {
      const startedAt = performance.now();
      const parts = [];
      let done = 0;
      for (let i = 0; i < f.chunkCount; i++) {
        if (transferAbort) {
          logStatus('Preview cancelled.', 'dirty');
          return;
        }
        showTransfer(`Decrypting preview: ${f.name}`, done, f.size, startedAt);
        const plain = await fetchAndDecryptChunk(f, i);
        parts.push(plain);
        done += plain.byteLength;
      }
      const imgMime = SAFE_IMG_MIME[getExt(f.name)] || 'application/octet-stream';
      blob = new Blob(parts, { type: imgMime });
    }
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = URL.createObjectURL(blob);
    $('previewImg').src = previewUrl;
    $('previewModal').classList.remove('hidden');
    logStatus(`Previewing: ${f.name}`, 'ok');
  } catch (e) {
    logStatus(`Preview failed: ${e.message || 'Decryption error.'}`, 'err');
  } finally {
    hideTransfer();
    setBusy(false);
  }
}

function closePreview() {
  $('previewModal').classList.add('hidden');
  $('previewImg').removeAttribute('src');
  if (previewUrl) {
    URL.revokeObjectURL(previewUrl);
    previewUrl = null;
  }
}

async function downloadFile(id) {
  if (busy) return;
  const f = files.find(x => x.id === id);
  if (!f) return;

  if (!f.saved && f.fileHandle) {
    const url = URL.createObjectURL(f.fileHandle);
    const a = document.createElement('a');
    a.href = url;
    a.download = f.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    logStatus(`Downloaded staged file: ${f.name}`, 'ok');
    return;
  }

  const canStream = typeof window.showSaveFilePicker === 'function';
  const useStream = canStream && f.size > STREAM_SAVE_THRESHOLD;

  if (!canStream && f.size > FALLBACK_BLOB_MAX) {
    logStatus('Files over 512 MB need Chrome or Edge for streaming save to disk.', 'err');
    return;
  }

  let writable = null;
  if (useStream) {
    try {
      const handle = await window.showSaveFilePicker({ suggestedName: f.name });
      writable = await handle.createWritable();
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      logStatus(`Could not open destination file: ${e.message || 'Permission denied.'}`, 'err');
      return;
    }
  }

  setBusy(true);
  transferAbort = false;
  const startedAt = performance.now();
  try {
    let done = 0;
    const parts = writable ? null : [];
    showTransfer(`Downloading: ${f.name}`, 0, f.size, startedAt);

    for (let i = 0; i < f.chunkCount; i++) {
      if (transferAbort) {
        if (writable) await writable.abort();
        logStatus(`Download cancelled: ${f.name}`, 'dirty');
        return;
      }
      const plain = await fetchAndDecryptChunk(f, i);
      if (writable) {
        await writable.write(plain);
      } else {
        parts.push(plain);
      }
      done += plain.byteLength;
      showTransfer(`Downloading: ${f.name} (chunk ${i + 1}/${f.chunkCount})`, done, f.size, startedAt);
    }

    if (writable) {
      await writable.close();
      writable = null;
    } else {
      const url = URL.createObjectURL(new Blob(parts, { type: f.mime }));
      const a = document.createElement('a');
      a.href = url;
      a.download = f.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
    }
    logStatus(`Decrypted & saved: ${f.name} (${fmtBytes(f.size)})`, 'ok');
  } catch (e) {
    if (writable) {
      try { await writable.abort(); } catch (_) {}
    }
    logStatus(`Download failed: ${e.message || 'Decryption error.'}`, 'err');
  } finally {
    hideTransfer();
    setBusy(false);
  }
}

function deleteFile(id) {
  if (busy) return;
  const idx = files.findIndex(x => x.id === id);
  if (idx === -1) return;
  const [removed] = files.splice(idx, 1);
  if (removed.saved && !pendingDeletes.includes(removed.id)) {
    pendingDeletes.push(removed.id);
    deletedSavedBackup.push(removed);
  }
  render();
  if (isDirty()) {
    logStatus(`Marked "${removed.name}" for removal. Commit with SAVE.`, 'dirty');
  } else {
    logStatus(`Removed unsaved "${removed.name}".`, 'ok');
  }
}

function discardPendingChanges() {
  if (busy || !isDirty()) return;
  if (!confirm('Discard all unsaved additions and removals?')) return;
  files = files.filter(f => f.saved).concat(deletedSavedBackup);
  pendingDeletes = [];
  deletedSavedBackup = [];
  render();
  logStatus('Discarded all pending changes.', 'ok');
}

async function abortStagingUpload(fileId) {
  try {
    const payload = { vault_id: vaultId, auth_token: authTokenB64, id: fileId };
    if (layer2TokenB64) payload.layer2_token = layer2TokenB64;
    await fetch('/api/file/upload/abort', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch (_) {}
}

async function saveVault() {
  if (busy) return false;
  const toUpload = files.filter(f => !f.saved);
  const toDelete = [...pendingDeletes];

  if (!toUpload.length && !toDelete.length) {
    logStatus('No pending changes.', 'ok');
    return true;
  }

  setBusy(true);
  transferAbort = false;
  try {
    let completed = 0;
    const totalOps = toDelete.length + toUpload.length;

    for (const delId of toDelete) {
      if (transferAbort) {
        logStatus('Save cancelled.', 'dirty');
        render();
        return false;
      }
      logStatus(`Deleting staged removal (${completed + 1}/${totalOps})...`);
      const delPayload = {
        vault_id: vaultId,
        auth_token: authTokenB64,
        id: delId,
        expected_version: vaultVersion,
      };
      if (layer2TokenB64) delPayload.layer2_token = layer2TokenB64;
      const res = await fetch('/api/file/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(delPayload),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(res, `HTTP ${res.status}`);
        logStatus(`Save stopped: ${msg}`, 'err');
        render();
        return false;
      }
      const data = await res.json();
      vaultVersion = Number(data.version) || (vaultVersion + 1);
      pendingDeletes = pendingDeletes.filter(x => x !== delId);
      deletedSavedBackup = deletedSavedBackup.filter(x => x.id !== delId);
      completed++;
    }

    for (const f of toUpload) {
      const fileObj = f.fileHandle;
      if (!fileObj) {
        logStatus(`Save stopped: missing file handle for "${f.name}".`, 'err');
        render();
        return false;
      }
      const chunkCount = Math.max(1, Math.ceil(fileObj.size / CHUNK_SIZE));
      const startedAt = performance.now();
      let sentBytes = 0;

      showTransfer(`Encrypting & uploading: ${f.name}`, 0, fileObj.size, startedAt);
      for (let i = 0; i < chunkCount; i++) {
        if (transferAbort) {
          await abortStagingUpload(f.id);
          logStatus(`Upload cancelled: "${f.name}" left staged.`, 'dirty');
          render();
          return false;
        }
        const start = i * CHUNK_SIZE;
        const end = Math.min(fileObj.size, start + CHUNK_SIZE);
        const plainBytes = new Uint8Array(await fileObj.slice(start, end).arrayBuffer());
        const isFinal = i === chunkCount - 1 ? 1 : 0;
        const { iv, ct } = await encryptWithAad(
          aesKey, plainBytes, `${vaultId}:${f.id}:chunk:${i}:${isFinal}`
        );
        const framed = concatBytes(iv, ct);

        const chunkHeaders = {
          'Content-Type': 'application/octet-stream',
          'X-Vault-Id': vaultId,
          'X-Auth-Token': authTokenB64,
          'X-File-Id': f.id,
          'X-Chunk-Index': String(i),
        };
        if (layer2TokenB64) chunkHeaders['X-Layer2-Token'] = layer2TokenB64;
        const res = await fetch('/api/file/upload/chunk', {
          method: 'POST',
          headers: chunkHeaders,
          body: framed,
        });
        if (!res.ok) {
          await abortStagingUpload(f.id);
          const msg = await readErrorMessage(res, `HTTP ${res.status}`);
          logStatus(`Save stopped on "${f.name}" chunk ${i + 1}: ${msg}`, 'err');
          render();
          return false;
        }
        sentBytes += plainBytes.byteLength;
        showTransfer(
          `Uploading: ${f.name} (chunk ${i + 1}/${chunkCount})`,
          sentBytes,
          fileObj.size,
          startedAt
        );
      }

      const metaObj = {
        name: f.name,
        mime: f.mime,
        category: f.category,
        size: fileObj.size,
        chunkSize: CHUNK_SIZE,
        chunkCount,
      };
      const metaEnc = await encryptWithAad(
        aesKey, enc.encode(JSON.stringify(metaObj)), `${vaultId}:${f.id}:meta`
      );

      logStatus(`Committing "${f.name}" (${completed + 1}/${totalOps})...`);
      const commitPayload = {
        vault_id: vaultId,
        auth_token: authTokenB64,
        id: f.id,
        expected_version: vaultVersion,
        chunk_count: chunkCount,
        meta_iv: bufToB64(metaEnc.iv),
        meta_ct: bufToB64(metaEnc.ct),
      };
      if (layer2TokenB64) commitPayload.layer2_token = layer2TokenB64;
      const commitRes = await fetch('/api/file/upload/commit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(commitPayload),
      });
      if (!commitRes.ok) {
        await abortStagingUpload(f.id);
        const msg = await readErrorMessage(commitRes, `HTTP ${commitRes.status}`);
        logStatus(`Commit failed on "${f.name}": ${msg}`, 'err');
        render();
        return false;
      }

      const commitData = await commitRes.json();
      vaultVersion = Number(commitData.version) || (vaultVersion + 1);
      f.size = fileObj.size;
      f.chunkCount = chunkCount;
      f.saved = true;
      delete f.fileHandle;
      completed++;
    }

    render();
    logStatus(`Committed ${completed} change(s) to vault_v3.db (v${vaultVersion}).`, 'ok');
    return true;
  } catch (e) {
    render();
    logStatus(`Save failed: ${e.message || 'backend unreachable.'}`, 'err');
    return false;
  } finally {
    hideTransfer();
    setBusy(false);
  }
}

async function saveAndExit() {
  const ok = await saveVault();
  if (ok) exitVault(true);
}

function exitVault(skipConfirm = false) {
  if (!skipConfirm && isDirty() && !confirm('Discard uncommitted changes?')) return;
  vaultId = null;
  authTokenB64 = null;
  aesKey = null;
  layer2Enabled = false;
  layer2TokenB64 = null;
  vaultVersion = 0;
  files = [];
  pendingDeletes = [];
  deletedSavedBackup = [];
  activeFilter = 'ALL';
  searchQuery = '';
  transferAbort = true;
  dragDepth = 0;
  hideTransfer();
  closePreview();
  closeWelcomePopup();
  closeLayer2Config();
  closeLayer2Unlock();
  updateLayer2UI();
  $('passInput').value = '';
  $('passInput').type = 'password';
  $('toggleMaskBtn').textContent = 'SHOW';
  updateKeyStrength();
  $('err').textContent = '';
  $('status').textContent = '> Ready.';
  $('status').className = 'console-log';
  $('copyIdBtn').classList.add('hidden');
  $('lockBtn').classList.add('hidden');
  $('hudDot').classList.add('locked');
  $('shell').classList.remove('wide', 'drag-active');
  $('vaultView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
}

// Event bindings (no inline handlers)
$('toggleMaskBtn').addEventListener('click', toggleMask);
$('genKeyBtn').addEventListener('click', genKey);
$('passInput').addEventListener('input', updateKeyStrength);
$('enterBtn').addEventListener('click', enterVault);
$('copyIdBtn').addEventListener('click', copyVaultId);
$('lockBtn').addEventListener('click', () => exitVault(false));
$('quickAddBtn').addEventListener('click', () => { if (!busy) $('fileInput').click(); });
$('discardBtn').addEventListener('click', discardPendingChanges);
$('saveBtn').addEventListener('click', saveVault);
$('saveExitBtn').addEventListener('click', saveAndExit);
$('cancelTransferBtn').addEventListener('click', () => { transferAbort = true; });
$('closePreviewBtn').addEventListener('click', closePreview);
$('previewModal').addEventListener('click', closePreview);
$('previewBox').addEventListener('click', (e) => e.stopPropagation());
$('welcomeOkBtn').addEventListener('click', closeWelcomePopup);
$('welcomeModal').addEventListener('click', closeWelcomePopup);
$('welcomeBox').addEventListener('click', (e) => e.stopPropagation());

// Layer-2 optional security bindings
$('addL2Btn').addEventListener('click', () => openLayer2Config('enable'));
$('changeL2Btn').addEventListener('click', () => openLayer2Config('change'));
$('removeL2Btn').addEventListener('click', () => openLayer2Config('disable'));
$('l2ConfigCancelBtn').addEventListener('click', closeLayer2Config);
$('l2ConfigSaveBtn').addEventListener('click', submitLayer2Config);
$('l2ConfigBox').addEventListener('click', (e) => e.stopPropagation());
$('l2NewInput').addEventListener('input', updateLayer2Checks);
$('l2ConfirmInput').addEventListener('input', updateLayer2Checks);
$('l2NewEyeBtn').addEventListener('click', () => {
  const inp = $('l2NewInput');
  const show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  $('l2ConfirmInput').type = inp.type;
  $('l2NewEyeBtn').textContent = show ? 'HIDE' : 'SHOW';
});
$('l2GenBtn').addEventListener('click', () => {
  const k = generateLayer2Key();
  $('l2NewInput').type = 'text';
  $('l2ConfirmInput').type = 'text';
  $('l2NewEyeBtn').textContent = 'HIDE';
  $('l2NewInput').value = k;
  $('l2ConfirmInput').value = k;
  updateLayer2Checks();
});
$('l2UnlockCancelBtn').addEventListener('click', closeLayer2Unlock);
$('l2UnlockSubmitBtn').addEventListener('click', submitLayer2Unlock);
$('l2UnlockInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') submitLayer2Unlock();
});
$('l2UnlockEyeBtn').addEventListener('click', () => {
  const inp = $('l2UnlockInput');
  const show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  $('l2UnlockEyeBtn').textContent = show ? 'HIDE' : 'SHOW';
});

$('filterNav').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-filter]');
  if (!btn) return;
  activeFilter = btn.dataset.filter;
  render();
});

$('searchInput').addEventListener('input', (e) => {
  searchQuery = e.target.value;
  render();
});

$('sortSelect').addEventListener('change', (e) => {
  sortMode = e.target.value;
  render();
});

$('fileList').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn || busy) return;
  const { action, id } = btn.dataset;
  if (action === 'view') previewFile(id);
  else if (action === 'get') downloadFile(id);
  else if (action === 'del') deleteFile(id);
});

$('dropZone').addEventListener('click', () => { if (!busy) $('fileInput').click(); });

// Drag-and-drop anywhere on the active vault shell
const shellEl = $('shell');
shellEl.addEventListener('dragenter', (e) => {
  if (!aesKey || busy) return;
  e.preventDefault();
  dragDepth++;
  shellEl.classList.add('drag-active');
  $('dropZone').classList.add('drag');
});
shellEl.addEventListener('dragover', (e) => {
  if (!aesKey || busy) return;
  e.preventDefault();
});
shellEl.addEventListener('dragleave', () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) {
    shellEl.classList.remove('drag-active');
    $('dropZone').classList.remove('drag');
  }
});
shellEl.addEventListener('drop', (e) => {
  if (!aesKey || busy) return;
  e.preventDefault();
  dragDepth = 0;
  shellEl.classList.remove('drag-active');
  $('dropZone').classList.remove('drag');
  if (e.dataTransfer?.files?.length) ingestFiles(e.dataTransfer.files);
});

$('fileInput').addEventListener('change', (e) => {
  if (e.target.files?.length) ingestFiles(e.target.files);
  e.target.value = '';
});

$('passInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') enterVault();
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !$('previewModal').classList.contains('hidden')) {
    closePreview();
  }
  if ((e.key === 'Escape' || e.key === 'Enter') && !$('welcomeModal').classList.contains('hidden')) {
    closeWelcomePopup();
  }
});

window.addEventListener('beforeunload', (e) => {
  if (vaultId && isDirty()) {
    e.preventDefault();
    e.returnValue = '';
  }
});
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _stream_file(self, path: Path, size: int):
        self.send_response(200)
        self._security_headers()
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with path.open("rb") as fh:
            while True:
                buf = fh.read(1024 * 1024)
                if not buf:
                    break
                self.wfile.write(buf)

    def _parse_content_length(self, max_bytes: int):
        raw = self.headers.get("Content-Length")
        if raw is None:
            self._send_json(411, {"error": "Content-Length header required"})
            return None
        try:
            length = int(raw)
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return None
        if length < 0:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return None
        if length > max_bytes:
            self._send_json(413, {"error": "Payload too large"})
            return None
        return length

    def _read_exact(self, length: int) -> bytes:
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete request body")
        return data

    def _stream_to_file(self, length: int, dest: Path):
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".chk.tmp")
        remaining = length
        try:
            with tmp.open("wb") as fh:
                while remaining > 0:
                    want = min(1024 * 1024, remaining)
                    buf = self.rfile.read(want)
                    if not buf:
                        raise ValueError("Incomplete request body")
                    fh.write(buf)
                    remaining -= len(buf)
            os.replace(tmp, dest)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _read_json(self):
        length = self._parse_content_length(MAX_JSON_BYTES)
        if length is None:
            return None
        if length == 0:
            self._send_json(400, {"error": "Empty request body"})
            return None
        try:
            parsed = json.loads(self._read_exact(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(400, {"error": "JSON object expected"})
            return None
        return parsed

    def _verify_auth(self, vault_id: str, auth_token: bytes, layer2_token: bytes | None = None):
        conn = get_db()
        try:
            row = conn.execute(
                "SELECT auth_salt, auth_hash, version, layer2_salt, layer2_hash FROM vaults WHERE vault_id = ?",
                (vault_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None, 404, "Vault not found"
        salt, stored_hash, version, l2_salt, l2_hash = row
        candidate = hash_auth_token(auth_token, salt)
        if not hmac.compare_digest(candidate, stored_hash):
            return None, 401, "Authentication failed"
        if l2_salt is not None and l2_hash is not None:
            if layer2_token is None:
                return None, 401, "Layer-2 key required"
            l2_candidate = hash_auth_token(layer2_token, l2_salt)
            if not hmac.compare_digest(l2_candidate, l2_hash):
                return None, 401, "Invalid Layer-2 key"
        return version, 200, ""

    def _parse_optional_layer2(self, value):
        if value is None or value == "":
            return None
        return decode_b64_strict(value, AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(16)
            body = HTML_TEMPLATE.replace("__CSP_NONCE__", nonce).encode("utf-8")
            self.send_response(200)
            self._security_headers()
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                "img-src blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
                "frame-ancestors 'none'",
            )
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        try:
            if self.path == "/api/vault/open":
                self._handle_open()
            elif self.path == "/api/vault/unlock-layer2":
                self._handle_unlock_layer2()
            elif self.path == "/api/vault/layer2/set":
                self._handle_layer2_set()
            elif self.path == "/api/vault/layer2/disable":
                self._handle_layer2_disable()
            elif self.path == "/api/file/upload/chunk":
                self._handle_upload_chunk()
            elif self.path == "/api/file/upload/commit":
                self._handle_upload_commit()
            elif self.path == "/api/file/upload/abort":
                self._handle_upload_abort()
            elif self.path == "/api/file/chunk/get":
                self._handle_chunk_get()
            elif self.path == "/api/file/delete":
                self._handle_file_delete()
            else:
                self._send_json(404, {"error": "Not found"})
        except Exception as exc:
            print(f"[ZERO_KEY] Error handling {self.path}: {type(exc).__name__}", file=sys.stderr)
            self._send_json(500, {"error": "Internal server error"})

    def _handle_open(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
        except ValueError:
            self._send_json(400, {"error": "Invalid auth_token"})
            return

        # Ensure any vaults inactive for >30 days are purged before opening
        purge_expired_vaults()

        new_salt = secrets.token_bytes(16)
        new_hash = hash_auth_token(auth_token, new_salt)

        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT OR IGNORE INTO vaults (vault_id, auth_salt, auth_hash, version, updated_at, last_visited_at)
                VALUES (?, ?, ?, 1, strftime('%s','now'), strftime('%s','now'))
                """,
                (vault_id, new_salt, new_hash),
            )
            row = conn.execute(
                "SELECT auth_salt, auth_hash, version, layer2_kdf_salt, layer2_salt FROM vaults WHERE vault_id = ?",
                (vault_id,),
            ).fetchone()
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        salt, stored_hash, version, l2_kdf_salt, l2_salt = row
        if salt != new_salt:
            candidate = hash_auth_token(auth_token, salt)
            if not hmac.compare_digest(candidate, stored_hash):
                self._send_json(401, {"error": "Authentication failed"})
                return
            if l2_salt is not None and l2_kdf_salt is not None:
                self._send_json(200, {
                    "layer2_required": True,
                    "layer2_kdf_salt": base64.b64encode(l2_kdf_salt).decode("ascii"),
                })
                return
            conn = get_db()
            try:
                conn.execute(
                    "UPDATE vaults SET last_visited_at = strftime('%s','now') WHERE vault_id = ?",
                    (vault_id,),
                )
            finally:
                conn.close()

        conn = get_db()
        try:
            rows = conn.execute(
                "SELECT id, meta_iv, meta_ct, chunk_count FROM vault_files WHERE vault_id = ?",
                (vault_id,),
            ).fetchall()
        finally:
            conn.close()

        files_out = [
            {
                "id": r[0],
                "meta_iv": base64.b64encode(r[1]).decode("ascii"),
                "meta_ct": base64.b64encode(r[2]).decode("ascii"),
                "chunk_count": r[3],
            }
            for r in rows
        ]
        self._send_json(200, {"layer2_required": False, "version": version, "files": files_out})

    def _handle_unlock_layer2(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            layer2_token = decode_b64_strict(
                req.get("layer2_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
        except ValueError:
            self._send_json(400, {"error": "Invalid auth tokens"})
            return

        version, status, msg = self._verify_auth(vault_id, auth_token, layer2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        conn = get_db()
        try:
            conn.execute(
                "UPDATE vaults SET last_visited_at = strftime('%s','now') WHERE vault_id = ?",
                (vault_id,),
            )
            rows = conn.execute(
                "SELECT id, meta_iv, meta_ct, chunk_count FROM vault_files WHERE vault_id = ?",
                (vault_id,),
            ).fetchall()
        finally:
            conn.close()

        files_out = [
            {
                "id": r[0],
                "meta_iv": base64.b64encode(r[1]).decode("ascii"),
                "meta_ct": base64.b64encode(r[2]).decode("ascii"),
                "chunk_count": r[3],
            }
            for r in rows
        ]
        self._send_json(200, {"version": version, "files": files_out})

    def _handle_layer2_set(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            kdf_salt = decode_b64_strict(
                req.get("layer2_kdf_salt", ""), 16, exact_bytes=16
            )
            new_l2_token = decode_b64_strict(
                req.get("layer2_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            cur_l2_token = self._parse_optional_layer2(req.get("current_layer2_token"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Layer-2 payload"})
            return

        # Requires current Layer-2 key if Layer-2 is already enabled
        _, status, msg = self._verify_auth(vault_id, auth_token, cur_l2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        server_salt = secrets.token_bytes(16)
        server_hash = hash_auth_token(new_l2_token, server_salt)
        conn = get_db()
        try:
            conn.execute(
                """
                UPDATE vaults
                SET layer2_kdf_salt = ?, layer2_salt = ?, layer2_hash = ?, updated_at = strftime('%s','now')
                WHERE vault_id = ?
                """,
                (kdf_salt, server_salt, server_hash, vault_id),
            )
        finally:
            conn.close()
        self._send_json(200, {"status": "enabled"})

    def _handle_layer2_disable(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            cur_l2_token = decode_b64_strict(
                req.get("current_layer2_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
        except ValueError:
            self._send_json(400, {"error": "Invalid auth tokens"})
            return

        _, status, msg = self._verify_auth(vault_id, auth_token, cur_l2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        conn = get_db()
        try:
            conn.execute(
                """
                UPDATE vaults
                SET layer2_kdf_salt = NULL, layer2_salt = NULL, layer2_hash = NULL, updated_at = strftime('%s','now')
                WHERE vault_id = ?
                """,
                (vault_id,),
            )
        finally:
            conn.close()
        self._send_json(200, {"status": "disabled"})

    def _handle_upload_chunk(self):
        vault_id = self.headers.get("X-Vault-Id", "")
        file_id = self.headers.get("X-File-Id", "")
        index_raw = self.headers.get("X-Chunk-Index", "")

        if not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid X-Vault-Id"})
            return
        if not FILE_ID_RE.fullmatch(file_id):
            self._send_json(400, {"error": "Invalid X-File-Id"})
            return
        try:
            chunk_index = int(index_raw)
            if chunk_index < 0 or chunk_index >= MAX_CHUNKS:
                raise ValueError
        except ValueError:
            self._send_json(400, {"error": "Invalid X-Chunk-Index"})
            return
        try:
            auth_token = decode_b64_strict(
                self.headers.get("X-Auth-Token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            layer2_token = self._parse_optional_layer2(self.headers.get("X-Layer2-Token"))
        except ValueError:
            self._send_json(400, {"error": "Invalid auth headers"})
            return

        length = self._parse_content_length(MAX_ENC_CHUNK_BYTES)
        if length is None:
            return
        if length < MIN_ENC_CHUNK_BYTES:
            self._send_json(400, {"error": "Encrypted chunk too short"})
            return

        _, status, msg = self._verify_auth(vault_id, auth_token, layer2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        stage_dir = safe_subdir(STAGING_DIR, vault_id, file_id)
        try:
            self._stream_to_file(length, chunk_path(stage_dir, chunk_index))
        except ValueError:
            self._send_json(400, {"error": "Incomplete chunk upload"})
            return

        self._send_json(200, {"status": "ok", "index": chunk_index})

    def _handle_upload_commit(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        file_id = req.get("id", "")
        expected_version = req.get("expected_version")
        chunk_count = req.get("chunk_count")

        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id):
            self._send_json(400, {"error": "Invalid file id"})
            return
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
            self._send_json(400, {"error": "Invalid expected_version"})
            return
        if not isinstance(chunk_count, int) or isinstance(chunk_count, bool) or not (1 <= chunk_count <= MAX_CHUNKS):
            self._send_json(400, {"error": "Invalid chunk_count"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            meta_iv = decode_b64_strict(
                req.get("meta_iv", ""), AES_GCM_IV_BYTES, exact_bytes=AES_GCM_IV_BYTES
            )
            meta_ct = decode_b64_strict(req.get("meta_ct", ""), MAX_META_CT_BYTES)
            layer2_token = self._parse_optional_layer2(req.get("layer2_token"))
        except ValueError:
            self._send_json(400, {"error": "Invalid commit fields"})
            return
        if len(meta_ct) < AES_GCM_TAG_BYTES:
            self._send_json(400, {"error": "Invalid encrypted metadata"})
            return

        _, status, msg = self._verify_auth(vault_id, auth_token, layer2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        stage_dir = safe_subdir(STAGING_DIR, vault_id, file_id)
        final_dir = safe_subdir(BLOBS_DIR, vault_id, file_id)
        if not stage_dir.is_dir():
            self._send_json(400, {"error": "Missing staged upload"})
            return

        enc_bytes = 0
        for i in range(chunk_count):
            cp = chunk_path(stage_dir, i)
            if not cp.is_file():
                self._send_json(400, {"error": f"Missing chunk {i}"})
                return
            sz = cp.stat().st_size
            if sz < MIN_ENC_CHUNK_BYTES or sz > MAX_ENC_CHUNK_BYTES:
                self._send_json(400, {"error": f"Invalid chunk size at index {i}"})
                return
            enc_bytes += sz

        # Remove any unexpected extra files in staging directory
        allowed_names = {f"{i:06d}.chk" for i in range(chunk_count)}
        for entry in stage_dir.iterdir():
            if entry.name not in allowed_names:
                try:
                    entry.unlink(missing_ok=True)
                except OSError:
                    pass

        moved = False
        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            exists = conn.execute(
                "SELECT 1 FROM vault_files WHERE vault_id = ? AND id = ?",
                (vault_id, file_id),
            ).fetchone()
            if exists is not None:
                conn.rollback()
                self._send_json(409, {"error": "File ID already exists in vault"})
                return

            cur = conn.execute(
                """
                UPDATE vaults
                SET version = version + 1, updated_at = strftime('%s','now')
                WHERE vault_id = ? AND version = ?
                """,
                (vault_id, expected_version),
            )
            if cur.rowcount != 1:
                conn.rollback()
                self._send_json(409, {"error": "Vault modified in another tab; reload and retry"})
                return

            final_dir.parent.mkdir(parents=True, exist_ok=True)
            if final_dir.exists():
                conn.rollback()
                self._send_json(409, {"error": "Storage destination already exists"})
                return
            os.replace(stage_dir, final_dir)
            moved = True

            conn.execute(
                """
                INSERT INTO vault_files (vault_id, id, meta_iv, meta_ct, chunk_count, enc_bytes)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (vault_id, file_id, meta_iv, meta_ct, chunk_count, enc_bytes),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            if moved and final_dir.exists() and not stage_dir.exists():
                try:
                    os.replace(final_dir, stage_dir)
                except OSError:
                    pass
            raise
        finally:
            conn.close()

        # Remove empty staging parent dir if idle
        try:
            if stage_dir.parent.exists() and not any(stage_dir.parent.iterdir()):
                stage_dir.parent.rmdir()
        except OSError:
            pass

        self._send_json(200, {"status": "saved", "version": expected_version + 1})

    def _handle_upload_abort(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        file_id = req.get("id", "")
        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id):
            self._send_json(400, {"error": "Invalid file id"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            layer2_token = self._parse_optional_layer2(req.get("layer2_token"))
        except ValueError:
            self._send_json(400, {"error": "Invalid auth_token"})
            return

        _, status, msg = self._verify_auth(vault_id, auth_token, layer2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        stage_dir = safe_subdir(STAGING_DIR, vault_id, file_id)
        shutil.rmtree(stage_dir, ignore_errors=True)
        try:
            if stage_dir.parent.exists() and not any(stage_dir.parent.iterdir()):
                stage_dir.parent.rmdir()
        except OSError:
            pass
        self._send_json(200, {"status": "aborted"})

    def _handle_chunk_get(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        file_id = req.get("id", "")
        index = req.get("index")

        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id):
            self._send_json(400, {"error": "Invalid file id"})
            return
        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            self._send_json(400, {"error": "Invalid chunk index"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            layer2_token = self._parse_optional_layer2(req.get("layer2_token"))
        except ValueError:
            self._send_json(400, {"error": "Invalid auth_token"})
            return

        _, status, msg = self._verify_auth(vault_id, auth_token, layer2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        conn = get_db()
        try:
            row = conn.execute(
                "SELECT chunk_count FROM vault_files WHERE vault_id = ? AND id = ?",
                (vault_id, file_id),
            ).fetchone()
        finally:
            conn.close()

        if row is None:
            self._send_json(404, {"error": "File not found"})
            return
        if index >= row[0]:
            self._send_json(400, {"error": "Chunk index out of range"})
            return

        cp = chunk_path(safe_subdir(BLOBS_DIR, vault_id, file_id), index)
        if not cp.is_file():
            self._send_json(404, {"error": "Chunk missing on disk"})
            return
        self._stream_file(cp, cp.stat().st_size)

    def _handle_file_delete(self):
        req = self._read_json()
        if req is None:
            return
        vault_id = req.get("vault_id", "")
        file_id = req.get("id", "")
        expected_version = req.get("expected_version")

        if not isinstance(vault_id, str) or not HEX64_RE.fullmatch(vault_id):
            self._send_json(400, {"error": "Invalid vault_id"})
            return
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id):
            self._send_json(400, {"error": "Invalid file id"})
            return
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
            self._send_json(400, {"error": "Invalid expected_version"})
            return
        try:
            auth_token = decode_b64_strict(
                req.get("auth_token", ""), AUTH_TOKEN_BYTES, exact_bytes=AUTH_TOKEN_BYTES
            )
            layer2_token = self._parse_optional_layer2(req.get("layer2_token"))
        except ValueError:
            self._send_json(400, {"error": "Invalid auth_token"})
            return

        _, status, msg = self._verify_auth(vault_id, auth_token, layer2_token)
        if status != 200:
            self._send_json(status, {"error": msg})
            return

        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE vaults
                SET version = version + 1, updated_at = strftime('%s','now')
                WHERE vault_id = ? AND version = ?
                """,
                (vault_id, expected_version),
            )
            if cur.rowcount != 1:
                conn.rollback()
                self._send_json(409, {"error": "Vault modified in another tab; reload and retry"})
                return
            conn.execute(
                "DELETE FROM vault_files WHERE vault_id = ? AND id = ?",
                (vault_id, file_id),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        # Remove encrypted chunks from disk after DB commit succeeds
        blob_dir = safe_subdir(BLOBS_DIR, vault_id, file_id)
        shutil.rmtree(blob_dir, ignore_errors=True)
        try:
            if blob_dir.parent.exists() and not any(blob_dir.parent.iterdir()):
                blob_dir.parent.rmdir()
        except OSError:
            pass

        self._send_json(200, {"status": "deleted", "version": expected_version + 1})

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    init_db()
    stop_event = threading.Event()
    cleaner = threading.Thread(target=_cleanup_loop, args=(stop_event,), daemon=True)
    cleaner.start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(
        f"[ZERO_KEY] Running at http://{HOST}:{PORT} "
        f"(DB: {DB_PATH.name}, Blobs: {BLOBS_DIR.name}/, Auto-purge: {VAULT_INACTIVITY_DAYS}d inactive)"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[ZERO_KEY] Shutting down...")
    finally:
        stop_event.set()
        server.server_close()
