import base64
import csv
import datetime
import gzip
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import smtplib
import socket
import sqlite3
import string
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.mime.text import MIMEText
from functools import wraps

import paho.mqtt.client as mqtt
from flask import (
    Flask, jsonify, redirect, render_template, request, send_file, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

# ================= 基本設定（由 config.json 載入） =================
_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_CONFIG_PATH = os.environ.get("SOLAR_CONFIG", os.path.join(_APP_DIR, "config.json"))


def _load_local_config():
    cfg = {}
    if os.path.exists(_CONFIG_PATH):
        try:
            with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    cfg = data
        except Exception as e:
            print(f"Warning: failed to load {_CONFIG_PATH}: {e}")
    return cfg


LOCAL_CONFIG = _load_local_config()

BASE_DIR = (os.environ.get("SOLAR_BASE_DIR") or str(LOCAL_CONFIG.get("base_dir") or "")).strip() or _APP_DIR
SITE_DOMAIN = (os.environ.get("SOLAR_SITE_DOMAIN") or str(LOCAL_CONFIG.get("site_domain") or "")).strip()
DB_PATH = os.path.join(BASE_DIR, "solar_data.db")
BACKUP_DIR = os.path.join(BASE_DIR, "backups")
SECRET_FILE = os.path.join(BASE_DIR, ".secret_key")

MQTT_HOST = (os.environ.get("SOLAR_MQTT_HOST") or str(LOCAL_CONFIG.get("mqtt_host") or "127.0.0.1")).strip()
MQTT_PORT = int(os.environ.get("SOLAR_MQTT_PORT") or LOCAL_CONFIG.get("mqtt_port") or 1883)
DTU_ID = (os.environ.get("SOLAR_DTU_ID") or str(LOCAL_CONFIG.get("dtu_id") or "")).strip()
WEB_HOST = (os.environ.get("SOLAR_WEB_HOST") or str(LOCAL_CONFIG.get("web_host") or "127.0.0.1")).strip()
WEB_PORT = int(os.environ.get("SOLAR_WEB_PORT") or LOCAL_CONFIG.get("web_port") or 8080)
SESSION_COOKIE_SECURE = bool(LOCAL_CONFIG.get("session_cookie_secure", True))

CMD_GRID_ONLY = "Q1NQQQpDU0lQQU0DAAEE"   # 01: 只用市電充電
CMD_HYBRID_CHG = "Q1NQQQpDU0lQQU0DAAIF"  # 02: 混合充電 (SNU)
CMD_SOLAR_ONLY = "Q1NQQQpDU0lQQU0DAAMG"  # 03: 只用太陽能充電

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True

def get_secret_key():
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(key)
    return key

app.secret_key = get_secret_key()

# ================= 資訊安全加固設定 =================
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB 請求體積上限，防止大封包 DoS


@app.errorhandler(413)
def _handle_413(_err):
    return jsonify({"ok": False, "error": "請求內容過大（上限 2 MB）"}), 413


@app.errorhandler(500)
def _handle_500(_err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "伺服器內部錯誤，請稍後再試"}), 500
    return "Internal Server Error", 500

_auth_rate_hits = {}
_auth_rate_lock = threading.Lock()


def _get_client_ip():
    """取得真實客戶端 IP：本機 Apache 反向代理附加於 X-Forwarded-For 最右側，不可信任最左側偽造值。"""
    remote = (request.remote_addr or "unknown").strip()
    xff = request.headers.get("X-Forwarded-For", "").strip()
    if xff and remote in ("127.0.0.1", "::1"):
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return remote


def _record_rate_hit(bucket_key, limit=10, window=300):
    """執行緒安全之滑動視窗速率限制，回傳 True 表示已超限。"""
    now_ts = time.time()
    with _auth_rate_lock:
        if len(_auth_rate_hits) > 500:
            stale = [k for k, ts_list in _auth_rate_hits.items() if not ts_list or (now_ts - ts_list[-1] >= window)]
            for k in stale:
                _auth_rate_hits.pop(k, None)
        hits = [t for t in _auth_rate_hits.get(bucket_key, []) if now_ts - t < window]
        if len(hits) >= limit:
            _auth_rate_hits[bucket_key] = hits
            return True
        hits.append(now_ts)
        _auth_rate_hits[bucket_key] = hits
        return False


def _get_csrf_token():
    tok = session.get("csrf_token")
    if not tok:
        tok = secrets.token_hex(32)
        session["csrf_token"] = tok
    return tok


def _is_same_origin():
    """檢查 Origin / Referer（若有提供）是否與目前站台 host 一致，防止跨子網域 CSRF。"""
    expected_host = (request.host or "").lower()
    for hdr in ("Origin", "Referer"):
        val = request.headers.get(hdr, "").strip()
        if val:
            try:
                parsed = urllib.parse.urlparse(val)
                if parsed.netloc and parsed.netloc.lower() != expected_host:
                    return False
            except Exception:
                return False
    return True


def _validate_ntfy_url(url):
    """嚴格驗證推播 URL，僅允許公開網路 HTTPS 端點，阻擋 SSRF（內網、loopback、metadata、非 HTTPS）。"""
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False, "推播網址格式無效"
    if parsed.scheme.lower() != "https":
        return False, "推播網址僅允許使用 https:// 協定"
    if parsed.username or parsed.password:
        return False, "推播網址不可包含帳密資訊"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal", ".localhost")):
        return False, "推播網址不可指向本機或內部網域"
    port = parsed.port or 443
    if not (1 <= port <= 65535):
        return False, "推播網址埠號無效"
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, "推播主機名稱無法解析"
    if not infos:
        return False, "推播主機名稱無法解析"
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, "推播主機 IP 格式異常"
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False, "推播網址不可指向內網或保留 IP 位址"
    return True, ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, "Redirect blocked for security", headers, fp)


@app.before_request
def _security_rate_limit():
    if request.method == "POST" and request.path in ("/login", "/api/forgot_password"):
        ip = _get_client_ip()
        if _record_rate_hit(f"auth:{ip}", limit=10, window=300):
            return jsonify({"ok": False, "error": "嘗試次數過多，請 5 分鐘後再試"}), 429

    if request.method in ("POST", "PUT", "DELETE", "PATCH") and request.path != "/api/weather/push":
        if not _is_same_origin():
            return jsonify({"ok": False, "error": "跨來源請求已遭拒絕"}), 403
        # 所有已登入狀態的寫入操作皆強制驗證 CSRF Token；登入與忘記密碼若已建立 session 亦驗證
        require_csrf = ("user_id" in session) or (request.path in ("/login", "/api/forgot_password") and "csrf_token" in session)
        if require_csrf:
            expected = session.get("csrf_token", "")
            provided = (request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or "").strip()
            if not expected or not provided or not hmac.compare_digest(provided, expected):
                if request.path.startswith("/api/"):
                    return jsonify({"ok": False, "error": "安全憑證 (CSRF Token) 無效或已過期，請重新整理頁面"}), 403
                return render_template("login.html", error="表單安全憑證已過期，請重新登入", csrf_token=_get_csrf_token()), 403


@app.after_request
def _security_headers(resp):
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "font-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'self'; "
        "form-action 'self'"
    )
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp

app.permanent_session_lifetime = datetime.timedelta(days=7)

# ================= 全域即時狀態 =================
state_lock = threading.Lock()
latest_data = {
    "timestamp": 0,
    "time_str": "尚未連線",
    "inv_fw": "--",
    "grid_voltage": 0.0,
    "grid_freq": 0.0,
    "output_voltage": 0.0,
    "output_freq": 0.0,
    "battery_voltage": 0.0,
    "battery_soc": 0,
    "usable_kwh": 0.0,
    "est_output_w": 0.0,
    "mppt_eff": 0.0,
    "est_rem_hours": 0.0,
    "inv_charge_current": 0,
    "ctrl_charge_current": 0,
    "load_percent": 0,
    "raw_load_percent": 0,
    "is_bypass": False,
    "inv_temp": 0,
    "ctrl_temp": 0,
    "pv_voltage": 0,
    "pv_current": 0.0,
    "pv_power": 0.0,
    "today_pv_kwh": 0.0,
    "est_potential_pv_wh": 0,
    "inv_status_code": 20,
    "ctrl_status_code": 20,
    "run_mode_code": 0,
    "work_mode_code": 0,
    "work_mode": "未知",
    "charge_mode_code": 0,
    "charge_mode": "未知",
    "last_rpc_reply": "",
    "last_rpc_time": ""
}

mqtt_client = None
last_cmd_sent_ts = 0
last_work_mode_cmd_ts = 0

# ================= 資料庫初始化與工具 =================
DEFAULT_SETTINGS = {
    # 排程設定 (預設台灣簡易型二段式時間電價離峰時段)
    "schedule_enabled": "0",
    "summer_windows": "00:00-09:00",
    "nonsummer_windows": "00:00-06:00,11:00-14:00",
    "weekend_is_holiday": "1",
    "manual_holiday_mode": "0",
    "holiday_all_day_charge": "1",
    "holiday_windows": "00:00-23:59",
    # 一鍵充電覆寫 (0 表示未啟用, -1 表示無限期, >0 為到期時間戳)
    "one_click_until": "0",
    # 告警門檻
    "alert_offline_sec": "180",
    "alert_inv_temp": "60",
    "alert_ctrl_temp": "65",
    "alert_batt_low_v": "47.0",
    # SMTP 寄信設定 (忘記密碼用)
    "smtp_host": "smtp.gmail.com",
    "smtp_port": "465",
    "smtp_use_ssl": "1",
    "smtp_user": "",
    "smtp_pass": "",
    "smtp_from": "",
    "ntfy_enabled": "0",
    "ntfy_url": "",
    "peak_shave_enabled": "0",
    "peak_shave_notify": "1",
    "peak_shave_start": "16:00",
    "peak_shave_end": "22:00",
    "peak_shave_min_soc": "50",
    "peak_shave_min_volt_12v": "12.0",
    "peak_shave_cmd_on": "",
    "peak_shave_cmd_off": "",
    # 電價與電池折舊分析參數（預設台電住商簡易型二段式時間電價）
    "tariff_summer_peak": "5.16",
    "tariff_summer_offpeak": "2.06",
    "tariff_nonsummer_peak": "4.93",
    "tariff_nonsummer_offpeak": "1.99",
    "batt_pack_cost_ntd": "24000",
    "batt_cycle_life": "450",
    # 智慧供電自動切換 ([02] UTI <-> SOL)：太陽能不足或重載時自動切市電保護電池
    "smart_supply_enabled": "1",
    "smart_min_soc": "60",
    "smart_min_pv_w": "300",
    "smart_max_disch_w": "250",
    "smart_hold_sec": "180",
    # 介面顯示語系 ("auto" 依作業系統/瀏覽器自動偵測，或指定 zh-TW / zh-CN / en / ja / ko)
    "ui_language": "auto",
    # 太陽能板有效總額定瓦數 (W)，預設 5×335W URE + 1×300W TSEC (2P3S 串接失配後約 1933W)
    "pv_array_rated_w": "1933",
    # RWB1 採集器區網 IP（選填，供連線診斷與紀錄用）
    "dtu_ip": "",
    # 系統總建置成本 (元，0 表示不計算回本進度)
    "system_install_cost_ntd": "0",
    # Home Assistant MQTT Auto-Discovery
    "ha_discovery_enabled": "0",
    "ha_discovery_prefix": "homeassistant",
    "ha_state_topic": "solar_hijack/state",
    # 太陽能餘電自動分流 (PV Surplus Diversion via local MQTT)
    "surplus_enabled": "0",
    "surplus_min_soc": "92",
    "surplus_on_w": "400",
    "surplus_off_w": "100",
    "surplus_hold_sec": "180",
    "surplus_mqtt_topic": "cmnd/solar_surplus/POWER",
    "surplus_payload_on": "ON",
    "surplus_payload_off": "OFF",
    # 氣象站與開放氣象 API 整合（auto / mqtt / misol / misol_hp1000 / davis / open_meteo）
    "weather_station_type": "auto",
    "weather_station_ip": "",
    "weather_push_port": "8081",
    "weather_mqtt_topic": "weather/loop",
    "weather_lat": "24.15",
    "weather_lon": "120.67",
}

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL;")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS telemetry (
            ts INTEGER PRIMARY KEY,
            grid_voltage REAL,
            grid_freq REAL,
            output_voltage REAL,
            output_freq REAL,
            battery_voltage REAL,
            battery_soc INTEGER,
            usable_kwh REAL,
            inv_charge_current INTEGER,
            ctrl_charge_current INTEGER,
            load_percent INTEGER,
            inv_temp INTEGER,
            ctrl_temp INTEGER,
            pv_voltage INTEGER,
            pv_current REAL,
            pv_power REAL,
            charge_mode_code INTEGER
        )
    """)
    t_cols = [r[1] for r in cur.execute("PRAGMA table_info(telemetry)").fetchall()]
    for col_name, col_def in [
        ("usable_kwh", "REAL DEFAULT 0.0"),
        ("est_output_w", "REAL DEFAULT 0.0"),
        ("mppt_eff", "REAL DEFAULT 0.0"),
        ("est_rem_hours", "REAL DEFAULT 0.0"),
    ]:
        if col_name not in t_cols:
            cur.execute(f"ALTER TABLE telemetry ADD COLUMN {col_name} {col_def}")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS action_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            source TEXT NOT NULL,
            message TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS daily_summary (
            date TEXT PRIMARY KEY,
            pv_kwh REAL NOT NULL DEFAULT 0,
            saved_ntd REAL NOT NULL DEFAULT 0,
            co2_kg REAL NOT NULL DEFAULT 0,
            peak_pv_w REAL NOT NULL DEFAULT 0,
            avg_soc REAL NOT NULL DEFAULT 0,
            sample_count INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS param_presets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            params_json TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            actor TEXT NOT NULL,
            category TEXT NOT NULL,
            detail TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ok'
        )
    """)
    # 建立預設管理者帳號（首次空資料庫自動產生隨機高強度密碼，避免硬編碼弱密碼）
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        init_pw = (os.environ.get("SOLAR_INIT_ADMIN_PASS") or "").strip() or secrets.token_urlsafe(12)
        cur.execute(
            "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
            ("admin", generate_password_hash(init_pw), "admin@example.com")
        )
        print(f"[INIT] Created initial admin account (username: admin, temp password: {init_pw}) — please change immediately after login!", flush=True)
    for k, v in DEFAULT_SETTINGS.items():
        cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
    cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", ("app_alert_token", secrets.token_hex(16)))
    conn.commit()
    conn.close()

def get_all_settings():
    conn = get_db()
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    conn.close()
    res = dict(DEFAULT_SETTINGS)
    for r in rows:
        res[r["key"]] = r["value"]
    return res

def save_settings(updates):
    conn = get_db()
    for k, v in updates.items():
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (k, str(v))
        )
    conn.commit()
    conn.close()

def add_audit_log(actor, category, detail, status="ok"):
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO audit_logs (ts, actor, category, detail, status) VALUES (?, ?, ?, ?, ?)",
            (int(time.time()), str(actor)[:64], str(category)[:32], str(detail)[:500], str(status)[:16])
        )
        conn.execute("DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 2000)")
        conn.commit()
        conn.close()
    except Exception:
        pass


def add_log(source, message):
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO action_logs (ts, source, message) VALUES (?, ?, ?)",
            (int(time.time()), source, message)
        )
        conn.execute("DELETE FROM action_logs WHERE id NOT IN (SELECT id FROM action_logs ORDER BY id DESC LIMIT 100)")
        conn.commit()
        conn.close()
    except Exception:
        pass
    # 同步寫入審計日誌（依來源自動分類）
    cat = "system"
    if source in ("智慧供電", "削峰填谷", "自動排程"):
        cat = "mode"
    elif source == "餘電分流":
        cat = "surplus"
    elif source == "逆變器":
        cat = "inverter"
    elif "參數" in str(message):
        cat = "params"
    add_audit_log(source, cat, message)


# ================= CSB HRL12390W (48V 100Ah) 容量推算（庫侖積分＋靜置電壓校準） =================
BATT_NOMINAL_V = 48.0
BATT_AH = 100.0
BATT_TOTAL_KWH = (BATT_NOMINAL_V * BATT_AH) / 1000.0  # 4.8 kWh
BATT_TOTAL_WH = BATT_TOTAL_KWH * 1000.0  # 4800 Wh
BATT_SAFE_DOD = 0.50  # 每日削峰填谷建議最大放電深度 50% (2.4 kWh)
BATT_SAFE_KWH = BATT_TOTAL_KWH * BATT_SAFE_DOD
MAX_GRID_CHG_DC_A = 60.0  # GPLX6.3K 100% 市電充電對應直流基準電流 (20% ≈ 12A)

# 48V 鉛酸電壓 -> 靜置基準 SOC (%) 錨點
HRL48_CURVE = [
    (46.0, 0.0),
    (47.6, 30.0),
    (48.4, 50.0),
    (49.2, 65.0),
    (50.0, 80.0),
    (51.2, 100.0),
]

_soc_lock = threading.Lock()
_soc_state = {
    "soc_pct": None,
    "last_ts": 0,
    "rest_since_ts": 0,
    "last_save_ts": 0,
    "low_v_hits": 0,
}

def _volt_to_ocv_soc(batt_v: float) -> float:
    if batt_v <= 10.0:
        return 0.0
    if batt_v <= HRL48_CURVE[0][0]:
        return HRL48_CURVE[0][1]
    if batt_v >= HRL48_CURVE[-1][0]:
        return HRL48_CURVE[-1][1]
    for (v0, s0), (v1, s1) in zip(HRL48_CURVE[:-1], HRL48_CURVE[1:]):
        if v0 <= batt_v <= v1:
            return s0 + ((batt_v - v0) / (v1 - v0)) * (s1 - s0)
    return 0.0

def _load_persisted_soc():
    try:
        conn = get_db()
        rows = dict(conn.execute(
            "SELECT key, value FROM settings WHERE key IN ('soc_est_pct', 'soc_est_ts')"
        ).fetchall())
        conn.close()
        if "soc_est_pct" in rows:
            return float(rows["soc_est_pct"]), int(float(rows.get("soc_est_ts", "0")))
    except Exception:
        pass
    return None, 0

def _persist_soc(soc_pct: float, ts: int):
    try:
        conn = get_db()
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('soc_est_pct', ?)", (f"{soc_pct:.2f}",))
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('soc_est_ts', ?)", (str(int(ts)),))
        conn.commit()
        conn.close()
    except Exception:
        pass

def calc_hrl12390w_metrics(batt_v: float, is_charging: bool):
    if batt_v <= 10.0:
        return 0, 0.0
    eff_v = (batt_v - 1.4) if is_charging else batt_v
    soc_int = int(round(max(0.0, min(100.0, _volt_to_ocv_soc(eff_v)))))
    usable_kwh = round(BATT_SAFE_KWH * (soc_int / 100.0), 2)
    return soc_int, usable_kwh

def update_coulomb_soc(
    now_ts: int,
    batt_v: float,
    is_bypass: bool,
    charge_mode_code: int,
    inv_chg_a: int,
    ctrl_chg_a: int,
    pv_power: float,
    est_output_w: float,
    grid_chg_pct: int = 20,
    grid_chg_dc_w: float = 0.0,
    persist: bool = True,
):
    """以安時/能量積分計算電池容量，避免充電時電壓驟升直接跳 100% 或重載瞬間壓降誤砍 0%；靜置／浮充時自動平滑校準。"""
    if batt_v <= 10.0:
        return 0, 0.0

    with _soc_lock:
        if _soc_state["soc_pct"] is None:
            saved_soc, saved_ts = _load_persisted_soc()
            if saved_soc is not None and 0.0 <= saved_soc <= 100.0:
                _soc_state["soc_pct"] = saved_soc
                _soc_state["last_ts"] = saved_ts if saved_ts > 0 else now_ts
            else:
                init_is_chg = (ctrl_chg_a > 0) or (is_bypass and charge_mode_code in (1, 2) and inv_chg_a > 0)
                _soc_state["soc_pct"] = _volt_to_ocv_soc((batt_v - 1.4) if init_is_chg else batt_v)
                _soc_state["last_ts"] = now_ts

        cur_soc = float(_soc_state["soc_pct"])
        dt = max(0, min(300, now_ts - int(_soc_state["last_ts"] or now_ts)))

        is_grid_chg = is_bypass and charge_mode_code in (1, 2) and inv_chg_a > 0
        is_pv_chg = ctrl_chg_a > 0

        if is_bypass:
            _soc_state["low_v_hits"] = 0
            if is_grid_chg or is_pv_chg:
                if is_grid_chg or ctrl_chg_a > 2:
                    _soc_state["rest_since_ts"] = 0
                if dt > 0:
                    # 優先採用外層已校準之市電充電直流功率（統一充電模型）
                    if is_grid_chg and grid_chg_dc_w > 0.0:
                        grid_in_w = grid_chg_dc_w * 0.90
                    elif is_grid_chg:
                        taper = 1.0 if cur_soc <= 85.0 else max(0.25, 1.0 - (cur_soc - 85.0) / 20.0)
                        grid_dc_a = (MAX_GRID_CHG_DC_A * max(5, min(100, grid_chg_pct)) / 100.0) * taper
                        grid_in_w = batt_v * grid_dc_a * 0.85
                    else:
                        grid_in_w = 0.0
                    dc_in_w = grid_in_w + (pv_power * 0.88 if is_pv_chg else 0.0)
                    delta_soc = (dc_in_w * (dt / 3600.0) / BATT_TOTAL_WH) * 100.0
                    cur_soc = min(100.0, cur_soc + delta_soc)
                    # 防止電池已進入吸收／浮充 (>=53.5V) 時 SOC 仍長期卡在低電量
                    if batt_v >= 53.5 and cur_soc < 90.0:
                        alpha = min(0.10, (dt / 60.0) * 0.04)
                        cur_soc = cur_soc + (92.0 - cur_soc) * alpha
                # 微量太陽能浮充 (<=2A) 且卸載電壓明顯高於 OCV 估計值時，允許緩慢回正避免卡死 0%
                if (not is_grid_chg) and ctrl_chg_a <= 2:
                    if batt_v >= 50.5:
                        ocv_soc = _volt_to_ocv_soc(batt_v)
                        if cur_soc < ocv_soc - 15.0:
                            if _soc_state["rest_since_ts"] == 0:
                                _soc_state["rest_since_ts"] = now_ts
                            elif (now_ts - _soc_state["rest_since_ts"]) >= 180 and dt > 0:
                                alpha = min(0.08, (dt / 60.0) * 0.03)
                                cur_soc = cur_soc + (ocv_soc - cur_soc) * alpha
                        else:
                            _soc_state["rest_since_ts"] = 0
                    else:
                        _soc_state["rest_since_ts"] = 0
            else:
                # 旁路靜置未充電：靜置超過 5 分鐘後，緩慢以開路電壓校準消除累積誤差
                if _soc_state["rest_since_ts"] == 0:
                    _soc_state["rest_since_ts"] = now_ts
                elif (now_ts - _soc_state["rest_since_ts"]) >= 300 and dt > 0:
                    ocv_soc = _volt_to_ocv_soc(batt_v)
                    alpha = min(0.15, (dt / 60.0) * 0.05)
                    cur_soc = cur_soc + (ocv_soc - cur_soc) * alpha
        else:
            # 逆變供電模式：依 PV 功率與估算輸出負載計算淨充放電功率
            _soc_state["rest_since_ts"] = 0
            if dt > 0:
                if pv_power >= est_output_w:
                    net_w = (pv_power - est_output_w) * 0.88
                else:
                    # 放電計入逆變轉換效率約 90%
                    net_w = pv_power - (est_output_w / 0.90)
                delta_soc = (net_w * (dt / 3600.0) / BATT_TOTAL_WH) * 100.0
                cur_soc = max(0.0, min(100.0, cur_soc + delta_soc))
            # IR 壓降補償＋連續 3 筆去抖動低壓下修：避免單一重載啟動突波將 SOC 瞬間砍成 0%
            disch_a = max(0.0, (est_output_w / 0.90 - pv_power) / max(40.0, batt_v))
            comp_v = batt_v + min(2.8, disch_a * 0.08)
            if comp_v <= 47.0 or batt_v <= 44.0:
                _soc_state["low_v_hits"] = int(_soc_state.get("low_v_hits", 0)) + 1
            else:
                _soc_state["low_v_hits"] = 0
            if _soc_state["low_v_hits"] >= 3:
                ocv_cap = _volt_to_ocv_soc(comp_v)
                if cur_soc > ocv_cap:
                    cur_soc = cur_soc + (ocv_cap - cur_soc) * 0.35

        cur_soc = max(0.0, min(100.0, cur_soc))
        _soc_state["soc_pct"] = cur_soc
        _soc_state["last_ts"] = now_ts

        if persist and (now_ts - _soc_state["last_save_ts"] >= 60 or _soc_state["last_save_ts"] == 0):
            _soc_state["last_save_ts"] = now_ts
            _persist_soc(cur_soc, now_ts)

        soc_int = int(round(cur_soc))
        usable_kwh = round(BATT_SAFE_KWH * (soc_int / 100.0), 2)
        return soc_int, usable_kwh


INVERTER_RATED_W = 6500.0
_pv_peak_cache = {"val": 1500.0, "ts": 0.0}
_pv_rated_cache = {"val": 1933.0, "ts": 0.0}


def _estimate_mppt_potential_and_eff(pv_v: float, pv_w: float, batt_v: float, soc: float, is_bypass: bool, rated_w: float, p_peak: float, now_dt=None, solar_rad_wm2=None, air_temp_c=None):
    """依氣象站／Open-Meteo 太陽輻射 (W/m²) 或 2P3S 陣列 Vmp/Voc 模型推估當下全力可發電 Wh 及真實 MPPT 效率 (%)。"""
    import math
    if now_dt is None:
        now_dt = datetime.datetime.now()
    rated_w = max(100.0, min(50000.0, float(rated_w or 1933.0)))
    p_clear_peak = max(rated_w * 0.83, float(p_peak or 1500.0))

    hour_f = now_dt.hour + now_dt.minute / 60.0
    if pv_v < 45.0 or hour_f < 5.5 or hour_f > 18.0:
        est_wh = round(pv_w)
    elif solar_rad_wm2 is not None and float(solar_rad_wm2) >= 0.0:
        g_rad = float(solar_rad_wm2)
        if g_rad <= 5.0:
            est_wh = round(pv_w)
        else:
            t_air = float(air_temp_c) if air_temp_c is not None else 25.0
            t_cell = t_air + 0.028 * g_rad
            k_temp = max(0.78, min(1.06, 1.0 - 0.0038 * (t_cell - 25.0)))
            k_loss = 0.92
            rad_est_w = rated_w * (g_rad / 1000.0) * k_temp * k_loss
            est_wh = round(max((pv_w / 0.95) if pv_w > 5.0 else 0.0, rad_est_w))
    else:
        day_pos = max(0.0, min(1.0, (hour_f - 6.0) / 11.0))
        alt_factor = math.sin(math.pi * day_pos) ** 1.15 if 0.0 < day_pos < 1.0 else 0.0
        clear_now_w = p_clear_peak * alt_factor

        # 區分「MPPT 限發 (Voc >= 97V 或旁路/滿電)」與「MPPT 全速追點 (Vmp ~82-96V)」
        is_curtailed = is_bypass or pv_v >= 97.0 or (soc >= 93.0 and pv_w < clear_now_w * 0.75) or (batt_v >= 54.4 and pv_w < clear_now_w * 0.75)
        if is_curtailed:
            if pv_v >= 106.0:
                irr = min(1.0, 0.90 + 0.10 * ((pv_v - 106.0) / 8.0))
            elif pv_v >= 97.0:
                irr = 0.72 + 0.18 * ((pv_v - 97.0) / 9.0)
            elif pv_v >= 75.0:
                irr = 0.35 + 0.37 * ((pv_v - 75.0) / 22.0)
            else:
                irr = 0.05 + 0.30 * ((pv_v - 45.0) / 30.0)
            est_wh = round(max(pv_w, clear_now_w * irr))
        else:
            # MPPT 已將電壓拉至 Vmp 全力抽電，補回約 5% 硬體降壓損耗
            est_wh = round(pv_w / 0.95)

    # 計算真實 MPPT 充電效率：結合降壓硬體上限 (88%~95.5%) 與實際日照利用率 (pv_w / est_wh)
    if pv_w <= 5.0 or pv_v < 45.0:
        mppt_eff = 0.0
    else:
        # 硬體降壓轉換效率模型：輕載 (<250W) 與高降壓比 (PV > 95V) 略降，上限不超過 95.8%
        load_pen = max(0.0, (250.0 - pv_w) / 250.0) * 6.5
        volt_pen = max(0.0, pv_v - 92.0) * 0.08
        hw_eff_cap = max(86.0, min(95.8, 95.8 - load_pen - volt_pen))
        util_eff = (pv_w / est_wh) * 100.0 if est_wh > 5.0 else hw_eff_cap
        mppt_eff = round(min(hw_eff_cap, max(0.0, util_eff)), 1)

    return int(est_wh), mppt_eff


def calc_power_and_efficiency(batt_v: float, inv_chg_a: int, ctrl_chg_a: int, load_pct: int, pv_v: int, pv_a: float, usable_kwh: float, soc: float = 80.0, is_bypass: bool = False):
    est_output_w = round(INVERTER_RATED_W * max(0, load_pct) / 100.0, 1)
    pv_w = round(batt_v * max(0, ctrl_chg_a), 1)
    _, mppt_eff = _estimate_mppt_potential_and_eff(
        pv_v=float(pv_v),
        pv_w=pv_w,
        batt_v=batt_v,
        soc=soc,
        is_bypass=is_bypass,
        rated_w=_pv_rated_cache["val"],
        p_peak=_pv_peak_cache["val"],
    )

    if est_output_w > 1.0 and usable_kwh > 0:
        est_rem_hours = round(usable_kwh / (est_output_w / 1000.0), 1)
    else:
        est_rem_hours = 0.0

    return est_output_w, mppt_eff, est_rem_hours

# ================= VPHBQ 封包解析與 MQTT 引擎 =================
def rand_str(n=9):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))

def parse_vphbq(co_b64):
    raw = base64.b64decode(co_b64)
    if len(raw) < 54 or not raw.startswith(b"VPHBQ"):
        return None

    grid_v, grid_hz, out_v, out_hz, batt_v = struct.unpack_from("<HHHHH", raw, 17)
    pv_v = struct.unpack_from("<H", raw, 39)[0]

    grid_voltage = round(grid_v / 10.0, 1)
    output_voltage = round(out_v / 10.0, 1)
    batt_voltage = round(batt_v / 10.0, 1)
    inv_chg_a = raw[28]
    raw_load_pct = raw[29]
    ctrl_chg_a = raw[41]
    charge_mode_code = raw[53]
    pv_power = round(batt_voltage * ctrl_chg_a, 1)
    pv_current = round(pv_power / pv_v, 2) if pv_v > 5 else 0.0
    is_bypass = (raw_load_pct == 0 and grid_voltage > 80 and output_voltage > 80)
    base_out_w = round(INVERTER_RATED_W * max(0, raw_load_pct) / 100.0, 1)
    grid_chg_pct = raw[54] if (len(raw) > 54 and 5 <= raw[54] <= 100) else 20
    now_ts = int(time.time())

    # 先同步逆變器參數，並先完成旁路負載／市電充電電流分離與高負載校正，再進行 SOC 庫侖積分
    sync_inverter_params_from_raw(co_b64)

    est_output_w = base_out_w
    load_percent = raw_load_pct
    if (
        raw_load_pct == 0
        and pv_power <= 5
        and grid_voltage > 80
        and output_voltage > 80
        and inv_chg_a > 0
    ):
        BYPASS_CURRENT_OFFSET = 2.2
        est_output_w = round((inv_chg_a + BYPASS_CURRENT_OFFSET) * output_voltage, 1)

    grid_chg_dc_a = 0.0
    grid_chg_dc_w = 0.0
    est_bypass_load_a = 0.0
    est_grid_input_a = 0.0

    if is_bypass and grid_voltage > 80 and output_voltage > 80:
        is_grid_chg_active = (charge_mode_code in (1, 2)) and (batt_voltage >= 52.5) and (inv_chg_a >= 4.0)
        if is_grid_chg_active:
            # 依實測校準（[04 ACP] 10% ≈ 25.5A DC、20% ≈ 40.6A DC）分離市電充電直流電流與旁路負載電流
            try:
                acp_pct = float(get_inverter_params().get("grid_charge_current_pct", "10") or 10.0)
            except Exception:
                acp_pct = 10.0
            cap_dc_a = max(10.0, min(80.0, 10.4 + 1.51 * acp_pct))
            if inv_chg_a >= 10.0:
                grid_chg_dc_a = round(min(cap_dc_a, max(0.0, inv_chg_a - 6.0)), 1)
            else:
                grid_chg_dc_a = round(max(1.0, inv_chg_a * 0.40), 1)
            grid_chg_dc_w = round(grid_chg_dc_a * batt_voltage, 1)
            est_bypass_load_a = round(max(0.0, (inv_chg_a - grid_chg_dc_a) + 2.2), 1)
            est_output_w = round(est_bypass_load_a * output_voltage, 1)
            charger_ac_a = grid_chg_dc_w / (max(180.0, grid_voltage * 2.0) * 0.85)
            est_grid_input_a = round(est_bypass_load_a + charger_ac_a, 1)
        else:
            est_bypass_load_a = round(inv_chg_a + 2.2, 1) if inv_chg_a > 0 else 0.0
            est_grid_input_a = est_bypass_load_a
            if est_output_w <= 1.0 and raw_load_pct == 0:
                est_output_w = round((inv_chg_a + 2.2) * output_voltage, 1)

    # 非旁路逆變模式下，GPLX6.3K 的 raw[29] 負載百分比對 220V/高瓦數負載（如電熱水器）常低報：
    # 依能量守恆以 PV 實發功率 (×0.92 逆變效率) 與壓降補貼修正估算輸出功率，還原真實峰值。
    if not is_bypass:
        if pv_power > est_output_w and (batt_voltage >= 55.0 or (batt_voltage > 40.0 and batt_voltage <= 52.8)):
            sag_assist = min(600.0, max(0.0, (52.8 - batt_voltage) * 180.0)) if (batt_voltage <= 52.5 and pv_power >= 700.0) else 0.0
            adj_w = round(pv_power * 0.92 + sag_assist, 1)
            if adj_w > est_output_w:
                est_output_w = adj_w
                load_percent = min(100, int(round((adj_w / INVERTER_RATED_W) * 100.0)))

    # 旁路模式下由估算輸出功率反推負載百分比（以額定 6500W 計算）
    if load_percent == 0 and est_output_w > 1.0:
        load_percent = min(100, int(round((est_output_w / INVERTER_RATED_W) * 100.0)))

    # 以校正後的負載功率與實測市電充電直流功率進行庫侖積分
    est_soc, usable_kwh = update_coulomb_soc(
        now_ts=now_ts,
        batt_v=batt_voltage,
        is_bypass=is_bypass,
        charge_mode_code=charge_mode_code,
        inv_chg_a=inv_chg_a,
        ctrl_chg_a=ctrl_chg_a,
        pv_power=pv_power,
        est_output_w=est_output_w,
        grid_chg_pct=grid_chg_pct,
        grid_chg_dc_w=grid_chg_dc_w,
    )
    _, mppt_eff, _ = calc_power_and_efficiency(
        batt_voltage, inv_chg_a, ctrl_chg_a, raw_load_pct, pv_v, pv_current, usable_kwh, soc=est_soc, is_bypass=is_bypass
    )
    est_rem_hours = round(usable_kwh / (est_output_w / 1000.0), 1) if (est_output_w > 1.0 and usable_kwh > 0) else 0.0

    charge_map = {1: "只用市電", 2: "混合充電", 3: "只用太陽能"}
    work_mode_code = raw[52] if len(raw) > 52 else 0
    work_map = {1: "市電優先 (UTI)", 2: "太陽能優先 (SOL)", 3: "電池優先 (SBU)"}
    return {
        "timestamp": now_ts,
        "time_str": datetime.datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S"),
        "inv_fw": f"{raw[14]}.{raw[15]:02d}",
        "grid_voltage": grid_voltage,
        "grid_freq": round(grid_hz / 10.0, 1),
        "output_voltage": output_voltage,
        "output_freq": round(out_hz / 10.0, 1),
        "battery_voltage": batt_voltage,
        "battery_soc": est_soc,
        "usable_kwh": usable_kwh,
        "est_output_w": est_output_w,
        "mppt_eff": mppt_eff,
        "est_rem_hours": est_rem_hours,
        "inv_charge_current": inv_chg_a,
        "ctrl_charge_current": ctrl_chg_a,
        "grid_chg_dc_a": grid_chg_dc_a,
        "grid_chg_dc_w": grid_chg_dc_w,
        "est_bypass_load_a": est_bypass_load_a,
        "est_grid_input_a": est_grid_input_a,
        "load_percent": load_percent,
        "raw_load_percent": raw_load_pct,
        "is_bypass": is_bypass,
        "inv_temp": raw[30],
        "ctrl_temp": raw[42],
        "pv_voltage": pv_v,
        "pv_current": pv_current,
        "pv_power": pv_power,
        "inv_status_code": raw[31],
        "ctrl_status_code": raw[43],
        "run_mode_code": raw[35],
        "work_mode_code": work_mode_code,
        "work_mode": work_map.get(work_mode_code, f"模式({work_mode_code})"),
        "charge_mode_code": charge_mode_code,
        "charge_mode": charge_map.get(charge_mode_code, f"模式({charge_mode_code})")
    }

def store_telemetry(d):
    try:
        conn = get_db()
        row_map = {
            "ts": d["timestamp"],
            "grid_voltage": d["grid_voltage"],
            "grid_freq": d["grid_freq"],
            "output_voltage": d["output_voltage"],
            "output_freq": d["output_freq"],
            "battery_voltage": d["battery_voltage"],
            "battery_soc": d["battery_soc"],
            "usable_kwh": d.get("usable_kwh", 0.0),
            "est_output_w": d.get("est_output_w", round(INVERTER_RATED_W * max(0, d.get("load_percent", 0)) / 100.0, 1)),
            "mppt_eff": d.get("mppt_eff", 0.0),
            "est_rem_hours": d.get("est_rem_hours", 0.0),
            "inv_charge_current": d["inv_charge_current"],
            "ctrl_charge_current": d["ctrl_charge_current"],
            "load_percent": d["load_percent"],
            "inv_temp": d["inv_temp"],
            "ctrl_temp": d["ctrl_temp"],
            "pv_voltage": d["pv_voltage"],
            "pv_current": d["pv_current"],
            "pv_power": d["pv_power"],
            "charge_mode_code": d["charge_mode_code"],
        }
        col_names = list(row_map.keys())
        placeholders = ", ".join(["?"] * len(col_names))
        conn.execute(
            f"INSERT OR REPLACE INTO telemetry ({', '.join(col_names)}) VALUES ({placeholders})",
            [row_map[c] for c in col_names]
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print("SQLite write error:", e)

_rpc_lock = threading.Lock()
_rpc_ack_event = threading.Event()
_rpc_ack_status = None
_rpc_batch_active = False
_pending_param_writes = {}
_pending_param_lock = threading.Lock()


def send_rpc_command(ci_b64, source="系統", desc="", wait_ack=False, max_retries=3, ack_timeout=3.5):
    global last_cmd_sent_ts, _rpc_ack_status
    if mqtt_client is None:
        return False
    attempts = max(1, int(max_retries)) if wait_ack else 1
    topic = f"dtu/{DTU_ID}/sub/service/dev_rpc"
    with _rpc_lock:
        for attempt in range(1, attempts + 1):
            # 確保相鄰兩筆 RS232/MQTT 指令至少間隔 1.2 秒，避免封包碰撞
            gap = time.time() - last_cmd_sent_ts
            if gap < 1.2:
                time.sleep(1.2 - gap)
            if wait_ack:
                _rpc_ack_status = None
                _rpc_ack_event.clear()
            req = {
                "c": 5, "t": rand_str(8), "s": rand_str(9), "i": 503,
                "b": {"ci": ci_b64, "no": 0, "rs": 0}
            }
            payload = b"\x00" + json.dumps(req, separators=(",", ":")).encode("utf-8")
            mqtt_client.publish(topic, payload, qos=1)
            last_cmd_sent_ts = time.time()
            if attempt == 1 and desc:
                add_log(source, f"下發指令：{desc}")
            elif attempt > 1 and desc:
                add_log(source, f"重試第 {attempt} 次：{desc}")

            if not wait_ack:
                return True

            if _rpc_ack_event.wait(timeout=ack_timeout):
                if _rpc_ack_status == "ACK":
                    return True
                # 收到 NAK，稍等後重試
                time.sleep(0.8)
            else:
                # 逾時未收到 MAPAACK（可能恰逢 RWB1 半雙工 RS232 忙線），自動重試
                time.sleep(0.5)
        if desc:
            add_log(source, f"指令寫入失敗（重試 {attempts} 次未獲逆變器 ACK）：{desc}")
        return False


def request_immediate_poll():
    global last_cmd_sent_ts
    if mqtt_client is None:
        return False
    if not _rpc_lock.acquire(timeout=5.0):
        return False
    try:
        gap = time.time() - last_cmd_sent_ts
        if gap < 0.8:
            time.sleep(0.8 - gap)
        topic = f"dtu/{DTU_ID}/sub/service/dev_rpc"
        req = {"c": 5, "t": rand_str(8), "s": rand_str(9), "i": 501, "b": {}}
        payload = b"\x00" + json.dumps(req, separators=(",", ":")).encode("utf-8")
        mqtt_client.publish(topic, payload, qos=0)
        last_cmd_sent_ts = time.time()
        return True
    finally:
        _rpc_lock.release()

_active_weather_mqtt_topic = "weather/loop"

def _refresh_weather_mqtt_subscription(new_topic=None):
    global _active_weather_mqtt_topic
    if new_topic is None:
        new_topic = (get_all_settings().get("weather_mqtt_topic") or "weather/loop").strip()
    if not _is_safe_mqtt_topic(new_topic):
        new_topic = "weather/loop"
    old_topic = _active_weather_mqtt_topic
    _active_weather_mqtt_topic = new_topic
    if mqtt_client is not None:
        try:
            if old_topic and old_topic != new_topic:
                mqtt_client.unsubscribe(old_topic)
            mqtt_client.subscribe(new_topic)
        except Exception:
            pass

def on_mqtt_connect(client, userdata, flags, reason_code, properties):
    print(f"[MQTT] Connected: {reason_code}")
    client.subscribe(f"dtu/{DTU_ID}/pub/#")
    _refresh_weather_mqtt_subscription()

def on_mqtt_message(client, userdata, msg):
    try:
        raw_str = msg.payload[1:].decode("utf-8", errors="ignore") if msg.payload.startswith(b"\x00") else msg.payload.decode("utf-8", errors="ignore")
        data = json.loads(raw_str)
    except Exception:
        return
    if msg.topic == _active_weather_mqtt_topic and isinstance(data, dict):
        try:
            _ingest_weewx_mqtt(data)
        except Exception:
            pass
        return

    # 1. 自動回覆 ACK 保持 RWB1 在線
    if "/pub/event/" in msg.topic and "c" in data and "t" in data and "i" in data:
        reply_topic = msg.topic.replace("/pub/", "/sub/") + "_reply"
        resp = {
            "c": data["c"],
            "t": data["t"],
            "s": rand_str(9),
            "i": data["i"] + 1,
            "e": 0
        }
        client.publish(reply_topic, b"\x00" + json.dumps(resp, separators=(",", ":")).encode("utf-8"))

    # 2. 處理 RPC 回覆
    if "/pub/service/dev_rpc_reply" in msg.topic:
        co = data.get("b", {}).get("co", "")
        if co:
            try:
                dec = base64.b64decode(co)
                if b"MAPAACK" in dec:
                    global _rpc_ack_status
                    _rpc_ack_status = "ACK"
                    _rpc_ack_event.set()
                    with state_lock:
                        latest_data["last_rpc_reply"] = "MAPAACK (寫入成功)"
                        latest_data["last_rpc_time"] = datetime.datetime.now().strftime("%H:%M:%S")
                    add_log("逆變器", "回覆 MAPAACK（模式切換成功）")
                    # 批次參數寫入時由 API 結束後統一輪詢，避免中途插隊碰撞
                    if not _rpc_batch_active:
                        threading.Timer(1.5, request_immediate_poll).start()
                elif b"NAK" in dec or b"ERR" in dec:
                    _rpc_ack_status = "NAK"
                    _rpc_ack_event.set()
                    add_log("逆變器", f"回覆寫入拒絕 ({dec!r})")
            except Exception:
                pass

    # 3. 解析 VPHBQ 遙測數據
    b = data.get("b", {})
    co_list = []
    if isinstance(b, dict):
        if "co" in b and isinstance(b["co"], str):
            co_list.append(b["co"])
        if "ct" in b and isinstance(b["ct"], list):
            for item in b["ct"]:
                if isinstance(item, dict) and isinstance(item.get("co"), str):
                    co_list.append(item["co"])

    for co in co_list:
        if co.startswith("VlBI"):
            parsed = parse_vphbq(co)
            if parsed:
                with state_lock:
                    latest_data.update(parsed)
                store_telemetry(parsed)
                try:
                    publish_ha_state(parsed)
                except Exception:
                    pass

def start_mqtt():
    global mqtt_client
    mqtt_client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    mqtt_client.on_connect = on_mqtt_connect
    mqtt_client.on_message = on_mqtt_message
    mqtt_client.reconnect_delay_set(min_delay=1, max_delay=30)
    mqtt_client.connect_async(MQTT_HOST, MQTT_PORT, 60)
    mqtt_client.loop_start()

# ================= 兩段式時間電價排程器與資料清理 =================
def parse_hhmm(s):
    parts = s.strip().split(":")
    return int(parts[0]) * 60 + int(parts[1])

def is_in_windows(now_min, windows_str):
    for seg in windows_str.split(","):
        seg = seg.strip()
        if "-" not in seg:
            continue
        try:
            start_s, end_s = seg.split("-", 1)
            st = parse_hhmm(start_s)
            ed = parse_hhmm(end_s)
            if st == ed:
                continue
            if st < ed:
                if st <= now_min < ed:
                    return True
            else:  # 跨午夜，例如 22:30-07:30
                if now_min >= st or now_min < ed:
                    return True
        except Exception:
            continue
    return False

def evaluate_schedule(cfg, now_dt=None):
    if now_dt is None:
        now_dt = datetime.datetime.now()
    now_ts = int(now_dt.timestamp())

    # 檢查一鍵充電覆寫
    one_click_until = int(float(cfg.get("one_click_until", "0")))
    if one_click_until == -1 or one_click_until > now_ts:
        rem = "手動持續中" if one_click_until == -1 else f"剩餘 {max(1, (one_click_until - now_ts)//60)} 分鐘"
        return 1, f"一鍵充電覆寫 ({rem})"

    if cfg.get("schedule_enabled") != "1":
        return None, "自動排程未啟用"

    # 判斷是否為假日
    is_weekend = now_dt.weekday() >= 5  # 5=週六, 6=週日
    is_holiday = (cfg.get("manual_holiday_mode") == "1") or (
        cfg.get("weekend_is_holiday") == "1" and is_weekend
    )

    now_min = now_dt.hour * 60 + now_dt.minute
    if is_holiday:
        if cfg.get("holiday_all_day_charge") == "1":
            return 1, "假日模式（全天離峰市電充電）"
        if is_in_windows(now_min, cfg.get("holiday_windows", "")):
            return 1, "假日模式（指定充電時段）"
        return 3, "假日模式（非充電時段，僅太陽能）"

    # 平日：依台灣電價分夏月 (6/1~9/30) 與非夏月
    is_summer = 6 <= now_dt.month <= 9
    season_name = "夏月" if is_summer else "非夏月"
    win_str = cfg.get("summer_windows", "") if is_summer else cfg.get("nonsummer_windows", "")
    if is_in_windows(now_min, win_str):
        return 1, f"{season_name}平日離峰（市電充電）"
    return 3, f"{season_name}平日尖峰（僅太陽能）"

def scheduler_loop():
    last_prune = 0
    last_summary = 0
    while True:
        try:
            now_ts = time.time()
            # 每 10 分鐘更新長期日彙總表（避免清理 30 天明細後遺失歷史統計）
            if now_ts - last_summary > 600:
                try:
                    refresh_daily_summary(days=2)
                    last_summary = now_ts
                except Exception as e:
                    print("Daily summary error:", e)

            # 每小時清理超過 30 天的歷史資料（清理前先確保日彙總已寫入）
            if now_ts - last_prune > 3600:
                try:
                    refresh_daily_summary(days=31)
                except Exception as e:
                    print("Pre-prune summary error:", e)
                cutoff = int(now_ts - 30 * 86400)
                conn = get_db()
                conn.execute("DELETE FROM telemetry WHERE ts < ?", (cutoff,))
                conn.commit()
                conn.close()
                last_prune = now_ts

            cfg = get_all_settings()
            # 若一鍵充電已過期則自動歸零
            oc_until = int(float(cfg.get("one_click_until", "0")))
            if oc_until > 0 and oc_until <= int(now_ts):
                save_settings({"one_click_until": "0"})
                add_log("排程器", "一鍵充電時間結束，恢復原設定")
                cfg["one_click_until"] = "0"

            target_mode, reason = evaluate_schedule(cfg)
            if target_mode == 1 and cfg.get("smart_supply_enabled", "1") == "1":
                with state_lock:
                    _cur_soc = float(latest_data.get("battery_soc", 0) or 0)
                    _cur_pvv = float(latest_data.get("pv_voltage", 0) or 0)
                if _cur_soc >= 98.0 and _cur_pvv >= 60.0:
                    target_mode = 3
                    reason = "離峰電池已充飽，切回太陽能供電"
            if target_mode in (1, 3):
                with state_lock:
                    cur_mode = latest_data["charge_mode_code"]
                    last_seen = latest_data["timestamp"]
                # 設備在線、目前模式不符目標、且距離上次下發超過 60 秒才重送
                if last_seen > 0 and (now_ts - last_seen) < 300:
                    if cur_mode != target_mode and (now_ts - last_cmd_sent_ts) > 60:
                        cmd = CMD_GRID_ONLY if target_mode == 1 else CMD_SOLAR_ONLY
                        mode_txt = "只用市電 (01)" if target_mode == 1 else "只用太陽能 (03)"
                        send_rpc_command(cmd, source="自動排程", desc=f"切換為 {mode_txt}｜原因：{reason}")

            try:
                evaluate_peak_shave(cfg, tou_target_mode=target_mode, tou_reason=reason)
            except Exception as e:
                print("Peak shave error:", e)

            try:
                evaluate_smart_supply(cfg, tou_target_mode=target_mode)
            except Exception as e:
                print("Smart supply error:", e)

            try:
                check_and_push_alerts(cfg)
            except Exception as e:
                print("Alert push error:", e)

            try:
                evaluate_pv_surplus(cfg)
            except Exception as e:
                print("PV surplus error:", e)

            try:
                maybe_run_daily_backup()
            except Exception as e:
                print("Auto backup error:", e)

            try:
                update_weather(cfg, force=False)
            except Exception as e:
                print("Weather update error:", e)
        except Exception as e:
            print("Scheduler error:", e)
        time.sleep(20)



# ================= 手冊故障與告警代碼繁中對照表 =================
INVERTER_ERROR_CODES = {
    21:  ("ALA", "逆變器通訊連線異常告警"),
    33:  ("ALA", "太陽能輸入電壓過高告警"),
    52:  ("ALA", "太陽能溫度感測器異常告警"),
    53:  ("ALA", "太陽能控制器高溫告警"),
    61:  ("ALA", "太陽能電流偵測訊號異常告警"),
    231: ("ALA", "輸出異常告警"),
    232: ("ALA", "記憶體晶片連線異常告警"),
    233: ("ALA", "市電輸出異常告警"),
    234: ("ALA", "電池電壓過高告警"),
    235: ("ALA", "電池電壓過低告警"),
    236: ("ALA", "機器負載異常告警"),
    237: ("ALA", "逆變器過載告警"),
    238: ("ALA", "逆變器過溫告警"),
    239: ("ALA", "負載導致過溫告警"),
    241: ("ALA", "記憶體晶片讀寫錯誤告警"),
    242: ("ALA", "上位機軟體排程關機告警"),
    244: ("ALA", "BMS 其他故障告警"),
    245: ("ALA", "BMS 通訊異常告警"),
    246: ("ALA", "BMS 充電過流告警"),
    247: ("ALA", "BMS 放電過流告警"),
    248: ("ALA", "BMS 電池高溫告警"),
    249: ("ALA", "BMS 電池低溫告警"),
    36:  ("FAL", "太陽能控制器高溫故障"),
    102: ("FAL", "逆變器過載關機故障"),
    104: ("FAL", "輸出異常故障"),
    105: ("FAL", "負載異常故障"),
    106: ("FAL", "逆變器過溫故障"),
    123: ("FAL", "負載導致過溫故障"),
    134: ("FAL", "電池電壓過低故障"),
    135: ("FAL", "電池電壓過高故障"),
    151: ("FAL", "市電輸出異常故障"),
    152: ("FAL", "溫度感測器連線故障"),
    162: ("FAL", "上位機軟體排程關機故障"),
    169: ("FAL", "電流偵測訊號故障"),
}

def translate_error_code(err_code):
    try:
        c = int(err_code)
    except (TypeError, ValueError):
        return None
    if c <= 0:
        return None
    if c in INVERTER_ERROR_CODES:
        lvl, zh = INVERTER_ERROR_CODES[c]
        tag = "故障" if lvl == "FAL" else "告警"
        return {"level": lvl, "code": c, "msg": f"[{lvl} {c:03d}] {zh}（{tag}）"}
    return {"level": "ALA", "code": c, "msg": f"[CODE {c}] 未知逆變器異常代碼"}

# ================= 即時故障推播引擎 (ntfy) =================
last_alert_msgs = set()
alert_initialized = False

def send_ntfy_push(url, title_ascii, body_text, priority="high", tags="warning"):
    ok_url, reason = _validate_ntfy_url(url)
    if not ok_url:
        print(f"ntfy push blocked ({reason}): {url}")
        return False
    try:
        req = urllib.request.Request(
            url,
            data=body_text.encode("utf-8"),
            method="POST",
            headers={
                "Title": title_ascii,
                "Priority": priority,
                "Tags": tags,
                "Content-Type": "text/plain; charset=utf-8",
            },
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(req, timeout=10) as resp:
            return resp.status < 300
    except Exception as e:
        print("ntfy push error:", e)
        return False

def check_and_push_alerts(cfg):
    global last_alert_msgs, alert_initialized
    with state_lock:
        data = dict(latest_data)
    if data["timestamp"] == 0:
        return
    alerts = list(evaluate_alerts(data, cfg))
    for k in ("fault_code", "alarm_code", "error_code"):
        tr = translate_error_code(data.get(k))
        if tr:
            alerts.append(tr)
    cur_msgs = {a["msg"] for a in alerts}
    if not alert_initialized:
        last_alert_msgs = cur_msgs
        alert_initialized = True
        return
    new_msgs = cur_msgs - last_alert_msgs
    resolved_msgs = last_alert_msgs - cur_msgs
    last_alert_msgs = cur_msgs

    if cfg.get("ntfy_enabled") != "1":
        return
    url = str(cfg.get("ntfy_url", "")).strip()
    if not url:
        return

    if new_msgs:
        body = "【太陽能系統故障警報】\n" + "\n".join(sorted(new_msgs))
        is_fal = any("[FAL " in m for m in new_msgs)
        prio = "urgent" if is_fal else "high"
        title = "Solar Inverter FAULT" if is_fal else "Solar Inverter Alarm"
        if send_ntfy_push(url, title, body, priority=prio, tags="rotating_light,zap"):
            add_log("即時推播", "已發送故障警報通知至手機")
    elif resolved_msgs and not cur_msgs:
        body = "【太陽能系統恢復正常】\n先前所有故障告警均已解除。"
        if send_ntfy_push(url, "Solar System Normal", body, priority="default", tags="white_check_mark"):
            add_log("即時推播", "已發送系統恢復正常通知")


# ================= 削峰放電排程引擎 =================
CMD_MODE_UTI = "Q1NQQQpDU0lQQU0CAAED"  # [02] 01: 市電優先 (UTI)
CMD_MODE_SOL = "Q1NQQQpDU0lQQU0CAAIE"  # [02] 02: 太陽能優先 (SOL)
CMD_MODE_SBU = "Q1NQQQpDU0lQQU0CAAMF"  # [02] 03: 電池優先 (SBU)

last_peak_state = None
last_peak_work_mode = None
peak_protected_locked = False
peak_protected_reason = ""
standby_uti_locked = False
last_peak_cfg_sig = None
peak_shave_runtime = {"state": "disabled", "text": "未啟用"}

def _in_time_window(now_hm, start_hm, end_hm):
    if start_hm <= end_hm:
        return start_hm <= now_hm < end_hm
    return now_hm >= start_hm or now_hm < end_hm

def evaluate_peak_shave(cfg, tou_target_mode=None, tou_reason=""):
    global last_peak_state, last_peak_work_mode, last_work_mode_cmd_ts
    global peak_protected_locked, peak_protected_reason, standby_uti_locked, last_peak_cfg_sig
    global peak_shave_runtime

    if tou_target_mode is None:
        tou_target_mode, tou_reason = evaluate_schedule(cfg)

    with state_lock:
        data = dict(latest_data)
    now_ts = time.time()
    cur_work_code = int(data.get("work_mode_code", 0) or 0)
    is_online = data.get("timestamp", 0) > 0 and (now_ts - data.get("timestamp", 0)) < 300

    # 離峰填谷充電中（或一鍵充電中）：強制維持 UTI（市電優先），確保不論有無微弱太陽能皆走市電旁路專心充電、不誤放電池
    if tou_target_mode == 1 and is_online and cur_work_code != 1 and (now_ts - last_work_mode_cmd_ts) > 60:
        send_rpc_command(CMD_MODE_UTI, source="削峰填谷", desc=f"離峰填谷保護：切換市電優先 (UTI)｜{tou_reason}")
        last_work_mode_cmd_ts = now_ts
        last_peak_work_mode = "UTI"

    if cfg.get("peak_shave_enabled", "0") != "1":
        peak_protected_locked = False
        peak_protected_reason = ""
        standby_uti_locked = False
        if last_peak_work_mode == "SBU" and is_online and cur_work_code == 3 and (now_ts - last_work_mode_cmd_ts) > 60:
            send_rpc_command(CMD_MODE_SOL, source="削峰填谷", desc="關閉削峰放電，切回太陽能優先 (SOL)")
            last_work_mode_cmd_ts = now_ts
            last_peak_work_mode = "SOL"
        peak_shave_runtime = {"state": "disabled", "text": "未啟用"}
        last_peak_state = "disabled"
        return

    if data.get("timestamp", 0) == 0:
        return

    from datetime import datetime
    now_hm = datetime.now().strftime("%H:%M")
    start_hm = cfg.get("peak_shave_start", "16:00").strip() or "16:00"
    end_hm = cfg.get("peak_shave_end", "22:00").strip() or "22:00"
    try:
        min_soc = float(cfg.get("peak_shave_min_soc", "50"))
    except ValueError:
        min_soc = 50.0
    try:
        min_v12 = float(cfg.get("peak_shave_min_volt_12v", "12.0"))
    except ValueError:
        min_v12 = 12.0
    min_v48 = round(min_v12 * 4.0, 1)
    # 待機低電保護回復門檻（加遲滯區間避免在門檻邊界反覆切換）
    recover_soc = min(90.0, min_soc + 15.0)
    recover_v48 = round(min_v48 + 1.5, 1)

    # 修改削峰參數並儲存時，自動解除當次保護鎖定以利重新測試或啟用
    cfg_sig = (start_hm, end_hm, min_soc, min_v12)
    if last_peak_cfg_sig is not None and cfg_sig != last_peak_cfg_sig:
        peak_protected_locked = False
        peak_protected_reason = ""
        standby_uti_locked = False
    last_peak_cfg_sig = cfg_sig

    cur_soc = float(data.get("battery_soc", 0))
    cur_v = float(data.get("battery_voltage", 0))
    is_low_batt = (cur_soc <= min_soc) or (cur_v > 10 and cur_v <= min_v48)
    is_recovered = (cur_soc >= recover_soc) and (cur_v >= recover_v48)

    if tou_target_mode == 1:
        peak_protected_locked = False
        peak_protected_reason = ""
        standby_uti_locked = False
        new_state = "valley_fill"
        text = f"離峰填谷充電中 UTI（市電旁路＋充電不放電｜{tou_reason}）"
        target_mode = "UTI"
    elif not _in_time_window(now_hm, start_hm, end_hm):
        peak_protected_locked = False
        peak_protected_reason = ""
        # 非尖峰時段：若電池低於保護門檻，強制切 UTI（市電優先）停止放電並讓太陽能專心回充，避免 SOL 在微弱日照下繼續拖垮電池
        if is_low_batt:
            standby_uti_locked = True
        elif standby_uti_locked and is_recovered:
            standby_uti_locked = False

        if standby_uti_locked:
            new_state = "standby_charge"
            text = f"待機蓄電保護中 UTI（電池 {cur_v:.1f}V / {cur_soc:.0f}%，回充至 ≥{recover_v48:.1f}V 且 ≥{recover_soc:.0f}% 再切 SOL）"
            target_mode = "UTI"
        else:
            new_state = "standby"
            text = f"待機中 SOL（尖峰削峰 {start_hm}~{end_hm}，日照充足優先供電）"
            target_mode = "SOL"
    elif peak_protected_locked:
        new_state = "protected"
        text = f"保護鎖定切回市電 UTI（{peak_protected_reason}，離開時段後自動解除）"
        target_mode = "UTI"
    elif is_low_batt:
        reason = []
        if cur_soc <= min_soc:
            reason.append(f"SOC {cur_soc:.0f}% ≤ {min_soc:.0f}%")
        if cur_v > 10 and cur_v <= min_v48:
            reason.append(f"電壓 {cur_v:.1f}V ≤ {min_v48:.1f}V ({min_v12:.1f}V×4)")
        peak_protected_locked = True
        peak_protected_reason = " / ".join(reason)
        new_state = "protected"
        text = f"保護鎖定切回市電 UTI（{peak_protected_reason}，離開時段後自動解除）"
        target_mode = "UTI"
    else:
        standby_uti_locked = False
        new_state = "active"
        text = f"削峰電池供電中 SBU（門檻 SOC>{min_soc:.0f}% 且 電壓>{min_v48:.1f}V）"
        target_mode = "SBU"

    peak_shave_runtime = {"state": new_state, "text": text}

    # 直接以逆變器實際回報的 work_mode_code 驗證是否需要切換（重啟服務後仍能可靠同步）
    mode_to_code = {"UTI": 1, "SOL": 2, "SBU": 3}
    mode_to_cmd = {"UTI": CMD_MODE_UTI, "SOL": CMD_MODE_SOL, "SBU": CMD_MODE_SBU}
    mode_to_zh = {"UTI": "市電優先 (UTI)", "SOL": "太陽能優先 (SOL)", "SBU": "電池優先 (SBU)"}
    want_code = mode_to_code.get(target_mode, 2)

    if is_online and (now_ts - last_work_mode_cmd_ts) > 60:
        if cur_work_code != want_code:
            send_rpc_command(mode_to_cmd[target_mode], source="削峰填谷", desc=f"切換{mode_to_zh[target_mode]}｜{text}")
            last_work_mode_cmd_ts = now_ts
            last_peak_work_mode = target_mode
        else:
            last_peak_work_mode = target_mode

    if last_peak_state != new_state:
        prev = last_peak_state
        last_peak_state = new_state
        if prev is not None:
            add_log("削峰填谷", text)
            if cfg.get("peak_shave_notify", "1") == "1" and cfg.get("ntfy_enabled") == "1" and cfg.get("ntfy_url", "").strip():
                if new_state == "active":
                    send_ntfy_push(cfg["ntfy_url"].strip(), "Peak Shaving Start", "【削峰放電啟動 (SBU)】\n" + text, priority="default", tags="battery")
                elif new_state == "protected":
                    send_ntfy_push(cfg["ntfy_url"].strip(), "Peak Shaving Protected", "【削峰保護觸發 (切回 UTI)】\n" + text, priority="high", tags="warning")
                elif new_state == "standby_charge":
                    send_ntfy_push(cfg["ntfy_url"].strip(), "Battery Protect (UTI)", "【待機低電保護 (切回 UTI 蓄電)】\n" + text, priority="default", tags="shield")
                elif new_state in ("standby", "valley_fill") and prev == "active":
                    send_ntfy_push(cfg["ntfy_url"].strip(), "Peak Shaving End", "【削峰時段結束】\n" + text, priority="default", tags="white_check_mark")


# ================= 智慧供電模式自動切換 ([02] UTI <-> SOL) =================
smart_supply_runtime = {"state": "disabled", "text": "未啟用"}
_smart_low_batt_locked = False
_smart_low_batt_hits = 0
_smart_sunset_hits = 0
_smart_last_switch_ts = 0
_smart_last_state = None

def evaluate_smart_supply(cfg, tou_target_mode=None):
    """
    四階段智慧供電邏輯（零頻繁切換、保護 UPS 與電池）：
      (1) 白天日照（PV >= 60V）：切 SOL（太陽能優先），交由逆變器自動調節太陽能與電池。
      (2) 太陽下山（PV < 30V 連續 3 次）：切 UTI（市電優先），夜間走市電旁路保留電池電量。
      (3) 明早日出（PV >= 60V）：低電保護中先維持 UTI 讓太陽能專心回充，電量健康即自動回到 (1) SOL。
      (4) 離峰時段（排程 tou_target_mode == 1）：未滿電 (<98%) 維持 UTI 由市電充滿，充飽且有日照即回到 (1) SOL。
    """
    global smart_supply_runtime, last_work_mode_cmd_ts
    global _smart_low_batt_locked, _smart_low_batt_hits, _smart_sunset_hits, _smart_last_switch_ts, _smart_last_state

    if cfg.get("smart_supply_enabled", "1") != "1":
        _smart_low_batt_locked = False
        _smart_low_batt_hits = 0
        _smart_sunset_hits = 0
        smart_supply_runtime = {"state": "disabled", "text": "未啟用（交由逆變器自行切換）"}
        _smart_last_state = "disabled"
        return

    if cfg.get("peak_shave_enabled", "0") == "1" and peak_shave_runtime.get("state") in ("active", "protected", "valley_fill"):
        smart_supply_runtime = {"state": "yield_peak", "text": "由削峰排程接管中"}
        return

    with state_lock:
        data = dict(latest_data)
    now_ts = time.time()
    if data.get("timestamp", 0) == 0 or (now_ts - data.get("timestamp", 0)) >= 300:
        return

    try:
        min_soc = float(cfg.get("smart_min_soc", "60"))
    except ValueError:
        min_soc = 60.0
    try:
        hold_sec = max(60, int(float(cfg.get("smart_hold_sec", "180"))))
    except ValueError:
        hold_sec = 180

    cur_work_code = int(data.get("work_mode_code", 0) or 0)
    cur_soc = float(data.get("battery_soc", 0) or 0)
    cur_v = float(data.get("battery_voltage", 0) or 0)
    pv_v = float(data.get("pv_voltage", 0) or 0)
    pv_w = float(data.get("pv_power", 0) or 0)
    est_w = float(data.get("est_output_w", 0) or 0)

    recover_soc = min(92.0, min_soc + 10.0)
    if cur_v > 10.0 and cur_v <= 44.5:
        _smart_low_batt_locked = True
        _smart_low_batt_hits = 3
    elif cur_soc <= min_soc or (cur_v > 10.0 and cur_v <= 48.0):
        _smart_low_batt_hits += 1
        if _smart_low_batt_hits >= 3:
            _smart_low_batt_locked = True
    else:
        _smart_low_batt_hits = 0
        if _smart_low_batt_locked and cur_soc >= recover_soc and cur_v >= 49.0:
            _smart_low_batt_locked = False

    # 日落判斷（PV < 30V 連續 3 次，避開瞬間誤判）
    if pv_v < 30.0:
        _smart_sunset_hits += 1
    else:
        _smart_sunset_hits = 0

    if tou_target_mode is None:
        tou_target_mode, _ = evaluate_schedule(cfg)

    target_mode = None
    # (4) 離峰時段且電池未滿 98%：維持 UTI 讓市電將電池充滿
    if tou_target_mode == 1 and cur_soc < 98.0:
        target_mode = "UTI"
        new_state = "uti_offpeak_fill"
        text = f"離峰市電補電中 UTI（目前電量 {cur_soc:.0f}%，充飽後自動回 SOL）"
    # (2) 太陽下山（PV 電壓降至 <30V 連續 3 次）：切 UTI 市電優先
    elif _smart_sunset_hits >= 3:
        target_mode = "UTI"
        new_state = "uti_sunset"
        text = f"日落走市電旁路 UTI（PV {pv_v:.0f}V，保留電池電量 {cur_soc:.0f}%）"
    # (3a) 低電保護中：白天有日照先維持 UTI 讓太陽能專心回充電池
    elif _smart_low_batt_locked:
        target_mode = "UTI"
        new_state = "uti_low_batt"
        if pv_v >= 60.0:
            text = f"日出太陽能回充中 UTI（PV {pv_v:.0f}V / {pv_w:.0f}W，電量 {cur_soc:.0f}% → 達 {recover_soc:.0f}% 切 SOL）"
        else:
            text = f"市電保護 UTI（電量 {cur_soc:.0f}% / {cur_v:.1f}V，回充至 ≥{recover_soc:.0f}% 再啟用太陽能）"
    # (1) & (3b) PV 電壓升起 (>= 60V) 且電池電量健康：切入／維持 SOL（太陽能優先）
    elif pv_v >= 60.0:
        if cur_work_code != 2:
            if (now_ts - _smart_last_switch_ts) >= hold_sec:
                target_mode = "SOL"
                new_state = "sol_active"
                text = f"日照升起切換太陽能優先 SOL（PV {pv_v:.0f}V，由逆變器自動調節）"
            else:
                rem = int(hold_sec - (now_ts - _smart_last_switch_ts))
                new_state = "uti_cooldown"
                text = f"市電旁路 UTI（PV {pv_v:.0f}V 已升起，冷卻倒數 {rem} 秒後切 SOL）"
        else:
            new_state = "sol_active"
            text = f"太陽能優先運行中 SOL（PV {pv_v:.0f}V / {pv_w:.0f}W，負載 {est_w:.0f}W，電池 {cur_soc:.0f}%）"
    else:
        # 晨昏遲滯帶 (30V <= PV < 60V)：維持現行模式，避免晨昏反覆切換
        if cur_work_code == 2:
            new_state = "sol_twilight"
            text = f"晨昏過渡維持 SOL（PV {pv_v:.0f}V，低於 30V 將自動切市電 UTI）"
        else:
            new_state = "uti_twilight"
            text = f"晨昏過渡維持 UTI（PV {pv_v:.0f}V，升至 60V 以上自動啟用太陽能）"

    smart_supply_runtime = {"state": new_state, "text": text}

    if target_mode == "UTI" and cur_work_code != 1 and (now_ts - last_work_mode_cmd_ts) > 60:
        send_rpc_command(CMD_MODE_UTI, source="智慧供電", desc=f"切換市電優先 (UTI)｜{text}")
        last_work_mode_cmd_ts = now_ts
        _smart_last_switch_ts = now_ts
    elif target_mode == "SOL" and cur_work_code != 2 and (now_ts - last_work_mode_cmd_ts) > 60:
        send_rpc_command(CMD_MODE_SOL, source="智慧供電", desc=f"切換太陽能優先 (SOL)｜{text}")
        last_work_mode_cmd_ts = now_ts
        _smart_last_switch_ts = now_ts

    if _smart_last_state != new_state:
        prev = _smart_last_state
        _smart_last_state = new_state
        if prev is not None and new_state in ("uti_low_batt", "uti_pv_short", "sol_active"):
            if not (new_state == "sol_active" and prev == "sol_twilight"):
                add_log("智慧供電", text)

# ================= 故障偵測引擎 =================
def evaluate_alerts(data, cfg):
    alerts = []
    now_ts = int(time.time())
    offline_sec = int(float(cfg.get("alert_offline_sec", "180")))
    inv_temp_lim = float(cfg.get("alert_inv_temp", "60"))
    ctrl_temp_lim = float(cfg.get("alert_ctrl_temp", "65"))
    batt_low_v = float(cfg.get("alert_batt_low_v", "47.0"))

    if data["timestamp"] == 0:
        alerts.append({"level": "danger", "msg": "尚未收到 RWB1 採集器封包，請確認連線狀態"})
        return alerts

    gap = now_ts - data["timestamp"]
    if gap > offline_sec:
        alerts.append({"level": "danger", "msg": f"系統離線警告：已超過 {gap} 秒未收到逆變器數據"})

    if data["inv_temp"] >= inv_temp_lim:
        alerts.append({"level": "danger", "msg": f"逆變器高溫警報：目前 {data['inv_temp']} °C（門檻 {inv_temp_lim} °C）"})
    if data["ctrl_temp"] >= ctrl_temp_lim:
        alerts.append({"level": "danger", "msg": f"控制器高溫警報：目前 {data['ctrl_temp']} °C（門檻 {ctrl_temp_lim} °C）"})
    if 0 < data["battery_voltage"] <= batt_low_v:
        alerts.append({"level": "warning", "msg": f"電池低電壓警示：目前 {data['battery_voltage']} V（門檻 {batt_low_v} V）"})
    if data["load_percent"] >= 90:
        alerts.append({"level": "warning", "msg": f"高負載警示：目前負載達 {data['load_percent']} %"})
    if data["inv_status_code"] not in (0, 20):
        alerts.append({"level": "warning", "msg": f"逆變器狀態碼異常：{data['inv_status_code']}"})
    if data["ctrl_status_code"] not in (0, 20):
        alerts.append({"level": "warning", "msg": f"控制器狀態碼異常：{data['ctrl_status_code']}"})
    return alerts

# ================= 登入驗證與寄信 =================
def _calc_pw_sig(password_hash):
    key = str(app.secret_key or "").encode("utf-8")
    msg = str(password_hash or "").encode("utf-8")
    return hmac.new(key, msg, "sha256").hexdigest()[:24]


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "未登入"}), 401
            return redirect(url_for("login"))
        pw_sig = session.get("pw_sig")
        conn = get_db()
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()
        if not row or (pw_sig and not hmac.compare_digest(pw_sig, _calc_pw_sig(row["password_hash"]))):
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "登入狀態已失效，請重新登入"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def send_reset_email(to_email, username, new_password, cfg):
    host = cfg.get("smtp_host", "").strip()
    port = int(cfg.get("smtp_port", "465"))
    use_ssl = cfg.get("smtp_use_ssl", "1") == "1"
    user = cfg.get("smtp_user", "").strip()
    pw = cfg.get("smtp_pass", "").strip()
    sender = cfg.get("smtp_from", "").strip() or user

    if not host or not user or not pw:
        raise ValueError("尚未完成 SMTP 寄信伺服器設定，請先於系統設定中填入 SMTP 資訊")

    body = (
        f"您好 {username}：\n\n"
        f"您的太陽能離線監控系統密碼已重設。\n"
        f"新的臨時密碼為：{new_password}\n\n"
        f"請盡速使用此密碼登入，並於「帳號與系統設定」中修改為您的自訂密碼。"
    )
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = "【太陽能監控系統】密碼重設通知"
    msg["From"] = sender
    msg["To"] = to_email

    if use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=15) as server:
            server.login(user, pw)
            server.sendmail(sender, [to_email], msg.as_string())
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.starttls()
            server.login(user, pw)
            server.sendmail(sender, [to_email], msg.as_string())

# ================= 網頁與 API 路由 =================
# ================= 多語系 (i18n) 安全載入 =================
SUPPORTED_LANGS = ("zh-TW", "zh-CN", "en", "ja", "ko")
ALLOWED_UI_LANGS = ("auto",) + SUPPORTED_LANGS
_I18N_DIR = os.path.join(_APP_DIR, "i18n")
_I18N_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_I18N_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _read_sanitized_i18n_file(lang_code):
    """僅從白名單語系檔讀取純字串鍵值對，防止路徑穿越、惡意型別與控制字元注入。"""
    if lang_code not in SUPPORTED_LANGS:
        return {}
    fpath = os.path.join(_I18N_DIR, f"{lang_code}.json")
    if not os.path.isfile(fpath):
        return {}
    try:
        with open(fpath, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except Exception as e:
        print(f"i18n load error ({lang_code}): {e}")
        return {}
    if not isinstance(raw, dict):
        return {}
    clean = {}
    for k, v in raw.items():
        if isinstance(k, str) and isinstance(v, str) and _I18N_KEY_RE.match(k):
            clean[k] = _I18N_CTRL_RE.sub("", v)[:500]
    return clean


def _load_i18n_pack(lang_code):
    if lang_code not in SUPPORTED_LANGS:
        return None
    base = _read_sanitized_i18n_file("zh-TW")
    if lang_code != "zh-TW":
        base.update(_read_sanitized_i18n_file(lang_code))
    return base


@app.route("/api/i18n/<lang>")
def api_i18n(lang):
    if lang not in SUPPORTED_LANGS:
        return jsonify({"ok": False, "error": "Unsupported language"}), 400
    pack = _load_i18n_pack(lang) or {}
    resp = jsonify({"ok": True, "lang": lang, "messages": pack})
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    ui_lang = get_all_settings().get("ui_language", "auto")
    if ui_lang not in ALLOWED_UI_LANGS:
        ui_lang = "auto"
    if request.method == "GET":
        return render_template("login.html", csrf_token=_get_csrf_token(), ui_language=ui_lang)
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if user and check_password_hash(user["password_hash"], password):
        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["pw_sig"] = _calc_pw_sig(user["password_hash"])
        session["csrf_token"] = secrets.token_hex(32)
        return redirect(url_for("index"))
    return render_template("login.html", error="帳號或密碼錯誤", csrf_token=_get_csrf_token(), ui_language=ui_lang)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/api/forgot_password", methods=["POST"])
def forgot_password():
    payload = request.get_json(silent=True) or {}
    username = payload.get("username", "").strip()
    email = payload.get("email", "").strip()
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? AND email = ?", (username, email)
    ).fetchone()
    if not user:
        conn.close()
        return jsonify({"ok": True, "message": "若帳號與註冊信箱相符，新密碼已寄送至您的信箱"})

    alphabet = string.ascii_letters + string.digits
    new_pw = "".join(secrets.choice(alphabet) for _ in range(14))
    cfg = get_all_settings()
    try:
        send_reset_email(user["email"], user["username"], new_pw, cfg)
    except Exception as e:
        conn.close()
        print("forgot_password SMTP error:", e)
        return jsonify({"ok": False, "error": "寄信服務暫時無法使用，請聯絡管理員檢查 SMTP 設定"}), 500

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_pw), user["id"])
    )
    conn.commit()
    conn.close()
    add_log("帳號安全", f"使用者 {username} 透過 Email 重設登入憑證")
    return jsonify({"ok": True, "message": "若帳號與註冊信箱相符，新密碼已寄送至您的信箱"})

@app.route("/")
@login_required
def index():
    ui_lang = get_all_settings().get("ui_language", "auto")
    if ui_lang not in ALLOWED_UI_LANGS:
        ui_lang = "auto"
    return render_template("index.html", username=session.get("username", "admin"), csrf_token=_get_csrf_token(), ui_language=ui_lang)


@app.route("/manifest.json")
def pwa_manifest():
    return jsonify({
        "name": "太陽能監控系統",
        "short_name": "太陽能監控",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#0f172a",
        "theme_color": "#0f172a",
        "icons": [
            {"src": "/pwa-icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
            {"src": "/pwa-icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}
        ]
    })

@app.route("/api/alerts")
@login_required
def api_alerts_public():
    cfg = get_all_settings()
    token = request.args.get("token", "").strip()
    if "user_id" not in session and (not token or token != cfg.get("app_alert_token", "")):
        return jsonify({"ok": False, "error": "未授權"}), 401
    with state_lock:
        data = dict(latest_data)
    alerts = evaluate_alerts(data, cfg)
    return jsonify({
        "ok": True,
        "timestamp": data["timestamp"],
        "time_str": data["time_str"],
        "charge_mode": data["charge_mode"],
        "battery_voltage": data["battery_voltage"],
        "alerts": alerts
    })

@app.route("/api/test_push", methods=["POST"])
@login_required
def api_test_push():
    payload = request.get_json(silent=True) or {}
    cfg = get_all_settings()
    url = (payload.get("ntfy_url") or cfg.get("ntfy_url", "")).strip()
    if not url:
        return jsonify({"ok": False, "error": "請先設定 ntfy 推播網址"}), 400
    ok_url, url_err = _validate_ntfy_url(url)
    if not ok_url:
        return jsonify({"ok": False, "error": url_err}), 400
    tr = translate_error_code(payload.get("code"))
    if tr:
        prio = "urgent" if tr["level"] == "FAL" else "high"
        ok = send_ntfy_push(url, f"Solar {tr['level']} Test", f"【測試推播】\n{tr['msg']}", priority=prio, tags="rotating_light")
    else:
        ok = send_ntfy_push(url, "Solar Test Notification", "這是一則來自 GPLX6.3K 監控系統的測試通知。", priority="high", tags="bell")
    if ok:
        return jsonify({"ok": True, "message": "測試通知已送出，請檢查手機"})
    return jsonify({"ok": False, "error": "推播發送失敗，請檢查網址與網路連線"}), 500


@app.route("/api/peak_shave", methods=["POST"])
@login_required
def api_save_peak_shave():
    payload = request.get_json(silent=True) or {}
    allowed = [
        "peak_shave_enabled",
        "peak_shave_notify",
        "peak_shave_start",
        "peak_shave_end",
        "peak_shave_min_soc",
        "peak_shave_min_volt_12v",
    ]
    conn = get_db()
    for k in allowed:
        if k in payload:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                (k, str(payload[k]).strip())
            )
    conn.commit()
    conn.close()
    add_log("削峰排程", "更新削峰放電設定")
    evaluate_peak_shave(get_all_settings())
    return jsonify({
        "ok": True,
        "message": "削峰設定已儲存",
        "peak_shave": peak_shave_runtime
    })

def _get_tariff_rate_at(ts: int, cfg: dict):
    dt = datetime.datetime.fromtimestamp(ts)
    is_summer = 6 <= dt.month <= 9
    # 台電時間電價計費規則：週六、週日全日皆屬離峰時段（不受充電排程開關影響）；
    # 若手動開啟假日模式，今日亦視為離峰計價。
    is_weekend = dt.weekday() >= 5
    is_manual_today = (cfg.get("manual_holiday_mode") == "1" and dt.date() == datetime.date.today())
    now_min = dt.hour * 60 + dt.minute
    if is_weekend or is_manual_today:
        is_offpeak = True
    else:
        win_str = cfg.get("summer_windows", "00:00-09:00") if is_summer else cfg.get("nonsummer_windows", "00:00-06:00,11:00-14:00")
        is_offpeak = is_in_windows(now_min, win_str)

    if is_summer:
        rate = float(cfg.get("tariff_summer_offpeak", "2.06")) if is_offpeak else float(cfg.get("tariff_summer_peak", "5.16"))
    else:
        rate = float(cfg.get("tariff_nonsummer_offpeak", "1.99")) if is_offpeak else float(cfg.get("tariff_nonsummer_peak", "4.93"))
    return rate, (not is_offpeak)

@app.route("/api/tou_stats")
@login_required
def api_tou_stats():
    cfg = get_all_settings()
    try:
        days = max(1, min(30, int(request.args.get("days", "30"))))
    except ValueError:
        days = 30
    since_ts = int(time.time()) - days * 86400

    conn = get_db()
    rows = conn.execute(
        "SELECT ts, grid_voltage, output_voltage, battery_voltage, battery_soc, "
        "inv_charge_current, ctrl_charge_current, load_percent, est_output_w, pv_power, charge_mode_code "
        "FROM telemetry WHERE ts >= ? ORDER BY ts ASC",
        (since_ts,)
    ).fetchall()
    inv_params = get_inverter_params()
    conn.close()

    try:
        grid_chg_pct = int(float(inv_params.get("grid_charge_current_pct", "10")))
    except ValueError:
        grid_chg_pct = 10

    sessions = []
    cur_sess = None
    total_pv_kwh = 0.0
    total_pv_saved = 0.0

    def _close_session(sess):
        if not sess:
            return
        dur_sec = max(60, sess["end_ts"] - sess["start_ts"])
        if dur_sec < 120 and sess["kwh"] < 0.02:
            return
        sess["duration_min"] = round(dur_sec / 60.0, 1)
        sess["start_str"] = datetime.datetime.fromtimestamp(sess["start_ts"]).strftime("%m-%d %H:%M")
        sess["end_str"] = datetime.datetime.fromtimestamp(sess["end_ts"]).strftime("%m-%d %H:%M")
        raw_kwh = sess["kwh"]
        raw_amt = sess["amount_ntd"]
        sess["avg_rate"] = round(raw_amt / raw_kwh, 2) if raw_kwh > 1e-6 else round(sess["last_rate"], 2)
        sess["kwh"] = round(raw_kwh, 3)
        sess["amount_ntd"] = round(raw_amt, 2)
        sessions.append(sess)

    prev = None
    for r in rows:
        ts = int(r["ts"])
        if prev is None:
            prev = r
            continue
        dt = ts - int(prev["ts"])
        if dt <= 0 or dt > 300:
            if cur_sess and (ts - cur_sess["end_ts"]) > 300:
                _close_session(cur_sess)
                cur_sess = None
            prev = r
            continue

        rate, is_peak = _get_tariff_rate_at(ts, cfg)
        grid_v = float(r["grid_voltage"] or 0)
        out_v = float(r["output_voltage"] or 0)
        batt_v = float(r["battery_voltage"] or 0)
        soc = int(r["battery_soc"] or 0)
        inv_a = int(r["inv_charge_current"] or 0)
        load_pct = int(r["load_percent"] or 0)
        est_w = float(r["est_output_w"] or 0)
        pv_w = float(r["pv_power"] or 0)
        chg_code = int(r["charge_mode_code"] or 0)

        if pv_w > 5.0:
            dk = pv_w * (dt / 3600000.0)
            total_pv_kwh += dk
            total_pv_saved += dk * rate

        expected_bypass_w = round((inv_a + 2.2) * out_v, 1)
        is_bypass = (grid_v > 80 and out_v > 80) and (inv_a > 0 or abs(est_w - expected_bypass_w) <= 2.0)

        ev_type = None
        ev_kwh = 0.0
        if is_bypass and chg_code in (1, 2) and inv_a > 0:
            ev_type = "valley_fill"
            # 估算市電對電池之交流充電功率（扣掉一般家用底載，滿電浮充約 50W）
            if soc >= 99:
                chg_ac_w = min(est_w, 60.0)
            else:
                taper = 1.0 if soc <= 85 else max(0.25, 1.0 - (soc - 85.0) / 20.0)
                est_dc_a = (MAX_GRID_CHG_DC_A * max(5, min(100, grid_chg_pct)) / 100.0) * taper
                chg_ac_w = min(est_w, (batt_v * est_dc_a) / 0.85)
            ev_kwh = chg_ac_w * (dt / 3600000.0)
        elif (not is_bypass) and load_pct > 0 and (est_w - pv_w) > 30.0:
            ev_type = "peak_shave"
            ev_kwh = (est_w - pv_w) * (dt / 3600000.0)

        if ev_type:
            if cur_sess and cur_sess["type"] == ev_type and (ts - cur_sess["end_ts"]) <= 300:
                cur_sess["end_ts"] = ts
                cur_sess["kwh"] += ev_kwh
                cur_sess["amount_ntd"] += ev_kwh * rate
                cur_sess["soc_end"] = soc
                cur_sess["last_rate"] = rate
                if is_peak:
                    cur_sess["is_peak"] = True
            else:
                _close_session(cur_sess)
                cur_sess = {
                    "type": ev_type,
                    "label": "填谷充電（市電）" if ev_type == "valley_fill" else "削峰放電（電池）",
                    "start_ts": int(prev["ts"]),
                    "end_ts": ts,
                    "kwh": ev_kwh,
                    "amount_ntd": ev_kwh * rate,
                    "soc_start": int(prev["battery_soc"] or 0),
                    "soc_end": soc,
                    "is_peak": is_peak,
                    "last_rate": rate,
                }
        else:
            if cur_sess and (ts - cur_sess["end_ts"]) > 300:
                _close_session(cur_sess)
                cur_sess = None
        prev = r

    _close_session(cur_sess)

    vf_list = [s for s in sessions if s["type"] == "valley_fill"]
    ps_list = [s for s in sessions if s["type"] == "peak_shave"]
    vf_kwh = round(sum(s["kwh"] for s in vf_list), 2)
    vf_cost = round(sum(s["amount_ntd"] for s in vf_list), 2)
    vf_min = round(sum(s["duration_min"] for s in vf_list), 1)
    ps_kwh = round(sum(s["kwh"] for s in ps_list), 2)
    ps_saved = round(sum(s["amount_ntd"] for s in ps_list), 2)
    ps_min = round(sum(s["duration_min"] for s in ps_list), 1)

    batt_cost = float(cfg.get("batt_pack_cost_ntd", "24000") or 24000)
    cycle_life = max(50.0, float(cfg.get("batt_cycle_life", "450") or 450))
    dep_per_kwh = round(batt_cost / (cycle_life * BATT_SAFE_KWH), 2)
    total_dep_cost = round(ps_kwh * dep_per_kwh, 2)
    net_bill_delta = round(ps_saved - vf_cost, 2)
    net_with_dep = round(ps_saved - vf_cost - total_dep_cost, 2)

    # 理論單度套利分析（非夏月／夏月）
    rt_eff = 0.65  # 鉛酸市電充放電來回總效率約 65%
    ns_peak = float(cfg.get("tariff_nonsummer_peak", "4.93"))
    ns_off = float(cfg.get("tariff_nonsummer_offpeak", "1.99"))
    sm_peak = float(cfg.get("tariff_summer_peak", "5.16"))
    sm_off = float(cfg.get("tariff_summer_offpeak", "2.06"))
    ns_spread = round(ns_peak - (ns_off / rt_eff), 2)
    sm_spread = round(sm_peak - (sm_off / rt_eff), 2)

    if dep_per_kwh > max(ns_spread, sm_spread):
        verdict = (
            f"以目前鉛酸電池折舊約 {dep_per_kwh:.1f} 元/度 計算，純市電「離峰充→尖峰放」每度電費淨省僅 "
            f"{ns_spread:.2f}~{sm_spread:.2f} 元，遠低於電池折舊，純市電套利不划算；建議以「白天太陽能直供＋剩餘太陽能削峰」為主，市電僅作為備援補電。"
        )
    else:
        verdict = (
            f"每度電池折舊約 {dep_per_kwh:.1f} 元，低於峰谷套利淨差（{ns_spread:.2f}~{sm_spread:.2f} 元/度），具備正向經濟效益。"
        )

    return jsonify({
        "ok": True,
        "days": days,
        "summary": {
            "valley_fill_count": len(vf_list),
            "valley_fill_min": vf_min,
            "valley_fill_kwh": vf_kwh,
            "valley_fill_cost_ntd": vf_cost,
            "peak_shave_count": len(ps_list),
            "peak_shave_min": ps_min,
            "peak_shave_kwh": ps_kwh,
            "peak_shave_saved_ntd": ps_saved,
            "pv_kwh": round(total_pv_kwh, 2),
            "pv_saved_ntd": round(total_pv_saved, 2),
            "net_bill_delta_ntd": net_bill_delta,
            "dep_per_kwh_ntd": dep_per_kwh,
            "total_dep_cost_ntd": total_dep_cost,
            "net_with_dep_ntd": net_with_dep,
            "ns_spread_ntd": ns_spread,
            "sm_spread_ntd": sm_spread,
            "verdict": verdict,
        },
        "sessions": list(reversed(sessions)),
    })

def compute_today_pv_and_potential(data: dict, cfg: dict = None):
    """計算今日實際太陽能總發電量 (kWh)、當下全力可發電量 (Wh) 與真實 MPPT 效率 (%)。"""
    now_dt = datetime.datetime.now()
    midnight_ts = int(now_dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
    now_ts = time.time()

    conn = get_db()
    rows = conn.execute(
        "SELECT ts, pv_power FROM telemetry WHERE ts >= ? ORDER BY ts ASC",
        (midnight_ts,)
    ).fetchall()
    if now_ts - _pv_peak_cache["ts"] > 600:
        row_max = conn.execute("SELECT MAX(pv_power) FROM telemetry").fetchone()
        max_w = float(row_max[0] or 0.0) if row_max else 0.0
        _pv_peak_cache["val"] = max(1500.0, max_w)
        _pv_peak_cache["ts"] = now_ts
    conn.close()

    today_kwh = 0.0
    prev_ts = None
    for r in rows:
        ts = int(r["ts"])
        pvw = float(r["pv_power"] or 0.0)
        if prev_ts is not None:
            dt = ts - prev_ts
            if 0 < dt <= 300 and pvw > 5.0:
                today_kwh += pvw * (dt / 3600000.0)
        prev_ts = ts

    try:
        rated_w = float((cfg or {}).get("pv_array_rated_w", "1933") or 1933.0)
    except ValueError:
        rated_w = 1933.0
    _pv_rated_cache["val"] = max(100.0, min(50000.0, rated_w))
    _pv_rated_cache["ts"] = now_ts

    w_snap = get_weather_snapshot() if "get_weather_snapshot" in globals() else {}
    w_rad = w_snap.get("solar_radiation") if (w_snap.get("ok") and (now_ts - int(w_snap.get("updated_ts", 0))) < 3600) else None
    w_temp = w_snap.get("temp_c") if w_snap.get("ok") else None

    est_wh, mppt_eff = _estimate_mppt_potential_and_eff(
        pv_v=float(data.get("pv_voltage", 0) or 0),
        pv_w=float(data.get("pv_power", 0) or 0),
        batt_v=float(data.get("battery_voltage", 0) or 0),
        soc=float(data.get("battery_soc", 0) or 0),
        is_bypass=bool(data.get("is_bypass", False)),
        rated_w=_pv_rated_cache["val"],
        p_peak=_pv_peak_cache["val"],
        now_dt=now_dt,
        solar_rad_wm2=w_rad,
        air_temp_c=w_temp,
    )
    return round(today_kwh, 2), est_wh, mppt_eff


@app.route("/api/status")
@login_required
def api_status():
    cfg = get_all_settings()
    with state_lock:
        data = dict(latest_data)
    today_pv_kwh, est_potential_pv_wh, live_mppt_eff = compute_today_pv_and_potential(data, cfg)
    data["today_pv_kwh"] = today_pv_kwh
    data["est_potential_pv_wh"] = est_potential_pv_wh
    data["mppt_eff"] = live_mppt_eff
    alerts = evaluate_alerts(data, cfg)
    target_mode, sched_reason = evaluate_schedule(cfg)
    conn = get_db()
    logs = [dict(r) for r in conn.execute("SELECT ts, source, message FROM action_logs ORDER BY id DESC LIMIT 15").fetchall()]
    conn.close()
    for l in logs:
        l["time_str"] = datetime.datetime.fromtimestamp(l["ts"]).strftime("%m-%d %H:%M:%S")
    return jsonify({
        "peak_shave": peak_shave_runtime,
        "smart_supply": smart_supply_runtime,
        "surplus": surplus_runtime,
        "weather": get_weather_snapshot(),
        "ok": True,
        "data": data,
        "alerts": alerts,
        "schedule_status": {
            "enabled": cfg.get("schedule_enabled") == "1",
            "target_mode": target_mode,
            "reason": sched_reason,
            "manual_holiday_mode": cfg.get("manual_holiday_mode") == "1",
            "one_click_until": int(float(cfg.get("one_click_until", "0")))
        },
        "logs": logs
    })

@app.route("/api/history")
@login_required
def api_history():
    rng = request.args.get("range", "day")
    keys = [
        "grid_voltage", "grid_freq", "output_voltage", "output_freq",
        "battery_voltage", "battery_soc", "usable_kwh",
        "inv_charge_current", "ctrl_charge_current",
        "load_percent", "inv_temp", "ctrl_temp",
        "pv_voltage", "pv_current", "pv_power",
        "est_output_w", "mppt_eff", "est_rem_hours"
    ]

    if rng == "day":
        date_str = request.args.get("date", "").strip()
        try:
            start_dt = datetime.datetime.strptime(date_str, "%Y-%m-%d")
        except Exception:
            now_dt = datetime.datetime.now()
            start_dt = datetime.datetime(now_dt.year, now_dt.month, now_dt.day)
            date_str = start_dt.strftime("%Y-%m-%d")

        start_ts = int(start_dt.timestamp())
        end_ts = start_ts + 86399  # 23:59:59

        conn = get_db()
        rows = conn.execute(
            "SELECT * FROM telemetry WHERE ts >= ? AND ts <= ? ORDER BY ts ASC",
            (start_ts, end_ts)
        ).fetchall()
        conn.close()

        # 固定產生 00:00 ~ 23:59 共 1440 分鐘刻度，無資料或未來時段留白 (None)
        labels = [f"{m // 60:02d}:{m % 60:02d}" for m in range(1440)]
        series = {k: [None] * 1440 for k in keys}
        for r in rows:
            idx = (r["ts"] - start_ts) // 60
            if 0 <= idx < 1440:
                for k in keys:
                    series[k][idx] = r[k]

        return jsonify({
            "ok": True,
            "mode": "day",
            "date": date_str,
            "count": len(rows),
            "history": {"labels": labels, "series": series}
        })

    # 多日檢視 (7d / 30d)
    sec_map = {"7d": 7 * 86400, "30d": 30 * 86400}
    span = sec_map.get(rng, 7 * 86400)
    since_ts = int(time.time()) - span

    conn = get_db()
    rows = conn.execute("SELECT * FROM telemetry WHERE ts >= ? ORDER BY ts ASC", (since_ts,)).fetchall()
    conn.close()

    total = len(rows)
    step = max(1, total // 360)
    sampled = rows[::step]
    if total > 0 and sampled[-1]["ts"] != rows[-1]["ts"]:
        sampled.append(rows[-1])

    result = {
        "labels": [datetime.datetime.fromtimestamp(r["ts"]).strftime("%m/%d %H:%M") for r in sampled],
        "series": {k: [r[k] for r in sampled] for k in keys}
    }
    return jsonify({"ok": True, "mode": rng, "count": total, "history": result})

@app.route("/api/control", methods=["POST"])
@login_required
def api_control():
    payload = request.get_json(silent=True) or {}
    action = payload.get("action")
    user = session.get("username", "admin")

    if action == "poll":
        request_immediate_poll()
        return jsonify({"ok": True, "message": "已發送即時刷新請求"})

    if action == "one_click_charge":
        hours = float(payload.get("hours", 2))
        until_ts = -1 if hours <= 0 else int(time.time() + hours * 3600)
        save_settings({"one_click_until": str(until_ts)})
        send_rpc_command(CMD_GRID_ONLY, source=user, desc=f"一鍵充電啟動 ({'持續' if hours <= 0 else f'{hours}小時'})")
        return jsonify({"ok": True, "message": "已啟動一鍵充電（切換為只用市電）"})

    if action == "cancel_one_click":
        save_settings({"one_click_until": "0"})
        cfg = get_all_settings()
        target_mode, _ = evaluate_schedule(cfg)
        if target_mode == 3 or target_mode is None:
            send_rpc_command(CMD_SOLAR_ONLY, source=user, desc="取消一鍵充電，切回只用太陽能 (03)")
        else:
            add_log(user, "取消一鍵充電，交回排程管理")
        return jsonify({"ok": True, "message": "已取消一鍵充電並恢復排程"})

    if action == "set_mode":
        mode = int(payload.get("mode", 3))
        if mode == 1:
            send_rpc_command(CMD_GRID_ONLY, source=user, desc="手動切換：只用市電 (01)")
        elif mode == 3:
            save_settings({"one_click_until": "0"})
            send_rpc_command(CMD_SOLAR_ONLY, source=user, desc="手動切換：只用太陽能 (03)")
        else:
            return jsonify({"ok": False, "error": "不支援的模式"}), 400
        return jsonify({"ok": True, "message": "指令已發送"})

    return jsonify({"ok": False, "error": "未知操作"}), 400

@app.route("/api/settings", methods=["GET", "POST"])
@login_required
def api_settings():
    if request.method == "GET":
        cfg = get_all_settings()
        conn = get_db()
        user = conn.execute("SELECT username, email FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()
        cfg["user_email"] = user["email"] if user else ""
        # 隱藏已儲存的 SMTP 密碼明文與內部 token，前端留空即代表不變更
        cfg["smtp_pass_set"] = "1" if cfg.get("smtp_pass") else "0"
        cfg["smtp_pass"] = ""
        cfg.pop("app_alert_token", None)
        return jsonify({"ok": True, "settings": cfg})

    payload = request.get_json(silent=True) or {}
    allowed = set(DEFAULT_SETTINGS.keys()) - {"app_alert_token"}
    updates = {}
    for k, v in payload.items():
        if k in allowed:
            val_str = str(v).strip()
            if k == "smtp_pass" and not val_str:
                continue
            if k == "ntfy_url" and val_str:
                ok_url, url_err = _validate_ntfy_url(val_str)
                if not ok_url:
                    return jsonify({"ok": False, "error": url_err}), 400
            if k == "smtp_port" and val_str:
                try:
                    p_int = int(val_str)
                    if not (1 <= p_int <= 65535):
                        raise ValueError()
                except ValueError:
                    return jsonify({"ok": False, "error": "SMTP Port 必須為 1~65535 的整數"}), 400
            if k == "ui_language" and val_str not in ALLOWED_UI_LANGS:
                return jsonify({"ok": False, "error": "不支援的介面語系"}), 400
            if k in ("ha_discovery_prefix", "ha_state_topic", "surplus_mqtt_topic", "weather_mqtt_topic") and val_str:
                if not _is_safe_mqtt_topic(val_str):
                    return jsonify({"ok": False, "error": f"MQTT 主題格式無效 ({k})，僅允許英數、_、-、/"}), 400
            if k == "weather_station_type" and val_str not in ("auto", "mqtt", "misol", "misol_hp1000", "davis", "open_meteo"):
                return jsonify({"ok": False, "error": "不支援的氣象站類型"}), 400
            if k == "weather_station_ip" and val_str:
                ok_wip, wip_err = _validate_lan_station_ip(val_str)
                if not ok_wip:
                    return jsonify({"ok": False, "error": wip_err}), 400
            if k == "dtu_ip" and val_str:
                ok_dip, dip_err = _validate_lan_station_ip(val_str)
                if not ok_dip:
                    return jsonify({"ok": False, "error": dip_err.replace("氣象站", "採集器")}), 400
            if k == "weather_lat" and val_str:
                try:
                    lat_v = float(val_str)
                    if not (-90.0 <= lat_v <= 90.0):
                        raise ValueError()
                except ValueError:
                    return jsonify({"ok": False, "error": "緯度必須介於 -90 ~ 90"}), 400
            if k == "weather_lon" and val_str:
                try:
                    lon_v = float(val_str)
                    if not (-180.0 <= lon_v <= 180.0):
                        raise ValueError()
                except ValueError:
                    return jsonify({"ok": False, "error": "經度必須介於 -180 ~ 180"}), 400
            updates[k] = val_str
    if updates:
        save_settings(updates)
        add_log(session.get("username", "admin"), "更新系統 / 排程設定")
        new_cfg = get_all_settings()
        if any(k.startswith("smart_") for k in updates):
            evaluate_smart_supply(new_cfg)
        if any(k.startswith("ha_") for k in updates) and new_cfg.get("ha_discovery_enabled") == "1":
            publish_ha_discovery(new_cfg, force=True)
        if any(k.startswith("surplus_") for k in updates):
            evaluate_pv_surplus(new_cfg)
        if any(k.startswith("weather_") for k in updates):
            if "weather_mqtt_topic" in updates:
                _refresh_weather_mqtt_subscription(new_cfg.get("weather_mqtt_topic"))
            threading.Thread(target=update_weather, args=(new_cfg, True), daemon=True).start()

    if "user_email" in payload and payload["user_email"].strip():
        conn = get_db()
        conn.execute("UPDATE users SET email = ? WHERE id = ?", (payload["user_email"].strip(), session["user_id"]))
        conn.commit()
        conn.close()

    return jsonify({"ok": True, "message": "設定已儲存"})


DEFAULT_INVERTER_PARAMS = {
    "input_voltage_range": "寬範圍 (APL)",
    "input_freq_range": "寬範圍 (HI)",
    "work_mode": "太陽能優先 (SOL)",
    "machine_charge_mode": "只用太陽能 (OSO)",
    "grid_charge_current_pct": "10",
    "solar_charge_current_pct": "100",
    "bulk_charge_volt": "14.2",
    "float_charge_volt": "13.5",
    "cutoff_volt": "10.5",
    "back_to_grid_volt": "12.0",
    "back_to_inv_volt": "13.5",
    "output_volt_110": "110",
    "output_volt_220": "220",
    "grid_sensitivity": "中速 (IDE)",
    "output_freq": "60Hz",
    "fault_restart": "開啟 (TE)",
    "backlight_mode": "延時關閉 (LOD)",
    "buzzer_mode": "開啟 (AON)",
    "batt_cap_limit": "關閉 (OFF)",
    "load_limit_func": "關閉 (OFF)",
    "load_offline_alarm": "關閉 (OFF)",
    "comm_baudrate": "2400",
    "inv_output_mode": "0",
    "startup_batt_volt": "11.5",
    "low_batt_restart_volt": "13.0",
    "battery_type": "密封鉛酸 (SEL)",
    "bms_comm_switch": "關閉 (OFF)",
    "low_batt_cutoff_soc": "10",
    "back_to_grid_soc": "20",
    "back_to_inv_soc": "95",
    "low_batt_restart_soc": "50",
    "low_batt_alarm_volt": "11.0",
    "bms_protocol": "0",
    "eco_mode": "關閉 (OFF)",
}

def get_inverter_params():
    conn = get_db()
    conn.execute("CREATE TABLE IF NOT EXISTS inverter_params (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    for k, v in DEFAULT_INVERTER_PARAMS.items():
        conn.execute("INSERT OR IGNORE INTO inverter_params (key, value) VALUES (?, ?)", (k, v))
    conn.commit()
    rows = conn.execute("SELECT key, value FROM inverter_params").fetchall()
    conn.close()
    res = dict(DEFAULT_INVERTER_PARAMS)
    for r in rows:
        res[r["key"]] = r["value"]
    return res


# ================= 逆變器參數即時同步引擎 =================
VPHBQ_PARAM_MAPS = {
    "input_voltage_range": {"1": "窄範圍 (UPS)", "2": "寬範圍 (APL)"},
    "input_freq_range": {"1": "窄範圍 (LO)", "2": "寬範圍 (HI)"},
    "work_mode": {"1": "市電優先 (UTI)", "2": "太陽能優先 (SOL)", "3": "電池優先 (SBU)"},
    "machine_charge_mode": {"1": "只用市電 (01)", "2": "混合充電 (SNU)", "3": "只用太陽能 (OSO)"},
    "grid_sensitivity": {"1": "高速 (HI)", "2": "中速 (IDE)", "3": "低速 (LO)"},
    "output_freq": {"1": "50Hz", "2": "60Hz"},
    "fault_restart": {"1": "開啟 (TE)", "2": "關閉 (TD)"},
    "backlight_mode": {"1": "常亮 (LON)", "2": "常暗 (LOF)", "3": "延時關閉 (LOD)"},
    "buzzer_mode": {"1": "開啟 (AON)", "2": "關閉 (AOF)"},
    "batt_cap_limit": {"1": "關閉 (OFF)", "2": "開啟 (ON)"},
    "load_limit_func": {"1": "關閉 (OFF)", "2": "開啟 (ON)"},
    "load_offline_alarm": {"1": "關閉 (OFF)", "2": "開啟 (ON)"},
    "comm_baudrate": {"0": "2400", "1": "4800", "2": "9600"},
    "inv_output_mode": {"0": "0", "1": "1"},
    "battery_type": {
        "1": "密封鉛酸 (SEL)", "2": "膠體 (GEL)", "3": "富液 (FLD)",
        "4": "自訂 (USER)", "5": "三元鋰 (TER)", "6": "磷酸鐵鋰 (LIF)", "7": "磷酸鐵鋰2 (LFP)"
    },
    "bms_comm_switch": {"1": "關閉 (OFF)", "2": "開啟 (ON)"},
    "bms_protocol": {"0": "0", "1": "1", "2": "2", "3": "3"},
    "eco_mode": {"0": "關閉 (OFF)", "1": "開啟 (ON)"},
}

def build_csipam_cmd(param_id: int, val: int) -> str:
    hi = (val >> 8) & 0xFF
    lo = val & 0xFF
    chk = (param_id + hi + lo) & 0xFF
    raw = b"CSPA\nCSIPAM" + bytes([param_id & 0xFF, hi, lo, chk])
    return base64.b64encode(raw).decode("ascii")

# 支援 CSIPAM 遠端寫入的參數定義 ([00]~[31] 與 [ECO])
CSIPAM_PARAM_SPECS = {
    "input_voltage_range": ("enum", 0, {"窄範圍 (UPS)": 1, "寬範圍 (APL)": 2}, "[00] 輸入電壓範圍"),
    "input_freq_range": ("enum", 1, {"窄範圍 (LO)": 1, "寬範圍 (HI)": 2}, "[01] 輸入頻率範圍"),
    "work_mode": ("enum", 2, {"市電優先 (UTI)": 1, "太陽能優先 (SOL)": 2, "電池優先 (SBU)": 3}, "[02] 工作模式"),
    "machine_charge_mode": ("enum", 3, {"只用市電 (01)": 1, "混合充電 (SNU)": 2, "只用太陽能 (OSO)": 3}, "[03] 機器充電模式"),
    "grid_charge_current_pct": ("int", 4, (10, 100), "[04] 市電充電電流 (%)"),
    "solar_charge_current_pct": ("int", 5, (20, 100), "[05] 太陽能充電比例 (%)"),
    "bulk_charge_volt": ("volt10", 6, (12.0, 16.5), "[06] 強充電壓 (V)"),
    "float_charge_volt": ("volt10", 7, (12.0, 16.5), "[07] 浮充電壓 (V)"),
    "cutoff_volt": ("volt10", 8, (9.0, 13.5), "[08] 鎖機電壓 (V)"),
    "back_to_grid_volt": ("volt10", 9, (10.0, 14.5), "[09] 返回市電電壓 (V)"),
    "back_to_inv_volt": ("volt10", 10, (11.5, 15.5), "[10] 返回逆變電壓 (V)"),
    "output_volt_110": ("volt2x", 11, (100, 120), "[11] 輸出電壓 110V"),
    "output_volt_220": ("int", 11, (200, 240), "[11] 輸出電壓 220V"),
    "grid_sensitivity": ("enum", 12, {"高速 (HI)": 1, "中速 (IDE)": 2, "低速 (LO)": 3}, "[12] 市電靈敏度"),
    "output_freq": ("enum", 13, {"50Hz": 1, "60Hz": 2}, "[13] 輸出頻率"),
    "fault_restart": ("enum", 14, {"開啟 (TE)": 1, "關閉 (TD)": 2}, "[14] 故障重啟"),
    "backlight_mode": ("enum", 15, {"常亮 (LON)": 1, "常暗 (LOF)": 2, "延時關閉 (LOD)": 3}, "[15] 背光模式"),
    "buzzer_mode": ("enum", 16, {"開啟 (AON)": 1, "關閉 (AOF)": 2}, "[16] 蜂鳴器模式"),
    "batt_cap_limit": ("enum", 17, {"關閉 (OFF)": 1, "開啟 (ON)": 2}, "[17] 智慧電池保護"),
    "load_limit_func": ("enum", 18, {"關閉 (OFF)": 1, "開啟 (ON)": 2}, "[18] 變壓器過溫保護"),
    "load_offline_alarm": ("enum", 19, {"關閉 (OFF)": 1, "開啟 (ON)": 2}, "[19] 負載告警限制"),
    "comm_baudrate": ("enum", 20, {"2400": 0, "4800": 1, "9600": 2}, "[20] 通訊口波特率"),
    "inv_output_mode": ("enum", 21, {"0": 0, "1": 1}, "[21] 輸出顯示模式"),
    "startup_batt_volt": ("volt10", 22, (10.5, 12.2), "[22] 開機電池電壓 (V)"),
    "low_batt_restart_volt": ("volt10", 23, (12.0, 14.0), "[23] 低電開機恢復 (V)"),
    "battery_type": ("enum", 24, {
        "密封鉛酸 (SEL)": 1, "膠體 (GEL)": 2, "富液 (FLD)": 3,
        "自訂 (USER)": 4, "三元鋰 (TER)": 5, "磷酸鐵鋰 (LIF)": 6, "磷酸鐵鋰2 (LFP)": 7
    }, "[24] 電池類型"),
    "bms_comm_switch": ("enum", 25, {"關閉 (OFF)": 1, "開啟 (ON)": 2}, "[25] BMS 通訊開關"),
    "low_batt_cutoff_soc": ("int", 26, (5, 50), "[26] 低電鎖機 SOC (%)"),
    "back_to_grid_soc": ("int", 27, (5, 50), "[27] 返回市電 SOC (%)"),
    "back_to_inv_soc": ("int", 28, (50, 100), "[28] 返回逆變 SOC (%)"),
    "low_batt_restart_soc": ("int", 29, (30, 100), "[29] 開機恢復 SOC (%)"),
    "low_batt_alarm_volt": ("volt10", 30, (10.0, 15.5), "[30] 低電報警電壓 (V)"),
    "bms_protocol": ("enum", 31, {"0": 0, "1": 1, "2": 2, "3": 3}, "[31] 鋰電池 BMS 協議"),
    "eco_mode": ("enum", 32, {"關閉 (OFF)": 0, "開啟 (ON)": 1}, "[ECO] 節能模式"),
}

def encode_csipam_param(key: str, val_str: str):
    spec = CSIPAM_PARAM_SPECS.get(key)
    if not spec:
        return None, None
    kind, pid, rule, label = spec
    if kind == "enum":
        num = rule.get(val_str)
        if num is None:
            for k_opt, v_num in rule.items():
                if val_str == str(v_num) or (k_opt.split("(")[-1].rstrip(")") in val_str):
                    num = v_num
                    break
        if num is None:
            return None, f"{label} 選項無效：{val_str}"
        return build_csipam_cmd(pid, num), f"{label} -> {val_str}"
    if kind == "int":
        try:
            num = int(round(float(val_str)))
        except ValueError:
            return None, f"{label} 數值無效：{val_str}"
        lo, hi = rule
        if not (lo <= num <= hi):
            return None, f"{label} 超出安全範圍 ({lo}~{hi})：{num}"
        return build_csipam_cmd(pid, num), f"{label} -> {num}"
    if kind == "volt2x":
        try:
            num = int(round(float(val_str)))
        except ValueError:
            return None, f"{label} 數值無效：{val_str}"
        lo, hi = rule
        if not (lo <= num <= hi):
            return None, f"{label} 超出安全範圍 ({lo}~{hi}V)：{num}V"
        return build_csipam_cmd(pid, num * 2), f"{label} -> {num}V"
    if kind == "volt10":
        try:
            fv = float(val_str)
        except ValueError:
            return None, f"{label} 電壓無效：{val_str}"
        lo, hi = rule
        if not (lo <= fv <= hi):
            return None, f"{label} 超出安全範圍 ({lo:.1f}~{hi:.1f}V)：{fv:.1f}V"
        num = int(round(fv * 10.0))
        return build_csipam_cmd(pid, num), f"{label} -> {fv:.1f}V"
    return None, None

def sync_inverter_params_from_raw(raw_input):
    try:
        if isinstance(raw_input, (bytes, bytearray)):
            raw = bytes(raw_input)
        elif isinstance(raw_input, str):
            raw = base64.b64decode(raw_input)
        else:
            return {}
    except Exception:
        return {}

    if len(raw) < 61:
        return {}

    updates = {}
    def _map(field, val):
        m = VPHBQ_PARAM_MAPS.get(field, {})
        return m.get(str(val)) or m.get(val)

    for idx, field in ((50, "input_voltage_range"), (51, "input_freq_range"), (52, "work_mode"), (53, "machine_charge_mode")):
        mapped = _map(field, raw[idx])
        if mapped:
            updates[field] = mapped

    if 0 <= raw[54] <= 100:
        updates["grid_charge_current_pct"] = str(raw[54])
    if 0 <= raw[55] <= 100:
        updates["solar_charge_current_pct"] = str(raw[55])
    if 120 <= raw[56] <= 165:
        updates["bulk_charge_volt"] = f"{raw[56] / 10.0:.1f}"
    if 120 <= raw[57] <= 165:
        updates["float_charge_volt"] = f"{raw[57] / 10.0:.1f}"
    if 90 <= raw[58] <= 130:
        updates["cutoff_volt"] = f"{raw[58] / 10.0:.1f}"
    if 100 <= raw[59] <= 145:
        updates["back_to_grid_volt"] = f"{raw[59] / 10.0:.1f}"
    if 115 <= raw[60] <= 155:
        updates["back_to_inv_volt"] = f"{raw[60] / 10.0:.1f}"

    # 同步 [11]~[31] 與 [ECO] (raw[61..84])
    if len(raw) >= 85:
        if 200 <= raw[61] <= 240:
            updates["output_volt_220"] = str(raw[61])
            updates["output_volt_110"] = str(int(round(raw[61] / 2.0)))
        for idx, field in (
            (62, "grid_sensitivity"),
            (63, "output_freq"),
            (64, "fault_restart"),
            (65, "backlight_mode"),
            (66, "buzzer_mode"),
            (67, "batt_cap_limit"),
            (68, "load_limit_func"),
            (69, "load_offline_alarm"),
            (70, "comm_baudrate"),
            (72, "inv_output_mode"),
            (75, "battery_type"),
            (77, "bms_comm_switch"),
            (83, "bms_protocol"),
            (84, "eco_mode"),
        ):
            mapped = _map(field, raw[idx])
            if mapped:
                updates[field] = mapped
        if 105 <= raw[73] <= 122:
            updates["startup_batt_volt"] = f"{raw[73] / 10.0:.1f}"
        if 120 <= raw[74] <= 140:
            updates["low_batt_restart_volt"] = f"{raw[74] / 10.0:.1f}"
        if 5 <= raw[78] <= 50:
            updates["low_batt_cutoff_soc"] = str(raw[78])
        if 5 <= raw[79] <= 50:
            updates["back_to_grid_soc"] = str(raw[79])
        if 50 <= raw[80] <= 100:
            updates["back_to_inv_soc"] = str(raw[80])
        if 30 <= raw[81] <= 100:
            updates["low_batt_restart_soc"] = str(raw[81])
        if 100 <= raw[82] <= 155:
            updates["low_batt_alarm_volt"] = f"{raw[82] / 10.0:.1f}"

    if updates:
        now_t = time.time()
        with _pending_param_lock:
            for k in list(updates.keys()):
                pend = _pending_param_writes.get(k)
                if pend:
                    exp_val, exp_ts = pend
                    if updates[k] == exp_val or now_t >= exp_ts:
                        _pending_param_writes.pop(k, None)
                    else:
                        # 忽略 RWB1 寫入後尚未刷新快取所回報的舊值，避免覆蓋剛獲 MAPAACK 的新設定
                        updates.pop(k, None)
    if updates:
        try:
            conn = get_db()
            conn.execute("CREATE TABLE IF NOT EXISTS inverter_params (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            for k, v in updates.items():
                conn.execute("INSERT OR REPLACE INTO inverter_params (key, value) VALUES (?, ?)", (k, v))
            conn.commit()
            conn.close()
        except Exception:
            pass
    return updates

@app.route("/api/inverter_params/sync", methods=["POST"])
@login_required
def api_sync_inverter_params():
    with state_lock:
        prev_ts = latest_data.get("timestamp", 0)
    request_immediate_poll()
    fresh = False
    deadline = time.time() + 4.0
    while time.time() < deadline:
        time.sleep(0.25)
        with state_lock:
            if latest_data.get("timestamp", 0) > prev_ts:
                fresh = True
                break
    with state_lock:
        t_str = latest_data.get("time_str", "")
    return jsonify({
        "ok": True,
        "fresh": fresh,
        "time_str": t_str,
        "params": get_inverter_params()
    })

@app.route("/api/inverter_params", methods=["GET", "POST"])
@login_required
def api_inverter_params():
    if request.method == "GET":
        return jsonify({"ok": True, "params": get_inverter_params()})

    payload = request.get_json(silent=True) or {}
    updates = payload.get("params") if isinstance(payload.get("params"), dict) else payload
    action = payload.get("action", "save")
    user = session.get("username", "admin")

    if action == "reset_default":
        conn = get_db()
        conn.execute("CREATE TABLE IF NOT EXISTS inverter_params (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        for k, v in DEFAULT_INVERTER_PARAMS.items():
            conn.execute("INSERT OR REPLACE INTO inverter_params (key, value) VALUES (?, ?)", (k, v))
        conn.commit()
        conn.close()
        send_rpc_command(CMD_SOLAR_ONLY, source=user, desc="恢復逆變器控制參數預設值")
        return jsonify({"ok": True, "message": "已恢復預設參數並下發指令", "params": dict(DEFAULT_INVERTER_PARAMS)})

    cur_params = get_inverter_params()
    target_changes = {}
    # 若前端僅傳送異動欄位（<= 8 項），一律強制下發以支援失敗後重試；否則與現值比對
    force_dispatch = len(updates) <= 8
    for k, v in updates.items():
        if k in DEFAULT_INVERTER_PARAMS:
            val_str = str(v).strip()
            if force_dispatch or cur_params.get(k) != val_str:
                target_changes[k] = val_str

    # 逐一下發 CSIPAM 控制指令，並等待逆變器回覆 MAPAACK（未收到自動重試最多 3 次）
    global _rpc_batch_active
    dispatched = []
    failed = []
    errors = []
    other_changed = {}
    confirmed_db_updates = {}

    _rpc_batch_active = True
    try:
        for k, val_str in target_changes.items():
            if k in CSIPAM_PARAM_SPECS:
                ci_b64, desc = encode_csipam_param(k, val_str)
                if ci_b64:
                    ok_ack = send_rpc_command(
                        ci_b64,
                        source=user,
                        desc=f"參數設定：{desc}",
                        wait_ack=True,
                        max_retries=3,
                        ack_timeout=3.5,
                    )
                    if ok_ack:
                        dispatched.append(desc)
                        confirmed_db_updates[k] = val_str
                    else:
                        failed.append(desc)
                elif desc:
                    errors.append(desc)
            else:
                other_changed[k] = val_str
                confirmed_db_updates[k] = val_str
    finally:
        _rpc_batch_active = False

    if confirmed_db_updates:
        exp_ts = time.time() + 25.0
        with _pending_param_lock:
            for k, val_str in confirmed_db_updates.items():
                _pending_param_writes[k] = (val_str, exp_ts)
        conn = get_db()
        for k, val_str in confirmed_db_updates.items():
            conn.execute("INSERT OR REPLACE INTO inverter_params (key, value) VALUES (?, ?)", (k, val_str))
        conn.commit()
        conn.close()

    if dispatched:
        # 全部寫入獲 ACK 後，等 1.5 秒讓 RWB1 刷新快取再主動輪詢一次
        with state_lock:
            prev_ts = latest_data.get("timestamp", 0)
        time.sleep(1.5)
        request_immediate_poll()
        deadline = time.time() + 3.5
        while time.time() < deadline:
            time.sleep(0.25)
            with state_lock:
                if latest_data.get("timestamp", 0) > prev_ts:
                    break

    if other_changed:
        summary = ", ".join(f"{k}={v}" for k, v in list(other_changed.items())[:5])
        add_log(user, f"更新本機參數紀錄：{summary}")

    if errors:
        return jsonify({"ok": False, "error": "；".join(errors), "dispatched": dispatched, "failed": failed, "params": get_inverter_params()}), 400

    if failed:
        err_msg = f"以下參數重試 3 次仍未獲逆變器確認：{'、'.join(failed)}"
        if dispatched:
            err_msg += f"（已成功：{'、'.join(dispatched)}）"
        return jsonify({"ok": False, "error": err_msg, "dispatched": dispatched, "failed": failed, "params": get_inverter_params()}), 502

    msg = f"✅ 逆變器已確認寫入（{'、'.join(dispatched)}）" if dispatched else "參數已儲存"
    return jsonify({"ok": True, "message": msg, "dispatched": dispatched, "params": get_inverter_params()})

@app.route("/api/change_password", methods=["POST"])
@login_required
def api_change_password():
    payload = request.get_json(silent=True) or {}
    old_pw = payload.get("old_password", "")
    new_pw = payload.get("new_password", "")
    if len(new_pw) < 8:
        return jsonify({"ok": False, "error": "新密碼長度至少需 8 碼"}), 400

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not user or not check_password_hash(user["password_hash"], old_pw):
        conn.close()
        return jsonify({"ok": False, "error": "原密碼錯誤"}), 400

    new_hash = generate_password_hash(new_pw)
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user["id"]))
    conn.commit()
    conn.close()
    new_csrf = secrets.token_hex(32)
    session["pw_sig"] = _calc_pw_sig(new_hash)
    session["csrf_token"] = new_csrf
    add_log(user["username"], "已修改登入密碼")
    return jsonify({"ok": True, "message": "密碼已更新", "csrf_token": new_csrf})


# ================= PWA Service Worker 與唯讀桌面小工具 API =================
import hmac as _hmac

def _get_widget_token():
    p = os.path.join(BASE_DIR, ".widget_token")
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            return f.read().strip()
    return ""

@app.route("/pwa-icon-<int:size>.png")
def pwa_icon(size):
    fname = "icon-512.png" if size >= 512 else "icon-192.png"
    fpath = os.path.join(BASE_DIR, "static", fname)
    with open(fpath, "rb") as f:
        return app.response_class(f.read(), mimetype="image/png")

@app.route("/sw.js")
def pwa_sw():
    js = (
        "self.addEventListener('install', e => self.skipWaiting());\n"
        "self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));\n"
        "self.addEventListener('fetch', e => e.respondWith(fetch(e.request)));\n"
    )
    resp = app.response_class(js, mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/api/widget")
def api_widget():
    expected = _get_widget_token()
    provided = (request.args.get("token") or request.headers.get("X-Widget-Token") or "").strip()
    if not expected or not _hmac.compare_digest(provided, expected):
        ip = _get_client_ip()
        if _record_rate_hit(f"widget:{ip}", limit=15, window=300):
            return jsonify({"ok": False, "error": "Too many failed attempts"}), 429
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    with state_lock:
        d = dict(latest_data)

    # 彈性讀取太陽能功率（相容不同欄位命名或以電壓×電流換算）
    pv_w = 0.0
    for k in ("pv_power", "solar_power", "pv_w", "solar_w", "est_pv_w", "pv_input_power"):
        if d.get(k) not in (None, ""):
            try:
                pv_w = float(d[k])
                break
            except (TypeError, ValueError):
                pass
    if pv_w == 0.0 and d.get("pv_voltage") and d.get("pv_current"):
        try:
            pv_w = float(d["pv_voltage"]) * float(d["pv_current"])
        except (TypeError, ValueError):
            pass

    load_w = float(d.get("est_output_w") or d.get("output_power") or 0.0)
    soc = float(d.get("battery_soc") or 0.0)
    batt_v = float(d.get("battery_voltage") or 0.0)
    t_str = str(d.get("time_str") or "")
    hhmm = t_str[-8:-3] if len(t_str) >= 8 else t_str

    payload = {
        "ok": True,
        "pv_w": round(pv_w, 0),
        "load_w": round(load_w, 0),
        "soc": round(soc, 0),
        "batt_v": round(batt_v, 1),
        "time": t_str
    }

    if request.args.get("format") == "text":
        txt = (
            f"☀️ 太陽能: {payload['pv_w']:.0f} W\n"
            f"🏠 家電負載: {payload['load_w']:.0f} W\n"
            f"🔋 電池: {payload['soc']:.0f}% ({payload['batt_v']:.1f}V)  {hhmm}"
        )
        return app.response_class(txt, mimetype="text/plain; charset=utf-8")
    return jsonify(payload)


# ================= 擴充功能：報表彙總、HA/餘電分流、參數設定檔、審計日誌、自動備份 =================
CO2_KG_PER_KWH = 0.494  # 台灣台電電力排碳係數 (kg CO2e/kWh)
_MQTT_TOPIC_RE = re.compile(r"^[A-Za-z0-9_/-]{1,80}$")
_BACKUP_FILE_RE = re.compile(r"^solar_data_\d{8}_\d{6}\.db\.gz$")

_ha_discovery_published = False
_ha_last_state_ts = 0.0
_summary_lock = threading.Lock()
_backup_lock = threading.Lock()
_last_auto_backup_date = ""

surplus_runtime = {
    "active": False,
    "surplus_w": 0.0,
    "text": "未啟用",
    "last_switch": "",
}
_surplus_on_hits = 0
_surplus_off_hits = 0
_surplus_last_toggle_ts = 0.0


def _is_safe_mqtt_topic(topic):
    t = str(topic or "").strip()
    if not t or t.startswith("/") or t.endswith("/") or "//" in t:
        return False
    return bool(_MQTT_TOPIC_RE.match(t))


def _csv_safe_cell(val):
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def refresh_daily_summary(days=31):
    """將 telemetry 明細依本機日期彙總寫入永久 daily_summary 資料表。"""
    with _summary_lock:
        cfg = get_all_settings()
        now_dt = datetime.datetime.now()
        start_dt = (now_dt - datetime.timedelta(days=max(1, int(days)) - 1)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        since_ts = int(start_dt.timestamp())
        conn = get_db()
        rows = conn.execute(
            "SELECT ts, pv_power, battery_soc FROM telemetry WHERE ts >= ? ORDER BY ts ASC",
            (since_ts,)
        ).fetchall()

        buckets = {}
        prev_ts = None
        prev_day = None
        prev_pv = 0.0
        for r in rows:
            ts = int(r["ts"])
            pv_w = max(0.0, float(r["pv_power"] or 0.0))
            soc = float(r["battery_soc"] or 0.0)
            day_str = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
            b = buckets.get(day_str)
            if b is None:
                b = {"pv_kwh": 0.0, "saved_ntd": 0.0, "peak_pv_w": 0.0, "soc_sum": 0.0, "cnt": 0}
                buckets[day_str] = b
            b["cnt"] += 1
            b["soc_sum"] += soc
            if pv_w > b["peak_pv_w"]:
                b["peak_pv_w"] = pv_w
            if prev_ts is not None and prev_day == day_str:
                dt = ts - prev_ts
                if 0 < dt <= 600:
                    avg_w = (prev_pv + pv_w) * 0.5
                    if avg_w > 5.0:
                        dk = avg_w * (dt / 3600000.0)
                        rate, _ = _get_tariff_rate_at(ts, cfg)
                        b["pv_kwh"] += dk
                        b["saved_ntd"] += dk * rate
            prev_ts = ts
            prev_day = day_str
            prev_pv = pv_w

        now_ts = int(time.time())
        for day_str, b in buckets.items():
            pv_kwh = round(b["pv_kwh"], 3)
            saved_ntd = round(b["saved_ntd"], 2)
            co2_kg = round(pv_kwh * CO2_KG_PER_KWH, 3)
            avg_soc = round(b["soc_sum"] / b["cnt"], 1) if b["cnt"] > 0 else 0.0
            conn.execute(
                """
                INSERT INTO daily_summary (date, pv_kwh, saved_ntd, co2_kg, peak_pv_w, avg_soc, sample_count, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date) DO UPDATE SET
                    pv_kwh=excluded.pv_kwh,
                    saved_ntd=excluded.saved_ntd,
                    co2_kg=excluded.co2_kg,
                    peak_pv_w=excluded.peak_pv_w,
                    avg_soc=excluded.avg_soc,
                    sample_count=excluded.sample_count,
                    updated_at=excluded.updated_at
                """,
                (day_str, pv_kwh, saved_ntd, co2_kg, round(b["peak_pv_w"], 1), avg_soc, b["cnt"], now_ts)
            )
        conn.commit()
        conn.close()


@app.route("/api/reports/summary")
@login_required
def api_reports_summary():
    mode = (request.args.get("mode") or "daily").strip().lower()
    if mode not in ("daily", "monthly", "yearly"):
        mode = "daily"
    try:
        refresh_daily_summary(days=2)
    except Exception:
        pass

    cfg = get_all_settings()
    try:
        install_cost = max(0.0, float(cfg.get("system_install_cost_ntd", "0") or 0.0))
    except ValueError:
        install_cost = 0.0

    conn = get_db()
    all_row = conn.execute(
        "SELECT COALESCE(SUM(pv_kwh), 0) AS pv, COALESCE(SUM(saved_ntd), 0) AS saved, "
        "COALESCE(SUM(co2_kg), 0) AS co2, COUNT(*) AS days FROM daily_summary"
    ).fetchone()

    if mode == "daily":
        rows = conn.execute(
            "SELECT date AS label, pv_kwh, saved_ntd, co2_kg, peak_pv_w, avg_soc "
            "FROM daily_summary ORDER BY date DESC LIMIT 30"
        ).fetchall()
        rows = list(reversed(rows))
    elif mode == "monthly":
        rows = conn.execute(
            "SELECT substr(date, 1, 7) AS label, ROUND(SUM(pv_kwh), 2) AS pv_kwh, "
            "ROUND(SUM(saved_ntd), 1) AS saved_ntd, ROUND(SUM(co2_kg), 2) AS co2_kg, "
            "ROUND(MAX(peak_pv_w), 1) AS peak_pv_w, ROUND(AVG(avg_soc), 1) AS avg_soc "
            "FROM daily_summary GROUP BY substr(date, 1, 7) ORDER BY label DESC LIMIT 12"
        ).fetchall()
        rows = list(reversed(rows))
    else:
        rows = conn.execute(
            "SELECT substr(date, 1, 4) AS label, ROUND(SUM(pv_kwh), 2) AS pv_kwh, "
            "ROUND(SUM(saved_ntd), 1) AS saved_ntd, ROUND(SUM(co2_kg), 2) AS co2_kg, "
            "ROUND(MAX(peak_pv_w), 1) AS peak_pv_w, ROUND(AVG(avg_soc), 1) AS avg_soc "
            "FROM daily_summary GROUP BY substr(date, 1, 4) ORDER BY label ASC"
        ).fetchall()
    conn.close()

    items = [dict(r) for r in rows]
    period_pv = round(sum(float(x["pv_kwh"] or 0) for x in items), 2)
    period_saved = round(sum(float(x["saved_ntd"] or 0) for x in items), 1)
    period_co2 = round(sum(float(x["co2_kg"] or 0) for x in items), 2)
    all_pv = round(float(all_row["pv"] or 0), 2)
    all_saved = round(float(all_row["saved"] or 0), 1)
    all_co2 = round(float(all_row["co2"] or 0), 2)
    payback_pct = round(min(100.0, (all_saved / install_cost) * 100.0), 2) if install_cost > 0 else None

    return jsonify({
        "ok": True,
        "mode": mode,
        "items": items,
        "totals": {
            "period_pv_kwh": period_pv,
            "period_saved_ntd": period_saved,
            "period_co2_kg": period_co2,
            "all_time_pv_kwh": all_pv,
            "all_time_saved_ntd": all_saved,
            "all_time_co2_kg": all_co2,
            "recorded_days": int(all_row["days"] or 0),
            "system_install_cost_ntd": install_cost,
            "payback_pct": payback_pct,
        },
    })


@app.route("/api/reports/export.csv")
@login_required
def api_reports_export_csv():
    exp_type = (request.args.get("type") or "daily").strip().lower()
    user = session.get("username", "admin")
    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM for Excel
    writer = csv.writer(buf)
    conn = get_db()

    if exp_type == "telemetry":
        try:
            days = max(1, min(30, int(request.args.get("days", "7"))))
        except ValueError:
            days = 7
        since_ts = int(time.time()) - days * 86400
        rows = conn.execute(
            "SELECT ts, pv_voltage, pv_current, pv_power, battery_voltage, battery_soc, usable_kwh, "
            "grid_voltage, output_voltage, inv_charge_current, ctrl_charge_current, load_percent, "
            "est_output_w, inv_temp, ctrl_temp FROM telemetry WHERE ts >= ? ORDER BY ts ASC",
            (since_ts,)
        ).fetchall()
        writer.writerow([
            "Time", "PV_V", "PV_A", "PV_W", "Batt_V", "Batt_SOC_%", "Usable_kWh",
            "Grid_V", "Out_V", "Grid_Input_A", "Solar_Chg_A", "Load_%", "Est_Output_W",
            "Inv_Temp_C", "Ctrl_Temp_C"
        ])
        for r in rows:
            t_str = datetime.datetime.fromtimestamp(int(r["ts"])).strftime("%Y-%m-%d %H:%M:%S")
            writer.writerow([
                _csv_safe_cell(t_str), r["pv_voltage"], r["pv_current"], r["pv_power"],
                r["battery_voltage"], r["battery_soc"], r["usable_kwh"], r["grid_voltage"],
                r["output_voltage"], r["inv_charge_current"], r["ctrl_charge_current"],
                r["load_percent"], r["est_output_w"], r["inv_temp"], r["ctrl_temp"]
            ])
        fname = f"solar_telemetry_{days}d_{datetime.datetime.now().strftime('%Y%m%d')}.csv"
    else:
        try:
            refresh_daily_summary(days=2)
        except Exception:
            pass
        rows = conn.execute(
            "SELECT date, pv_kwh, saved_ntd, co2_kg, peak_pv_w, avg_soc, sample_count "
            "FROM daily_summary ORDER BY date DESC"
        ).fetchall()
        writer.writerow(["Date", "PV_kWh", "Saved_NTD", "CO2_Reduced_kg", "Peak_PV_W", "Avg_SOC_%", "Samples"])
        for r in rows:
            writer.writerow([
                _csv_safe_cell(r["date"]), r["pv_kwh"], r["saved_ntd"], r["co2_kg"],
                r["peak_pv_w"], r["avg_soc"], r["sample_count"]
            ])
        fname = f"solar_daily_report_{datetime.datetime.now().strftime('%Y%m%d')}.csv"

    conn.close()
    add_audit_log(user, "system", f"匯出 CSV 報表 ({fname})")
    resp = app.response_class(buf.getvalue(), mimetype="text/csv; charset=utf-8")
    resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
    return resp


# -------- Home Assistant MQTT Auto-Discovery --------
HA_SENSORS = [
    ("pv_power", "Solar PV Power", "W", "power", "measurement", "mdi:solar-power"),
    ("today_pv_kwh", "Solar Today Energy", "kWh", "energy", "total_increasing", "mdi:solar-power-variant"),
    ("est_potential_pv_wh", "Solar Potential Power", "W", "power", "measurement", "mdi:weather-sunny"),
    ("pv_voltage", "Solar PV Voltage", "V", "voltage", "measurement", "mdi:flash"),
    ("pv_current", "Solar PV Current", "A", "current", "measurement", "mdi:current-dc"),
    ("battery_soc", "Battery SOC", "%", "battery", "measurement", "mdi:battery"),
    ("battery_voltage", "Battery Voltage", "V", "voltage", "measurement", "mdi:battery-charging"),
    ("usable_kwh", "Battery Usable Energy", "kWh", "energy_storage", "measurement", "mdi:battery-high"),
    ("est_output_w", "Home Load Power", "W", "power", "measurement", "mdi:home-lightning-bolt"),
    ("load_percent", "Inverter Load", "%", None, "measurement", "mdi:gauge"),
    ("grid_voltage", "AC Grid Voltage", "V", "voltage", "measurement", "mdi:transmission-tower"),
    ("inv_charge_current", "AC Grid Input Current", "A", "current", "measurement", "mdi:current-ac"),
    ("ctrl_charge_current", "Solar Charge Current", "A", "current", "measurement", "mdi:solar-panel"),
    ("mppt_eff", "MPPT Efficiency", "%", None, "measurement", "mdi:chart-line"),
    ("inv_temp", "Inverter Temperature", "°C", "temperature", "measurement", "mdi:thermometer"),
    ("ctrl_temp", "Controller Temperature", "°C", "temperature", "measurement", "mdi:thermometer"),
    ("work_mode", "Work Mode", None, None, None, "mdi:cog"),
]


def publish_ha_discovery(cfg=None, force=False):
    global _ha_discovery_published
    if cfg is None:
        cfg = get_all_settings()
    if cfg.get("ha_discovery_enabled", "0") != "1":
        return False
    if mqtt_client is None:
        return False
    if _ha_discovery_published and not force:
        return True
    prefix = (cfg.get("ha_discovery_prefix") or "homeassistant").strip()
    state_topic = (cfg.get("ha_state_topic") or "solar_hijack/state").strip()
    if not _is_safe_mqtt_topic(prefix) or not _is_safe_mqtt_topic(state_topic):
        return False
    avail_topic = state_topic.rsplit("/", 1)[0] + "/availability" if "/" in state_topic else "solar_hijack/availability"
    device_info = {
        "identifiers": ["solar_station_hijack"],
        "name": "Solar Station (GPLX6.3K)",
        "manufacturer": "GPLX / RWB1",
        "model": "GPLX6.3K Local Monitor",
    }
    for key, name, unit, dev_cls, state_cls, icon in HA_SENSORS:
        disc_topic = f"{prefix}/sensor/solar_hijack_{key}/config"
        payload = {
            "name": name,
            "unique_id": f"solar_hijack_{key}",
            "state_topic": state_topic,
            "availability_topic": avail_topic,
            "value_template": "{{ value_json." + key + " }}",
            "icon": icon,
            "device": device_info,
        }
        if unit:
            payload["unit_of_measurement"] = unit
        if dev_cls:
            payload["device_class"] = dev_cls
        if state_cls:
            payload["state_class"] = state_cls
        mqtt_client.publish(disc_topic, json.dumps(payload, ensure_ascii=False), qos=1, retain=True)
    mqtt_client.publish(avail_topic, "online", qos=1, retain=True)
    _ha_discovery_published = True
    return True


def publish_ha_state(data=None, cfg=None):
    global _ha_last_state_ts
    now_ts = time.time()
    if now_ts - _ha_last_state_ts < 5.0:
        return
    if cfg is None:
        cfg = get_all_settings()
    if cfg.get("ha_discovery_enabled", "0") != "1" or mqtt_client is None:
        return
    if not _ha_discovery_published:
        publish_ha_discovery(cfg, force=False)
    state_topic = (cfg.get("ha_state_topic") or "solar_hijack/state").strip()
    if not _is_safe_mqtt_topic(state_topic):
        return
    if data is None:
        with state_lock:
            data = dict(latest_data)
    today_kwh, est_wh, mppt_eff = compute_today_pv_and_potential(data, cfg)
    state_payload = {
        "pv_power": data.get("pv_power", 0),
        "today_pv_kwh": today_kwh,
        "est_potential_pv_wh": est_wh,
        "pv_voltage": data.get("pv_voltage", 0),
        "pv_current": data.get("pv_current", 0),
        "battery_soc": data.get("battery_soc", 0),
        "battery_voltage": data.get("battery_voltage", 0),
        "usable_kwh": data.get("usable_kwh", 0),
        "est_output_w": data.get("est_output_w", 0),
        "load_percent": data.get("load_percent", 0),
        "grid_voltage": data.get("grid_voltage", 0),
        "inv_charge_current": data.get("inv_charge_current", 0),
        "ctrl_charge_current": data.get("ctrl_charge_current", 0),
        "mppt_eff": mppt_eff,
        "inv_temp": data.get("inv_temp", 0),
        "ctrl_temp": data.get("ctrl_temp", 0),
        "work_mode": data.get("work_mode", ""),
    }
    mqtt_client.publish(state_topic, json.dumps(state_payload, ensure_ascii=False), qos=0, retain=False)
    _ha_last_state_ts = now_ts


@app.route("/api/ha/publish", methods=["POST"])
@login_required
def api_ha_publish():
    cfg = get_all_settings()
    if cfg.get("ha_discovery_enabled", "0") != "1":
        return jsonify({"ok": False, "error": "請先啟用 Home Assistant MQTT 自動探索並儲存設定"}), 400
    ok = publish_ha_discovery(cfg, force=True)
    if ok:
        global _ha_last_state_ts
        _ha_last_state_ts = 0.0
        publish_ha_state(cfg=cfg)
        add_audit_log(session.get("username", "admin"), "system", "手動發布 Home Assistant MQTT 探索封包")
        return jsonify({"ok": True, "message": "已成功發布 Home Assistant 探索設定與即時狀態"})
    return jsonify({"ok": False, "error": "MQTT 尚未連線或主題格式不正確"}), 500


# -------- 太陽能餘電自動分流 (PV Surplus Diversion) --------
def _publish_surplus_mqtt(cfg, turn_on, actor="餘電分流", reason=""):
    topic = (cfg.get("surplus_mqtt_topic") or "").strip()
    if not _is_safe_mqtt_topic(topic) or mqtt_client is None:
        return False
    payload = (cfg.get("surplus_payload_on") or "ON") if turn_on else (cfg.get("surplus_payload_off") or "OFF")
    mqtt_client.publish(topic, payload, qos=1, retain=False)
    state_word = "開啟 (ON)" if turn_on else "關閉 (OFF)"
    add_log(actor, f"餘電分流 {state_word} → {topic} ({payload}){('｜' + reason) if reason else ''}")
    return True


def evaluate_pv_surplus(cfg):
    global surplus_runtime, _surplus_on_hits, _surplus_off_hits, _surplus_last_toggle_ts
    if cfg.get("surplus_enabled", "0") != "1":
        _surplus_on_hits = 0
        _surplus_off_hits = 0
        surplus_runtime = {
            "active": False,
            "surplus_w": 0.0,
            "text": "未啟用",
            "last_switch": surplus_runtime.get("last_switch", ""),
        }
        return

    with state_lock:
        data = dict(latest_data)
    now_ts = time.time()
    is_online = data.get("timestamp", 0) > 0 and (now_ts - data.get("timestamp", 0)) < 300
    _, est_wh, _ = compute_today_pv_and_potential(data, cfg)
    pv_w = float(data.get("pv_power", 0) or 0)
    pv_v = float(data.get("pv_voltage", 0) or 0)
    soc = float(data.get("battery_soc", 0) or 0)
    surplus_w = round(max(0.0, float(est_wh) - pv_w), 0)

    try:
        min_soc = float(cfg.get("surplus_min_soc", "92"))
    except ValueError:
        min_soc = 92.0
    try:
        on_w = float(cfg.get("surplus_on_w", "400"))
    except ValueError:
        on_w = 400.0
    try:
        off_w = float(cfg.get("surplus_off_w", "100"))
    except ValueError:
        off_w = 100.0
    try:
        hold_sec = max(30, int(float(cfg.get("surplus_hold_sec", "180"))))
    except ValueError:
        hold_sec = 180

    active = bool(surplus_runtime.get("active", False))
    since_toggle = now_ts - _surplus_last_toggle_ts

    if not active:
        if is_online and pv_v >= 60.0 and soc >= min_soc and surplus_w >= on_w:
            _surplus_on_hits += 1
            if _surplus_on_hits >= 2 and since_toggle >= hold_sec:
                if _publish_surplus_mqtt(cfg, True, reason=f"餘電 {surplus_w:.0f}W ≥ {on_w:.0f}W, SOC {soc:.0f}%"):
                    active = True
                    _surplus_last_toggle_ts = now_ts
                    _surplus_on_hits = 0
                    surplus_runtime["last_switch"] = datetime.datetime.now().strftime("%H:%M:%S")
        else:
            _surplus_on_hits = 0
    else:
        urgent_off = (not is_online) or (pv_v < 45.0) or (soc <= min_soc - 5.0)
        low_surplus = surplus_w <= off_w
        if urgent_off:
            if _publish_surplus_mqtt(cfg, False, reason=f"安全關閉 (SOC {soc:.0f}%, PV {pv_v:.0f}V)"):
                active = False
                _surplus_last_toggle_ts = now_ts
                _surplus_off_hits = 0
                surplus_runtime["last_switch"] = datetime.datetime.now().strftime("%H:%M:%S")
        elif low_surplus:
            _surplus_off_hits += 1
            if _surplus_off_hits >= 2 and since_toggle >= hold_sec:
                if _publish_surplus_mqtt(cfg, False, reason=f"餘電降至 {surplus_w:.0f}W ≤ {off_w:.0f}W"):
                    active = False
                    _surplus_last_toggle_ts = now_ts
                    _surplus_off_hits = 0
                    surplus_runtime["last_switch"] = datetime.datetime.now().strftime("%H:%M:%S")
        else:
            _surplus_off_hits = 0

    status_txt = (
        f"餘電分流運作中 ON（估計餘電 {surplus_w:.0f}W｜SOC {soc:.0f}%）"
        if active
        else f"待機監測中 OFF（估計餘電 {surplus_w:.0f}W / 門檻 ≥{on_w:.0f}W 且 SOC≥{min_soc:.0f}%）"
    )
    surplus_runtime = {
        "active": active,
        "surplus_w": surplus_w,
        "text": status_txt,
        "last_switch": surplus_runtime.get("last_switch", ""),
    }


@app.route("/api/surplus/test", methods=["POST"])
@login_required
def api_surplus_test():
    payload = request.get_json(silent=True) or {}
    turn_on = str(payload.get("state", "on")).lower() in ("on", "1", "true")
    cfg = get_all_settings()
    topic = (cfg.get("surplus_mqtt_topic") or "").strip()
    if not _is_safe_mqtt_topic(topic):
        return jsonify({"ok": False, "error": "餘電分流 MQTT 主題無效，請先設定並儲存"}), 400
    user = session.get("username", "admin")
    ok = _publish_surplus_mqtt(cfg, turn_on, actor=user, reason="手動測試觸發")
    if ok:
        return jsonify({"ok": True, "message": f"已送出測試指令 ({'ON' if turn_on else 'OFF'}) 至 {topic}"})
    return jsonify({"ok": False, "error": "MQTT 尚未連線"}), 500


# -------- 逆變器參數情境設定檔 (Presets) --------
@app.route("/api/param_presets", methods=["GET", "POST"])
@login_required
def api_param_presets():
    if request.method == "GET":
        conn = get_db()
        rows = conn.execute(
            "SELECT id, name, params_json, created_at, updated_at FROM param_presets ORDER BY updated_at DESC"
        ).fetchall()
        conn.close()
        presets = []
        for r in rows:
            try:
                p = json.loads(r["params_json"])
            except Exception:
                p = {}
            presets.append({
                "id": r["id"],
                "name": r["name"],
                "params": p,
                "updated_at": datetime.datetime.fromtimestamp(int(r["updated_at"])).strftime("%Y-%m-%d %H:%M"),
            })
        return jsonify({"ok": True, "presets": presets})

    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name") or "").strip()
    if not name or len(name) > 40:
        return jsonify({"ok": False, "error": "設定檔名稱不可為空且須在 40 字內"}), 400
    raw_params = payload.get("params")
    if not isinstance(raw_params, dict) or not raw_params:
        raw_params = get_inverter_params()
    clean_params = {k: str(v).strip() for k, v in raw_params.items() if k in DEFAULT_INVERTER_PARAMS}
    if not clean_params:
        return jsonify({"ok": False, "error": "無有效參數可儲存"}), 400

    now_ts = int(time.time())
    conn = get_db()
    cnt = conn.execute("SELECT COUNT(*) FROM param_presets").fetchone()[0]
    exists = conn.execute("SELECT id FROM param_presets WHERE name = ?", (name,)).fetchone()
    if not exists and cnt >= 20:
        conn.close()
        return jsonify({"ok": False, "error": "最多可儲存 20 組情境設定檔，請先刪除舊項目"}), 400
    conn.execute(
        """
        INSERT INTO param_presets (name, params_json, created_at, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET params_json=excluded.params_json, updated_at=excluded.updated_at
        """,
        (name, json.dumps(clean_params, ensure_ascii=False), now_ts, now_ts)
    )
    conn.commit()
    conn.close()
    add_audit_log(session.get("username", "admin"), "params", f"儲存逆變器情境設定檔「{name}」({len(clean_params)} 項參數)")
    return jsonify({"ok": True, "message": f"已儲存設定檔「{name}」"})


@app.route("/api/param_presets/<int:pid>", methods=["DELETE"])
@login_required
def api_param_preset_delete(pid):
    conn = get_db()
    row = conn.execute("SELECT name FROM param_presets WHERE id = ?", (pid,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"ok": False, "error": "找不到指定設定檔"}), 404
    conn.execute("DELETE FROM param_presets WHERE id = ?", (pid,))
    conn.commit()
    conn.close()
    add_audit_log(session.get("username", "admin"), "params", f"刪除逆變器情境設定檔「{row['name']}」")
    return jsonify({"ok": True, "message": f"已刪除設定檔「{row['name']}」"})


@app.route("/api/param_presets/<int:pid>/apply", methods=["POST"])
@login_required
def api_param_preset_apply(pid):
    conn = get_db()
    row = conn.execute("SELECT name, params_json FROM param_presets WHERE id = ?", (pid,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"ok": False, "error": "找不到指定設定檔"}), 404
    try:
        preset_params = json.loads(row["params_json"])
    except Exception:
        return jsonify({"ok": False, "error": "設定檔格式損毀"}), 400

    user = session.get("username", "admin")
    cur_params = get_inverter_params()
    target_changes = {}
    for k, v in preset_params.items():
        # 安全保護：套用設定檔時永遠略過 [20] 波特率以免中斷通訊
        if k in ("baud_rate", "comm_baudrate"):
            continue
        if k in DEFAULT_INVERTER_PARAMS:
            val_str = str(v).strip()
            if cur_params.get(k) != val_str:
                target_changes[k] = val_str

    if not target_changes:
        return jsonify({"ok": True, "message": f"機器目前參數與「{row['name']}」完全一致，無需寫入", "params": cur_params})

    global _rpc_batch_active
    dispatched, failed, errors = [], [], []
    confirmed_db_updates = {}
    _rpc_batch_active = True
    try:
        for k, val_str in target_changes.items():
            if k in CSIPAM_PARAM_SPECS:
                ci_b64, desc = encode_csipam_param(k, val_str)
                if ci_b64:
                    ok_ack = send_rpc_command(
                        ci_b64, source=user, desc=f"套用設定檔「{row['name']}」：{desc}",
                        wait_ack=True, max_retries=3, ack_timeout=3.5
                    )
                    if ok_ack:
                        dispatched.append(desc)
                        confirmed_db_updates[k] = val_str
                    else:
                        failed.append(desc)
                elif desc:
                    errors.append(desc)
    finally:
        _rpc_batch_active = False

    if confirmed_db_updates:
        exp_ts = time.time() + 25.0
        with _pending_param_lock:
            for k, val_str in confirmed_db_updates.items():
                _pending_param_writes[k] = (val_str, exp_ts)
        conn = get_db()
        for k, val_str in confirmed_db_updates.items():
            conn.execute("INSERT OR REPLACE INTO inverter_params (key, value) VALUES (?, ?)", (k, val_str))
        conn.commit()
        conn.close()
        time.sleep(1.5)
        request_immediate_poll()

    if failed or errors:
        err_parts = errors + ([f"寫入未確認：{'、'.join(failed)}"] if failed else [])
        add_audit_log(user, "params", f"套用設定檔「{row['name']}」部分失敗：{'；'.join(err_parts)}", status="warn")
        return jsonify({"ok": False, "error": "；".join(err_parts), "params": get_inverter_params()}), 502

    add_audit_log(user, "params", f"成功套用設定檔「{row['name']}」（共寫入 {len(dispatched)} 項變更）")
    return jsonify({
        "ok": True,
        "message": f"✅ 已套用「{row['name']}」（寫入 {len(dispatched)} 項變更：{'、'.join(dispatched[:6])}）",
        "params": get_inverter_params()
    })


@app.route("/api/param_presets/import", methods=["POST"])
@login_required
def api_param_presets_import():
    if _record_rate_hit(f"preset_imp:{_get_client_ip()}", limit=10, window=60):
        return jsonify({"ok": False, "error": "匯入過於頻繁，請稍後再試"}), 429
    payload = request.get_json(silent=True) or {}
    items = payload.get("presets")
    if not isinstance(items, list) or not items:
        return jsonify({"ok": False, "error": "匯入格式無效，須包含 presets 陣列"}), 400
    now_ts = int(time.time())
    imported = 0
    conn = get_db()
    for item in items[:20]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()[:40]
        params = item.get("params")
        if not name or not isinstance(params, dict):
            continue
        clean_p = {k: str(v).strip() for k, v in params.items() if k in DEFAULT_INVERTER_PARAMS and k not in ("baud_rate", "comm_baudrate")}
        if not clean_p:
            continue
        conn.execute(
            """
            INSERT INTO param_presets (name, params_json, created_at, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET params_json=excluded.params_json, updated_at=excluded.updated_at
            """,
            (name, json.dumps(clean_p, ensure_ascii=False), now_ts, now_ts)
        )
        imported += 1
    conn.commit()
    conn.close()
    add_audit_log(session.get("username", "admin"), "params", f"匯入 {imported} 組逆變器情境設定檔")
    return jsonify({"ok": True, "message": f"已匯入 {imported} 組設定檔"})


# -------- 系統操作與切換審計日誌 (Audit Log) --------
@app.route("/api/audit_logs")
@login_required
def api_audit_logs():
    cat = (request.args.get("category") or "").strip()
    try:
        limit = max(10, min(200, int(request.args.get("limit", "60"))))
    except ValueError:
        limit = 60
    conn = get_db()
    if cat and cat in ("mode", "params", "surplus", "inverter", "system"):
        rows = conn.execute(
            "SELECT id, ts, actor, category, detail, status FROM audit_logs WHERE category = ? ORDER BY id DESC LIMIT ?",
            (cat, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, ts, actor, category, detail, status FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
    conn.close()
    items = []
    for r in rows:
        items.append({
            "id": r["id"],
            "time_str": datetime.datetime.fromtimestamp(int(r["ts"])).strftime("%m-%d %H:%M:%S"),
            "actor": r["actor"],
            "category": r["category"],
            "detail": r["detail"],
            "status": r["status"],
        })
    return jsonify({"ok": True, "logs": items})


# -------- 資料庫自動定時備份與下載 --------
def create_db_backup(actor="系統排程"):
    with _backup_lock:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        try:
            os.chmod(BACKUP_DIR, 0o700)
        except OSError:
            pass
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        tmp_db = os.path.join(BACKUP_DIR, f".tmp_{stamp}.db")
        out_gz = os.path.join(BACKUP_DIR, f"solar_data_{stamp}.db.gz")
        src_conn = sqlite3.connect(DB_PATH, timeout=20)
        dst_conn = sqlite3.connect(tmp_db)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        with open(tmp_db, "rb") as f_in, gzip.open(out_gz, "wb", compresslevel=6) as f_out:
            while True:
                chunk = f_in.read(65536)
                if not chunk:
                    break
                f_out.write(chunk)
        try:
            os.remove(tmp_db)
        except OSError:
            pass
        try:
            os.chmod(out_gz, 0o600)
        except OSError:
            pass

        # 僅保留最近 7 份備份檔
        files = sorted(
            [f for f in os.listdir(BACKUP_DIR) if _BACKUP_FILE_RE.match(f)],
            reverse=True
        )
        for old_f in files[7:]:
            try:
                os.remove(os.path.join(BACKUP_DIR, old_f))
            except OSError:
                pass

        size_kb = round(os.path.getsize(out_gz) / 1024.0, 1)
        fname = os.path.basename(out_gz)
        add_audit_log(actor, "system", f"建立資料庫備份 {fname} ({size_kb} KB)")
        return fname, size_kb


def maybe_run_daily_backup():
    global _last_auto_backup_date
    now_dt = datetime.datetime.now()
    today_s = now_dt.strftime("%Y-%m-%d")
    if _last_auto_backup_date == today_s:
        return
    if now_dt.hour < 3 or (now_dt.hour == 3 and now_dt.minute < 30):
        return
    today_prefix = f"solar_data_{now_dt.strftime('%Y%m%d')}_"
    if os.path.isdir(BACKUP_DIR):
        for f in os.listdir(BACKUP_DIR):
            if f.startswith(today_prefix) and _BACKUP_FILE_RE.match(f):
                _last_auto_backup_date = today_s
                return
    create_db_backup(actor="自動備份")
    _last_auto_backup_date = today_s


@app.route("/api/backups")
@login_required
def api_backups_list():
    items = []
    if os.path.isdir(BACKUP_DIR):
        files = sorted(
            [f for f in os.listdir(BACKUP_DIR) if _BACKUP_FILE_RE.match(f)],
            reverse=True
        )
        for f in files:
            p = os.path.join(BACKUP_DIR, f)
            st = os.stat(p)
            items.append({
                "filename": f,
                "size_kb": round(st.st_size / 1024.0, 1),
                "mtime": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            })
    return jsonify({"ok": True, "backups": items})


@app.route("/api/backups/create", methods=["POST"])
@login_required
def api_backups_create():
    if _record_rate_hit(f"bak_create:{_get_client_ip()}", limit=3, window=60):
        return jsonify({"ok": False, "error": "備份請求過於頻繁，請 1 分鐘後再試"}), 429
    user = session.get("username", "admin")
    try:
        fname, size_kb = create_db_backup(actor=user)
        return jsonify({"ok": True, "filename": fname, "size_kb": size_kb, "message": f"備份成功：{fname} ({size_kb} KB)"})
    except Exception as e:
        print(f"[Backup] create failed: {e}", flush=True)
        return jsonify({"ok": False, "error": "建立備份失敗，請檢查主機磁碟空間與權限"}), 500


@app.route("/api/backups/download/<filename>")
@login_required
def api_backups_download(filename):
    if not _BACKUP_FILE_RE.match(filename or ""):
        return jsonify({"ok": False, "error": "無效的備份檔名"}), 400
    full_path = os.path.join(BACKUP_DIR, filename)
    if not os.path.isfile(full_path):
        return jsonify({"ok": False, "error": "備份檔不存在"}), 404
    add_audit_log(session.get("username", "admin"), "system", f"下載資料庫備份 {filename}")
    return send_file(full_path, as_attachment=True, download_name=filename, mimetype="application/gzip")


# ================= 氣象站整合（Misol / Davis）與 Open-Meteo 開放氣象 API =================
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

weather_lock = threading.Lock()
weather_state = {
    "ok": False,
    "source": "",
    "source_label": "尚未取得",
    "is_fallback": False,
    "condition": "--",
    "condition_icon": "🌤️",
    "temp_c": None,
    "humidity": None,
    "rain_rate_mm": 0.0,
    "rain_daily_mm": 0.0,
    "solar_radiation": None,
    "uv": None,
    "updated_ts": 0,
    "updated_str": "--",
    "last_station_ts": 0,
    "last_error": "",
}
_weather_last_pull_ts = 0.0
_weather_last_om_ts = 0.0

WMO_WEATHER_MAP = {
    0: ("☀️", "晴朗"),
    1: ("🌤️", "晴時多雲"),
    2: ("⛅", "多雲"),
    3: ("☁️", "陰天"),
    45: ("🌫️", "起霧"),
    48: ("🌫️", "霧淞"),
    51: ("🌦️", "毛毛雨"),
    53: ("🌦️", "細雨"),
    55: ("🌧️", "濃細雨"),
    61: ("🌧️", "小雨"),
    63: ("🌧️", "中雨"),
    65: ("🌧️", "大雨"),
    80: ("🌦️", "短暫陣雨"),
    81: ("🌧️", "陣雨"),
    82: ("⛈️", "大陣雨"),
    95: ("⛈️", "雷陣雨"),
    96: ("⛈️", "雷雨夾冰雹"),
    99: ("⛈️", "強雷雨"),
}


def _validate_lan_station_ip(ip_str):
    s = str(ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(s)
    except ValueError:
        return False, "氣象站 IP 格式無效，請輸入正確的區網 IPv4 位址"
    if (
        ip_obj.version != 4
        or not ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False, "氣象站 IP 必須為有效的私有區網 IPv4 位址（不可指向公網、本機或保留位址）"
    return True, ""


def _detect_lan_ipv4():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _infer_condition_from_sensors(rain_rate_mm, solar_rad_wm2, now_dt=None):
    if now_dt is None:
        now_dt = datetime.datetime.now()
    rr = float(rain_rate_mm or 0.0)
    if rr >= 5.0:
        return "⛈️", "大雨"
    if rr >= 1.0:
        return "🌧️", "中雨"
    if rr > 0.05:
        return "🌦️", "小雨"
    hour_f = now_dt.hour + now_dt.minute / 60.0
    if hour_f < 5.5 or hour_f > 18.5:
        return "🌙", "夜間無雨"
    if solar_rad_wm2 is None:
        return "🌤️", "多雲時晴"
    g = float(solar_rad_wm2)
    if g >= 550.0:
        return "☀️", "晴朗強日照"
    if g >= 250.0:
        return "🌤️", "晴時多雲"
    if g >= 80.0:
        return "⛅", "多雲"
    return "☁️", "陰天"


def _set_weather_state(source, source_label, temp_c, humidity, rain_rate_mm, rain_daily_mm, solar_rad, uv=None, cond_icon=None, cond_text=None, is_fallback=False, is_local_station=False):
    now_ts = int(time.time())
    if not cond_icon or not cond_text:
        cond_icon, cond_text = _infer_condition_from_sensors(rain_rate_mm, solar_rad)
    with weather_lock:
        weather_state.update({
            "ok": True,
            "source": source,
            "source_label": source_label,
            "is_fallback": bool(is_fallback),
            "condition": cond_text,
            "condition_icon": cond_icon,
            "temp_c": round(float(temp_c), 1) if temp_c is not None else None,
            "humidity": int(round(float(humidity))) if humidity is not None else None,
            "rain_rate_mm": round(max(0.0, float(rain_rate_mm or 0.0)), 2),
            "rain_daily_mm": round(max(0.0, float(rain_daily_mm or 0.0)), 2),
            "solar_radiation": round(max(0.0, float(solar_rad)), 1) if solar_rad is not None else None,
            "uv": round(max(0.0, float(uv)), 1) if uv is not None else None,
            "updated_ts": now_ts,
            "updated_str": datetime.datetime.fromtimestamp(now_ts).strftime("%H:%M:%S"),
            "last_error": "",
        })
        if is_local_station:
            weather_state["last_station_ts"] = now_ts


_sun_times_cache = {"key": None, "sunrise": "--:--", "sunset": "--:--"}


def _calc_sunrise_sunset(lat, lon, now_dt=None):
    """以 NOAA 太陽位置公式計算指定經緯度當日日出／日落時間（本機時區 HH:MM，免連網、誤差約 ±1 分鐘）。"""
    import math
    if now_dt is None:
        now_dt = datetime.datetime.now().astimezone()
    elif now_dt.tzinfo is None:
        now_dt = now_dt.astimezone()
    try:
        lat_f = max(-89.0, min(89.0, float(lat or 24.15)))
        lon_f = max(-180.0, min(180.0, float(lon or 120.67)))
    except ValueError:
        lat_f, lon_f = 24.15, 120.67
    tz_off_h = (now_dt.utcoffset().total_seconds() / 3600.0) if now_dt.utcoffset() else 8.0
    cache_key = (now_dt.strftime("%Y-%m-%d"), round(lat_f, 3), round(lon_f, 3), round(tz_off_h, 2))
    if _sun_times_cache["key"] == cache_key:
        return _sun_times_cache["sunrise"], _sun_times_cache["sunset"]

    doy = now_dt.timetuple().tm_yday
    gamma = 2.0 * math.pi / 365.0 * (doy - 1)
    eqtime = 229.18 * (
        0.000075
        + 0.001868 * math.cos(gamma)
        - 0.032077 * math.sin(gamma)
        - 0.014615 * math.cos(2 * gamma)
        - 0.040849 * math.sin(2 * gamma)
    )
    decl = (
        0.006918
        - 0.399912 * math.cos(gamma)
        + 0.070257 * math.sin(gamma)
        - 0.006758 * math.cos(2 * gamma)
        + 0.000907 * math.sin(2 * gamma)
        - 0.002697 * math.cos(3 * gamma)
        + 0.00148 * math.sin(3 * gamma)
    )
    lat_r = math.radians(lat_f)
    zenith_r = math.radians(90.833)
    cos_ha = (math.cos(zenith_r) / (math.cos(lat_r) * math.cos(decl))) - (math.tan(lat_r) * math.tan(decl))
    if cos_ha > 1.0 or cos_ha < -1.0:
        sr, ss = "--:--", "--:--"
    else:
        ha_deg = math.degrees(math.acos(cos_ha))
        solar_noon_min = 720.0 - 4.0 * lon_f - eqtime + tz_off_h * 60.0
        sr_min = solar_noon_min - ha_deg * 4.0
        ss_min = solar_noon_min + ha_deg * 4.0

        def _fmt_min(m):
            m_int = int(round(m)) % 1440
            return f"{m_int // 60:02d}:{m_int % 60:02d}"

        sr, ss = _fmt_min(sr_min), _fmt_min(ss_min)

    _sun_times_cache.update({"key": cache_key, "sunrise": sr, "sunset": ss})
    return sr, ss


def get_weather_snapshot():
    with weather_lock:
        snap = dict(weather_state)
    snap["lan_push_ip"] = _detect_lan_ipv4()
    try:
        cfg = get_all_settings()
        sr, ss = _calc_sunrise_sunset(cfg.get("weather_lat", "24.15"), cfg.get("weather_lon", "120.67"))
    except Exception:
        sr, ss = "--:--", "--:--"
    snap["sunrise"] = sr
    snap["sunset"] = ss
    return snap


def _parse_float(val):
    if val is None or val == "":
        return None
    m = re.search(r"-?\d+(?:\.\d+)?", str(val))
    return float(m.group(0)) if m else None


def _ingest_weewx_mqtt(data):
    """解析 WeeWX weewx-mqtt 發布至 weather/loop 的 JSON 封包。"""
    if not isinstance(data, dict):
        return False
    temp_c = _parse_float(data.get("outTemp_C"))
    if temp_c is None:
        tf = _parse_float(data.get("outTemp_F"))
        if tf is not None:
            temp_c = (tf - 32.0) * 5.0 / 9.0
    hum = _parse_float(data.get("outHumidity"))
    rain_rate_mm = _parse_float(data.get("rainRate_mm_per_hour"))
    if rain_rate_mm is None:
        r_cm = _parse_float(data.get("rainRate_cm_per_hour"))
        if r_cm is not None:
            rain_rate_mm = r_cm * 10.0
        else:
            r_in = _parse_float(data.get("rainRate_inch_per_hour"))
            rain_rate_mm = (r_in * 25.4) if r_in is not None else 0.0
    rain_daily_mm = _parse_float(data.get("dayRain_mm"))
    if rain_daily_mm is None:
        d_cm = _parse_float(data.get("dayRain_cm"))
        if d_cm is not None:
            rain_daily_mm = d_cm * 10.0
        else:
            d_in = _parse_float(data.get("dayRain_in"))
            rain_daily_mm = (d_in * 25.4) if d_in is not None else 0.0
    solar_rad = _parse_float(data.get("radiation_Wpm2") if "radiation_Wpm2" in data else data.get("radiation"))
    uv = _parse_float(data.get("UV"))
    if temp_c is None and hum is None and solar_rad is None:
        return False
    _set_weather_state(
        source="weewx_mqtt",
        source_label="📡 WeeWX (HP2000 MQTT)",
        temp_c=temp_c,
        humidity=hum,
        rain_rate_mm=rain_rate_mm,
        rain_daily_mm=rain_daily_mm,
        solar_rad=solar_rad,
        uv=uv,
        is_fallback=False,
        is_local_station=True,
    )
    return True


def _ingest_ecowitt_or_wu_params(params, source_ip=""):
    """解析 Misol / Ecowitt (POST) 或 Wunderground / HP2000 PHP (GET) 氣象站推送欄位。"""
    params = {str(k).lower(): v for k, v in (params or {}).items()}
    temp_c = _parse_float(params.get("tempc"))
    if temp_c is None:
        tf = _parse_float(params.get("tempf") or params.get("indoortempf"))
        if tf is not None:
            temp_c = (tf - 32.0) * 5.0 / 9.0
    hum = _parse_float(params.get("humidity") or params.get("humidityin"))
    rain_rate_mm = _parse_float(params.get("rainratemm"))
    if rain_rate_mm is None:
        rin = _parse_float(params.get("rainratein") or params.get("rainin"))
        rain_rate_mm = (rin * 25.4) if rin is not None else 0.0
    rain_daily_mm = _parse_float(params.get("dailyrainmm"))
    if rain_daily_mm is None:
        din = _parse_float(params.get("dailyrainin"))
        rain_daily_mm = (din * 25.4) if din is not None else 0.0
    solar_rad = _parse_float(params.get("solarradiation") or params.get("solar_radiation"))
    uv = _parse_float(params.get("uv"))

    if temp_c is None and hum is None and solar_rad is None:
        return False
    station_name = str(params.get("stationtype") or params.get("model") or params.get("id") or "Misol HP2000").strip()[:28]
    _set_weather_state(
        source="misol_push",
        source_label=f"📡 本地氣象站 ({station_name})",
        temp_c=temp_c,
        humidity=hum,
        rain_rate_mm=rain_rate_mm,
        rain_daily_mm=rain_daily_mm,
        solar_rad=solar_rad,
        uv=uv,
        is_fallback=False,
        is_local_station=True,
    )
    return True


def _fetch_hp1000_pull(ip):
    """依據 WeeWX HP1000.py EasyWeather 協議（UDP 6000 SEARCH + TCP 6500 SETUP/NOWRECORD）抓取 Misol HP1000/WS1001。"""
    ok_ip, _ = _validate_lan_station_ip(ip)
    if not ok_ip:
        return False

    def _hp_cmd(arg):
        return (b"PC2000".ljust(8, b"\x00") + b"READ".ljust(8, b"\x00") + arg.encode("ascii").ljust(12, b"\x00")).ljust(40, b"\x00")

    lan_bind_ip = _detect_lan_ipv4()
    if not lan_bind_ip or lan_bind_ip == "127.0.0.1":
        return False

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.settimeout(4.0)
    try:
        srv.bind((lan_bind_ip, 6500))
        srv.listen(2)
    except OSError:
        srv.close()
        return False

    # 送出 UDP 6000 PC2000 SEARCH（先單播指定 IP，若同網段再嘗試子網廣播）
    bc_data = b"PC2000\x00\x00SEARCH\x00\x00" + b"\x00" * 24
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    udp.settimeout(2.5)
    ws_name = "HP1000"
    got_udp = False
    try:
        targets = [ip]
        parts = ip.split(".")
        if len(parts) == 4:
            bcast = ".".join(parts[:3] + ["255"])
            if bcast not in targets:
                targets.append(bcast)
        for tgt in targets:
            try:
                udp.sendto(bc_data, (tgt, 6000))
            except OSError:
                pass
        data, _ = udp.recvfrom(512)
        if len(data) >= 8:
            ws_name = data[0:8].decode("ascii", errors="ignore").rstrip("\x00") or "HP1000"
            got_udp = True
    except Exception:
        pass
    finally:
        udp.close()

    if not got_udp:
        srv.close()
        return False

    conn = None
    try:
        conn, _ = srv.accept()
        conn.settimeout(4.0)
        # 1. 讀取 SETUP 取得單位與主機天氣圖示
        conn.sendall(_hp_cmd("SETUP"))
        setup_rx = conn.recv(1024)
        temp_unit, rain_unit, solar_unit, cur_wx = 0, 0, 2, None
        if len(setup_rx) >= 55:
            st = struct.unpack("8s8s8s8s8s15b", setup_rx[:55])
            temp_unit = st[7]
            rain_unit = st[10]
            solar_unit = st[11]
            cur_wx = st[17]

        # 2. 讀取 NOWRECORD 取得即時感測數據
        conn.sendall(_hp_cmd("NOWRECORD"))
        now_rx = conn.recv(1024)
        if len(now_rx) < 104:
            return False
        n = struct.unpack("8s8s16s8shbb14fbbh", now_rx[:104])
        out_hum = None if n[6] == 127 or n[6] < 0 else int(n[6])
        out_temp = None if n[10] >= 3276 else float(n[10])
        if out_temp is not None and temp_unit == 1:
            out_temp = (out_temp - 32.0) * 5.0 / 9.0
        rain_rate = 0.0 if n[15] >= 214748367 or n[15] < 0 else float(n[15])
        daily_rain = 0.0 if n[16] >= 214748367 or n[16] < 0 else float(n[16])
        if rain_unit == 1:
            rain_rate *= 25.4
            daily_rain *= 25.4
        rad = None if n[20] > 2147480 or n[20] < 0 else float(n[20])
        if rad is not None:
            if solar_unit == 0:      # lux -> W/m²
                rad = rad / 126.7
            elif solar_unit == 1:    # fc -> W/m²
                rad = rad * 0.04358
        uv = None if n[21] < 0 else int(n[21])

        hp_wx_map = {
            0: ("☀️", "晴朗"),
            1: ("🌤️", "晴時多雲"),
            2: ("⛅", "多雲"),
            3: ("🌧️", "降雨"),
            4: ("⛈️", "雷雨"),
        }
        c_icon, c_txt = hp_wx_map.get(cur_wx, (None, None))
        _set_weather_state(
            source="misol_hp1000",
            source_label=f"📡 Misol {ws_name} ({ip})",
            temp_c=out_temp,
            humidity=out_hum,
            rain_rate_mm=rain_rate,
            rain_daily_mm=daily_rain,
            solar_rad=rad,
            uv=uv,
            cond_icon=c_icon,
            cond_text=c_txt,
            is_fallback=False,
            is_local_station=True,
        )
        return True
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        srv.close()


def _fetch_misol_pull(ip):
    """主動拉取 Misol / Ecowitt / Fine Offset 本地氣象站（依序嘗試 JSON、HTML、TCP 45000）。"""
    ok_ip, _ = _validate_lan_station_ip(ip)
    if not ok_ip:
        return False

    # 1. Ecowitt GW1100/GW2000/HP2550 HTTP JSON API（禁用重導向防 SSRF）
    _no_redir = urllib.request.build_opener(_NoRedirectHandler())
    try:
        req = urllib.request.Request(f"http://{ip}/get_livedata_info", headers={"User-Agent": "SolarMonitor/1.0"})
        with _no_redir.open(req, timeout=2.5) as resp:
            raw_json = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
        if isinstance(raw_json, dict) and ("common_list" in raw_json or "rain" in raw_json):
            cmap = {str(x.get("id")): x.get("val") for x in (raw_json.get("common_list") or []) if isinstance(x, dict)}
            rmap = {str(x.get("id")): x.get("val") for x in (raw_json.get("rain") or []) if isinstance(x, dict)}
            temp_c = _parse_float(cmap.get("0x02"))
            if temp_c is not None and "F" in str(cmap.get("0x02", "")):
                temp_c = (temp_c - 32.0) * 5.0 / 9.0
            hum = _parse_float(cmap.get("0x07"))
            sol_raw = str(cmap.get("0x15", ""))
            sol = _parse_float(sol_raw)
            if sol is not None and "lux" in sol_raw.lower():
                sol = sol / 126.7
            uv = _parse_float(cmap.get("0x17"))
            rr = _parse_float(rmap.get("0x0E")) or 0.0
            if "in" in str(rmap.get("0x0E", "")).lower():
                rr *= 25.4
            rd = _parse_float(rmap.get("0x10")) or 0.0
            if "in" in str(rmap.get("0x10", "")).lower():
                rd *= 25.4
            if temp_c is not None or hum is not None or sol is not None:
                _set_weather_state("misol_pull", f"📡 Misol 氣象站 ({ip})", temp_c, hum, rr, rd, sol, uv=uv, is_local_station=True)
                return True
    except Exception:
        pass

    # 2. Fine Offset / Misol WH2600/WH2650 livedata.htm（禁用重導向防 SSRF）
    try:
        req = urllib.request.Request(f"http://{ip}/livedata.htm", headers={"User-Agent": "SolarMonitor/1.0"})
        with _no_redir.open(req, timeout=2.5) as resp:
            html_txt = resp.read(65536).decode("utf-8", errors="ignore")
        vals = dict(re.findall(r'name="([^"]+)"[^>]*value="([^"]*)"', html_txt))
        if vals:
            temp_c = _parse_float(vals.get("outTemp"))
            hum = _parse_float(vals.get("outHumi"))
            sol = _parse_float(vals.get("solarrad"))
            uv = _parse_float(vals.get("uvi"))
            rr = _parse_float(vals.get("rainofhourly")) or 0.0
            rd = _parse_float(vals.get("rainofdaily")) or 0.0
            if temp_c is not None or hum is not None or sol is not None:
                _set_weather_state("misol_pull", f"📡 Misol 氣象站 ({ip})", temp_c, hum, rr, rd, sol, uv=uv, is_local_station=True)
                return True
    except Exception:
        pass

    # 3. Ecowitt / Fine Offset Binary TCP API (Port 45000)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.5)
        s.connect((ip, 45000))
        s.sendall(b"\xff\xff\x27\x03\x2a")
        buf = s.recv(1024)
        s.close()
        if len(buf) >= 7 and buf[:3] == b"\xff\xff\x27":
            i = 5
            end = len(buf) - 1
            temp_c = hum = sol = uv = None
            rr = rd = 0.0
            while i < end:
                item = buf[i]
                i += 1
                if item == 0x02 and i + 2 <= end:
                    temp_c = struct.unpack(">h", buf[i:i+2])[0] / 10.0; i += 2
                elif item == 0x07 and i + 1 <= end:
                    hum = buf[i]; i += 1
                elif item == 0x0E and i + 2 <= end:
                    rr = struct.unpack(">H", buf[i:i+2])[0] / 10.0; i += 2
                elif item == 0x10 and i + 2 <= end:
                    rd = struct.unpack(">H", buf[i:i+2])[0] / 10.0; i += 2
                elif item == 0x15 and i + 4 <= end:
                    sol = (struct.unpack(">I", buf[i:i+4])[0] / 10.0) / 126.7; i += 4
                elif item == 0x17 and i + 1 <= end:
                    uv = buf[i]; i += 1
                elif item in (0x01, 0x03, 0x04, 0x05, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0F, 0x11, 0x12, 0x16, 0x19):
                    i += 2
                elif item in (0x06,):
                    i += 1
                elif item in (0x13, 0x14):
                    i += 4
                else:
                    break
            if temp_c is not None or hum is not None or sol is not None:
                _set_weather_state("misol_pull", f"📡 Misol 氣象站 ({ip})", temp_c, hum, rr, rd, sol, uv=uv, is_local_station=True)
                return True
    except Exception:
        pass
    # 4. Misol HP1000 / WS1001 EasyWeather (UDP 6000 + TCP 6500)
    if _fetch_hp1000_pull(ip):
        return True
    return False


def _fetch_davis_pull(ip):
    """主動拉取 Davis WeatherLink Live (http://<ip>/v1/current_conditions)。"""
    ok_ip, _ = _validate_lan_station_ip(ip)
    if not ok_ip:
        return False
    try:
        req = urllib.request.Request(f"http://{ip}/v1/current_conditions", headers={"User-Agent": "SolarMonitor/1.0"})
        with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=3.0) as resp:
            j = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
        conds = (j.get("data") or {}).get("conditions") or []
        for c in conds:
            if not isinstance(c, dict):
                continue
            if "temp" in c or "solar_rad" in c:
                tf = _parse_float(c.get("temp"))
                temp_c = ((tf - 32.0) * 5.0 / 9.0) if tf is not None else None
                hum = _parse_float(c.get("hum"))
                # Davis rain_size: 1=0.01in, 2=0.2mm, 3=0.1mm, 4=0.001in
                rsize_code = int(c.get("rain_size") or 2)
                mm_per_click = {1: 0.254, 2: 0.2, 3: 0.1, 4: 0.0254}.get(rsize_code, 0.2)
                rr = (_parse_float(c.get("rain_rate_last")) or 0.0) * mm_per_click
                rd = (_parse_float(c.get("rainfall_daily")) or 0.0) * mm_per_click
                sol = _parse_float(c.get("solar_rad"))
                uv = _parse_float(c.get("uv_index"))
                _set_weather_state("davis", f"📡 Davis 氣象站 ({ip})", temp_c, hum, rr, rd, sol, uv=uv, is_local_station=True)
                return True
    except Exception:
        pass
    return False


def _fetch_open_meteo(lat, lon, is_fallback=False):
    """抓取 Open-Meteo 免費開放氣象 API（氣溫、濕度、雨量、天氣代碼、短波太陽輻射 W/m²）。"""
    try:
        lat_f = max(-90.0, min(90.0, float(lat or 24.15)))
        lon_f = max(-180.0, min(180.0, float(lon or 120.67)))
    except ValueError:
        lat_f, lon_f = 24.15, 120.67
    url = (
        f"https://api.open-meteo.com/v1/forecast?latitude={lat_f:.4f}&longitude={lon_f:.4f}"
        "&current=temperature_2m,relative_humidity_2m,rain,weather_code,shortwave_radiation"
        "&daily=rain_sum&timezone=auto&forecast_days=1"
    )
    if not url.startswith("https://api.open-meteo.com/"):
        return False
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SolarStationMonitor/1.0"})
        with urllib.request.urlopen(req, timeout=6.0) as resp:  # nosec B310
            j = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
        cur = j.get("current") or {}
        daily = j.get("daily") or {}
        wcode = int(cur.get("weather_code", 0) or 0)
        icon, desc = WMO_WEATHER_MAP.get(wcode, ("🌤️", f"天氣代碼 {wcode}"))
        daily_rain = (daily.get("rain_sum") or [0.0])[0]
        label = "🌐 Open-Meteo（備援）" if is_fallback else "🌐 Open-Meteo 氣象"
        _set_weather_state(
            source="open_meteo",
            source_label=label,
            temp_c=cur.get("temperature_2m"),
            humidity=cur.get("relative_humidity_2m"),
            rain_rate_mm=cur.get("rain") or 0.0,
            rain_daily_mm=daily_rain or 0.0,
            solar_rad=cur.get("shortwave_radiation"),
            cond_icon=icon,
            cond_text=desc,
            is_fallback=is_fallback,
            is_local_station=False,
        )
        return True
    except Exception as e:
        print(f"[Weather] Open-Meteo error: {e}", flush=True)
        with weather_lock:
            weather_state["last_error"] = "Open-Meteo 氣象服務暫時無法連線"
        return False


def update_weather(cfg=None, force=False):
    global _weather_last_pull_ts, _weather_last_om_ts
    if cfg is None:
        cfg = get_all_settings()
    now_ts = time.time()
    stype = (cfg.get("weather_station_type") or "auto").strip().lower()
    sip = (cfg.get("weather_station_ip") or "").strip()
    lat = cfg.get("weather_lat", "24.15")
    lon = cfg.get("weather_lon", "120.67")

    with weather_lock:
        last_st_ts = int(weather_state.get("last_station_ts", 0))
        cur_src = weather_state.get("source", "")

    # 若剛收到本地推送或 MQTT 氣象（15 分鐘內）且未強制指定 open_meteo，優先保留本地氣象站即時數據
    if stype in ("auto", "mqtt", "misol", "misol_hp1000") and cur_src in ("misol_push", "weewx_mqtt") and (now_ts - last_st_ts) < 900 and not force:
        return True

    # MQTT 專用模式：不執行 HTTP/TCP 拉取，若 15 分鐘內有 MQTT 數據即保留，否則備援 Open-Meteo
    if stype == "mqtt":
        if cur_src == "weewx_mqtt" and (now_ts - last_st_ts) < 900:
            return True
        if force or (now_ts - _weather_last_om_ts) >= 600 or not weather_state.get("ok"):
            _weather_last_om_ts = now_ts
            return _fetch_open_meteo(lat, lon, is_fallback=True)
        return True

    # 嘗試本地氣象站主動拉取（至少間隔 60 秒）
    if stype in ("auto", "misol", "misol_hp1000", "davis") and sip and (force or (now_ts - _weather_last_pull_ts) >= 60):
        _weather_last_pull_ts = now_ts
        if stype == "davis":
            ok = _fetch_davis_pull(sip)
        elif stype == "misol_hp1000":
            ok = _fetch_hp1000_pull(sip)
        else:
            ok = _fetch_misol_pull(sip)
        if ok:
            return True

    # 若仍在等待本地推送且 15 分鐘內曾收到過，不覆蓋
    if stype in ("auto", "misol", "misol_hp1000") and cur_src in ("misol_push", "weewx_mqtt") and (now_ts - last_st_ts) < 900:
        return True

    # 備援或直接抓取 Open-Meteo（每 10 分鐘更新一次）
    if force or (now_ts - _weather_last_om_ts) >= 600 or not weather_state.get("ok"):
        _weather_last_om_ts = now_ts
        is_fb = (stype in ("misol", "misol_hp1000", "davis") and bool(sip))
        return _fetch_open_meteo(lat, lon, is_fallback=is_fb)
    return True


def _verify_weather_push_auth(client_ip, query_token):
    cfg = get_all_settings()
    allowed_ip = (cfg.get("weather_station_ip") or "").strip()
    if allowed_ip and client_ip == allowed_ip:
        return True
    tok = (cfg.get("app_alert_token") or "").strip()
    if tok and query_token and hmac.compare_digest(str(query_token).strip(), tok):
        return True
    # 若未設定指定 IP，僅允許私有區網 IPv4 推送
    if not allowed_ip:
        try:
            ip_obj = ipaddress.ip_address(client_ip)
            if ip_obj.version == 4 and ip_obj.is_private:
                return True
        except ValueError:
            pass
    return False


@app.route("/api/weather/push", methods=["GET", "POST"])
def api_weather_push():
    client_ip = _get_client_ip()
    if _record_rate_hit(f"wpush:{client_ip}", limit=15, window=60):
        return jsonify({"ok": False, "error": "rate limit"}), 429
    q_tok = request.args.get("token", "")
    if not _verify_weather_push_auth(client_ip, q_tok):
        return jsonify({"ok": False, "error": "unauthorized weather source"}), 403
    params = {}
    params.update(request.args.to_dict(flat=True))
    if request.form:
        params.update(request.form.to_dict(flat=True))
    elif request.is_json:
        j = request.get_json(silent=True) or {}
        if isinstance(j, dict):
            params.update(j)
    ok = _ingest_ecowitt_or_wu_params(params, source_ip=client_ip)
    return ("OK" if ok else "NO_DATA"), (200 if ok else 400)


@app.route("/api/dtu/ping", methods=["POST"])
@login_required
def api_dtu_ping():
    import shutil
    import subprocess
    if _record_rate_hit(f"dtu_ping:{_get_client_ip()}", limit=10, window=60):
        return jsonify({"ok": False, "error": "測試過於頻繁，請稍後再試"}), 429
    cfg = get_all_settings()
    payload = request.get_json(silent=True) or {}
    ip_str = str(payload.get("dtu_ip") or cfg.get("dtu_ip") or "").strip()
    if not ip_str:
        return jsonify({"ok": False, "error": "請先輸入 RWB1 採集器區網 IP"}), 400
    ok_ip, err_msg = _validate_lan_station_ip(ip_str)
    if not ok_ip:
        return jsonify({"ok": False, "error": err_msg.replace("氣象站", "採集器")}), 400

    ping_bin = shutil.which("ping")
    ping_ok = False
    latency_ms = None
    if ping_bin:
        try:
            proc = subprocess.run(  # nosec B603
                [ping_bin, "-c", "2", "-W", "1", ip_str],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
            )
            ping_ok = (proc.returncode == 0)
            if ping_ok:
                m = re.search(r"time=([0-9.]+)\s*ms", proc.stdout)
                if m:
                    latency_ms = round(float(m.group(1)), 1)
        except Exception:
            ping_ok = False

    with state_lock:
        last_ts = int(latest_data.get("timestamp", 0) or 0)
    mqtt_gap = int(time.time()) - last_ts if last_ts > 0 else 999999
    mqtt_online = mqtt_gap < 180

    if ping_ok and mqtt_online:
        msg = f"✅ {ip_str} Ping 正常（{latency_ms or '--'} ms）｜MQTT 封包正常（{mqtt_gap} 秒前）"
    elif ping_ok:
        msg = f"⚠️ {ip_str} Ping 正常（{latency_ms or '--'} ms），但已 {mqtt_gap} 秒未收到 MQTT 封包（建議由路由器踢除重連或重新上電）"
    else:
        msg = f"❌ {ip_str} Ping 無回應（請確認 RWB1 Wi-Fi 連線或路由器 DHCP 靜態配發是否已生效）"
    return jsonify({"ok": ping_ok, "ping_ok": ping_ok, "latency_ms": latency_ms, "mqtt_online": mqtt_online, "message": msg})


@app.route("/api/weather")
@login_required
def api_weather_get():
    return jsonify({"ok": True, "weather": get_weather_snapshot()})


@app.route("/api/weather/refresh", methods=["POST"])
@login_required
def api_weather_refresh():
    if _record_rate_hit(f"wx_ref:{_get_client_ip()}", limit=6, window=60):
        return jsonify({"ok": False, "error": "氣象更新過於頻繁，請稍後再試"}), 429
    cfg = get_all_settings()
    ok = update_weather(cfg, force=True)
    snap = get_weather_snapshot()
    if ok and snap.get("ok"):
        return jsonify({"ok": True, "weather": snap, "message": f"氣象已更新（來源：{snap['source_label']}）"})
    return jsonify({"ok": False, "weather": snap, "error": snap.get("last_error") or "無法取得氣象資料"}), 502


def _start_lan_weather_push_server():
    """啟動輕量區網 HTTP 推送接收器（供 Misol / Ecowitt Customized Server 走 HTTP 直接推送）。"""
    cfg = get_all_settings()
    try:
        port = int(cfg.get("weather_push_port", "8081") or 8081)
    except ValueError:
        port = 8081
    if port <= 0 or port > 65535 or port == 6500:
        port = 8081
    lan_ip = _detect_lan_ipv4()
    if not lan_ip or lan_ip == "127.0.0.1":
        return

    class _WeatherPushHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _safe_log_val(self, val):
            return re.sub(r"[\r\n\x00-\x1f\x7f]", "", str(val or ""))[:120]

        def _handle(self, raw_body=b""):
            parsed = urllib.parse.urlparse(self.path)
            clean_path = parsed.path.rstrip("/")
            client_ip = self.client_address[0]
            if _record_rate_hit(f"wpush_lan:{client_ip}", limit=20, window=60):
                self.send_response(429)
                self.end_headers()
                return
            if clean_path not in ("", "/api/weather/push", "/data/report") and not clean_path.endswith("updateweatherstation.php"):
                print(f"[WeatherPush] 404 from {self._safe_log_val(client_ip)} path={self._safe_log_val(self.path)}", flush=True)
                self.send_response(404)
                self.end_headers()
                return
            q = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=False))
            if not _verify_weather_push_auth(client_ip, q.get("token", "")):
                print(f"[WeatherPush] 403 from {self._safe_log_val(client_ip)} path={self._safe_log_val(clean_path)}", flush=True)
                self.send_response(403)
                self.end_headers()
                return
            if raw_body:
                body_str = raw_body.decode("utf-8", errors="ignore")
                q.update(dict(urllib.parse.parse_qsl(body_str, keep_blank_values=False)))
            ok = _ingest_ecowitt_or_wu_params(q, source_ip=client_ip)
            print(f"[WeatherPush] {self._safe_log_val(client_ip)} {self._safe_log_val(clean_path)} ok={ok} keys={[self._safe_log_val(k) for k in list(q.keys())[:8]]}", flush=True)
            self.send_response(200 if ok else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"success\n" if ok else b"NO_DATA\n")

        def do_GET(self):
            self._handle()

        def do_POST(self):
            try:
                raw_clen = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return
            if raw_clen < 0 or raw_clen > 16384:
                self.send_response(413 if raw_clen > 16384 else 400)
                self.end_headers()
                return
            body = self.rfile.read(raw_clen) if raw_clen > 0 else b""
            self._handle(body)

    try:
        srv = ThreadingHTTPServer((lan_ip, port), _WeatherPushHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"Weather LAN push receiver listening on http://{lan_ip}:{port}/api/weather/push")
    except Exception as e:
        print(f"Weather push server bind skipped ({lan_ip}:{port}): {e}")


if __name__ == "__main__":
    init_db()
    try:
        refresh_daily_summary(days=31)
    except Exception as e:
        print("Initial daily summary error:", e)
    _start_lan_weather_push_server()
    threading.Thread(target=update_weather, args=(None, True), daemon=True).start()
    start_mqtt()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    app.run(host=WEB_HOST, port=WEB_PORT, threaded=True)
