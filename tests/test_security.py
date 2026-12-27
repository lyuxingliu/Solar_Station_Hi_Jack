"""
資安與灰箱對抗回歸測試套件（tests/test_security.py）

包含三層測試：
  1. Group A（離線純邏輯單元測試）：驗證 SSRF IP/URL 白名單、CSV 公式注入、MQTT 主題、備份檔名正則與 SOC 抗壓降邏輯。
  2. Group B（Flask test_client 灰箱對抗測試）：於獨立暫存資料庫執行未授權阻擋、認證繞過、Login/API CSRF、密碼變更吊銷舊 Session、安全標頭、路徑穿越與邊界測試。
  3. Group C（線上 Safe 唯讀測試）：當設定環境變數 TEST_BASE_URL 時，對授權執行中服務執行非破壞性驗證。
"""
from __future__ import annotations

import base64
import importlib
import os
import re
import secrets
import sys
import tempfile
import types
from pathlib import Path

import pytest

APP_ROOT = Path(__file__).resolve().parent.parent


def _check_real_flask_stack() -> bool:
    try:
        import flask  # noqa: F401
        import paho.mqtt  # noqa: F401
        return True
    except ImportError:
        return False


_REAL_FLASK_AVAILABLE = _check_real_flask_stack()


def _install_minimal_stubs() -> None:
    """僅在未安裝 Flask/paho-mqtt 的純靜態環境下提供最小匯入 stub，以測試 app.py 純邏輯函式。"""
    if "flask" not in sys.modules:
        flask_mod = types.ModuleType("flask")

        class _DummyFlask:
            def __init__(self, *a, **kw):
                self.config = {}
                self.blueprints = {}

            def route(self, *a, **kw):
                return lambda fn: fn

            def errorhandler(self, *a, **kw):
                return lambda fn: fn

            def before_request(self, fn):
                return fn

            def after_request(self, fn):
                return fn

            def register_blueprint(self, *a, **kw):
                pass

        class _DummyBlueprint:
            def __init__(self, *a, **kw):
                self.name = a[0] if a else ""

            def route(self, *a, **kw):
                return lambda fn: fn

        flask_mod.Flask = _DummyFlask
        flask_mod.Blueprint = _DummyBlueprint
        flask_mod.g = types.SimpleNamespace()
        flask_mod.jsonify = lambda *a, **kw: {}
        flask_mod.redirect = lambda x: x
        flask_mod.render_template = lambda *a, **kw: ""
        flask_mod.request = types.SimpleNamespace()
        flask_mod.send_file = lambda *a, **kw: None
        flask_mod.session = {}
        flask_mod.url_for = lambda *a, **kw: "/"
        sys.modules["flask"] = flask_mod

    if "werkzeug.security" not in sys.modules:
        wz_mod = types.ModuleType("werkzeug")
        wz_sec = types.ModuleType("werkzeug.security")
        wz_sec.check_password_hash = lambda h, p: h == p
        wz_sec.generate_password_hash = lambda p: p
        wz_mod.security = wz_sec
        sys.modules["werkzeug"] = wz_mod
        sys.modules["werkzeug.security"] = wz_sec

    if "paho.mqtt.client" not in sys.modules:
        paho_mod = types.ModuleType("paho")
        mqtt_mod = types.ModuleType("paho.mqtt")
        cli_mod = types.ModuleType("paho.mqtt.client")
        cli_mod.Client = object
        cli_mod.CallbackAPIVersion = types.SimpleNamespace(VERSION2=2)
        mqtt_mod.client = cli_mod
        paho_mod.mqtt = mqtt_mod
        sys.modules["paho"] = paho_mod
        sys.modules["paho.mqtt"] = mqtt_mod
        sys.modules["paho.mqtt.client"] = cli_mod


def _import_app_isolated(base_dir: Path):
    os.environ["SOLAR_BASE_DIR"] = str(base_dir)
    os.environ["SOLAR_DTU_ID"] = "00000000000000000000"
    os.environ["SOLAR_WEB_HOST"] = "127.0.0.1"
    os.environ["SOLAR_CONFIG"] = str(base_dir / "nonexistent_config.json")
    if not _REAL_FLASK_AVAILABLE:
        _install_minimal_stubs()
    if str(APP_ROOT) not in sys.path:
        sys.path.insert(0, str(APP_ROOT))
    for mod_name in list(sys.modules):
        if mod_name == "app" or mod_name == "solar_app" or mod_name.startswith("solar_app."):
            del sys.modules[mod_name]
    return importlib.import_module("app")


_OFFLINE_TMP = Path(tempfile.mkdtemp(prefix="solar_sec_offline_"))
_APP_OFFLINE = _import_app_isolated(_OFFLINE_TMP)


# =====================================================================
# Group A: Offline Security & Logic Unit Tests (always run)
# =====================================================================


@pytest.mark.parametrize(
    "ip_str,expected",
    [
        ("192.168.1.50", True),
        ("10.0.0.5", True),
        ("172.16.10.20", True),
        ("8.8.8.8", False),
        ("1.1.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("0." + "0.0.0", False),
        ("not-an-ip", False),
    ],
)
def test_ssrf_lan_ip_validation(ip_str: str, expected: bool) -> None:
    ok, _ = _APP_OFFLINE._validate_lan_station_ip(ip_str)
    if ok is not expected:
        pytest.fail(f"IP {ip_str} expected {expected}, got {ok}")


@pytest.mark.parametrize(
    "url",
    [
        "http" + "://ntfy.sh/test",
        "file:///etc/passwd",
        "https://localhost/topic",
        "https://user:pass@ntfy.sh/topic",
        "https://127.0.0.1/topic",
        "https://169.254.169.254/latest/meta-data/",
        "https://192.168.1.1/topic",
        "https://my-host.local/topic",
    ],
)
def test_ssrf_ntfy_url_blocks_unsafe_targets(url: str) -> None:
    ok, _ = _APP_OFFLINE._validate_ntfy_url(url)
    if ok is not False:
        pytest.fail(f"Unsafe URL was not blocked: {url}")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("=CMD|'/C calc'!A0", "'=CMD|'/C calc'!A0"),
        ("+1+1", "'+1+1"),
        ("-10", "'-10"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("normal_value", "normal_value"),
    ],
)
def test_csv_formula_injection_neutralized(raw: str, expected: str) -> None:
    got = _APP_OFFLINE._csv_safe_cell(raw)
    if got != expected:
        pytest.fail(f"CSV escape mismatch: {got!r} != {expected!r}")


@pytest.mark.parametrize(
    "topic,expected",
    [
        ("solar/surplus/POWER", True),
        ("homeassistant", True),
        ("solar/#", False),
        ("solar/+/state", False),
        ("/leading/slash", False),
        ("trailing/slash/", False),
        ("double//slash", False),
        ("", False),
    ],
)
def test_mqtt_topic_whitelist(topic: str, expected: bool) -> None:
    got = _APP_OFFLINE._is_safe_mqtt_topic(topic)
    if got is not expected:
        pytest.fail(f"Topic {topic!r} expected {expected}, got {got}")


@pytest.mark.parametrize(
    "fname,expected",
    [
        ("solar_data_20261227_033013.db.gz", True),
        ("../../etc/passwd", False),
        ("../solar_data_20261227_033013.db.gz", False),
        ("solar_data.db", False),
    ],
)
def test_backup_filename_regex_blocks_traversal(fname: str, expected: bool) -> None:
    got = bool(_APP_OFFLINE._BACKUP_FILE_RE.match(fname))
    if got is not expected:
        pytest.fail(f"Backup filename {fname!r} expected {expected}, got {got}")


def test_coulomb_soc_ignores_single_heavy_load_sag() -> None:
    st = _APP_OFFLINE._soc_state
    st.update({"soc_pct": 81.0, "last_ts": 1000, "rest_since_ts": 0, "last_save_ts": 0, "low_v_hits": 0})
    soc, _ = _APP_OFFLINE.update_coulomb_soc(
        1060,
        batt_v=44.9,
        is_bypass=False,
        charge_mode_code=3,
        inv_chg_a=0,
        ctrl_chg_a=2,
        pv_power=90.0,
        est_output_w=1689.0,
        persist=False,
    )
    if soc < 75 or st["low_v_hits"] != 0:
        pytest.fail(f"Unexpected sag drop: soc={soc}, hits={st['low_v_hits']}")


# =====================================================================
# Group B: Flask test_client() Gray-Box Adversarial Tests
# =====================================================================


@pytest.fixture()
def isolated_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    init_secret = secrets.token_urlsafe(14)
    monkeypatch.setenv("SOLAR_INIT_ADMIN_PASS", init_secret)
    mod = _import_app_isolated(tmp_path)
    mod.SESSION_COOKIE_SECURE = False
    mod.app.config["SESSION_COOKIE_SECURE"] = False
    mod.init_db()
    yield mod, init_secret


@pytest.mark.skipif(not _REAL_FLASK_AVAILABLE, reason="Flask/paho-mqtt 未安裝於目前 Python 環境（CI 環境會執行）")
def test_graybox_flask_security_controls(isolated_app) -> None:
    app_mod, init_secret = isolated_app
    client = app_mod.app.test_client()

    if client.get("/").status_code != 302:
        pytest.fail("Unauthenticated GET / must redirect to /login")
    for ep in ("/api/settings", "/api/status", "/api/backups", "/api/inverter_params"):
        if client.get(ep).status_code != 401:
            pytest.fail(f"Unauthenticated GET {ep} must return 401")
    if client.post("/api/control", json={"action": "grid_charge"}).status_code != 401:
        pytest.fail("Unauthenticated POST /api/control must return 401")

    alg_none = (
        base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
        + "."
        + base64.urlsafe_b64encode(b'{"sub":"admin"}').rstrip(b"=").decode()
        + "."
    )
    for hdrs in (
        {"Authorization": "Bearer "},
        {"Authorization": f"Bearer {alg_none}"},
        {"Cookie": "other_sid=forged123456"},
    ):
        if client.get("/api/settings", headers=hdrs).status_code != 401:
            pytest.fail(f"Bypass header {hdrs} was not rejected with 401")

    r_login = client.get("/login")
    if r_login.status_code != 200:
        pytest.fail("GET /login did not return 200")
    if r_login.headers.get("X-Content-Type-Options") != "nosniff":
        pytest.fail("Missing X-Content-Type-Options: nosniff")
    if r_login.headers.get("X-Frame-Options") != "SAMEORIGIN":
        pytest.fail("Missing X-Frame-Options: SAMEORIGIN")
    if r_login.headers.get("Cache-Control") != "no-store":
        pytest.fail("Missing Cache-Control: no-store on /login")

    anon_client = app_mod.app.test_client()
    r_no_csrf = anon_client.post("/login", data={"username": "admin", "password": init_secret})
    if r_no_csrf.status_code != 403:
        pytest.fail("Cookieless/CSRF-less POST /login must be rejected with 403")

    m = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', r_login.get_data(as_text=True))
    if not m:
        pytest.fail("Missing csrf_token in login form")
    csrf_tok = m.group(1)
    r_ok = client.post(
        "/login",
        data={"username": "admin", "password": init_secret, "csrf_token": csrf_tok},
        follow_redirects=False,
    )
    if r_ok.status_code != 302:
        pytest.fail("Valid login did not redirect")

    r_idx = client.get("/")
    if r_idx.status_code != 200 or r_idx.headers.get("Cache-Control") != "no-store":
        pytest.fail("Authenticated GET / missing 200 or Cache-Control: no-store")
    idx_csp = r_idx.headers.get("Content-Security-Policy", "")
    if "'nonce-" not in idx_csp or "script-src 'self' 'unsafe-inline'" in idx_csp:
        pytest.fail(f"Authenticated / CSP must enforce script-src nonce without unsafe-inline: {idx_csp}")
    idx_html = r_idx.get_data(as_text=True)
    m_nonce = re.search(r'<script src="/static/app\.js" nonce="([^"]+)">', idx_html)
    if not m_nonce or f"'nonce-{m_nonce.group(1)}'" not in idx_csp:
        pytest.fail("index.html script nonce missing or does not match CSP header")
    if client.get("/static/app.js").status_code != 200:
        pytest.fail("GET /static/app.js must return 200")
    login_csp = r_login.headers.get("Content-Security-Policy", "")
    if "script-src 'self' 'unsafe-inline'" not in login_csp:
        pytest.fail(f"/login CSP should preserve inline login script compatibility: {login_csp}")
    m2 = re.search(r'name="csrf-token"\s+content="([0-9a-f]+)"', idx_html)
    if not m2:
        pytest.fail("Missing csrf-token meta in index")
    authed_csrf = m2.group(1)

    if client.post("/api/settings", json={"alert_batt_low_v": "46.5"}).status_code != 403:
        pytest.fail("POST /api/settings without CSRF must return 403")
    if (
        client.post(
            "/api/settings",
            headers={"X-CSRF-Token": authed_csrf, "Origin": "https://evil.example"},
            json={"alert_batt_low_v": "46.5"},
        ).status_code
        != 403
    ):
        pytest.fail("Cross-origin POST /api/settings must return 403")

    if client.get("/api/backups/download/../../etc/passwd").status_code not in (400, 404):
        pytest.fail("Backup path traversal must be blocked")

    r_imp = client.post(
        "/api/param_presets/import",
        headers={"X-CSRF-Token": authed_csrf},
        json={"presets": [{"name": "test_p", "params": {"comm_baudrate": "9600", "work_mode": "太陽能優先 (SOL)"}}]},
    )
    if r_imp.status_code != 200:
        pytest.fail("Preset import failed")
    presets = client.get("/api/param_presets").get_json()["presets"]
    if "comm_baudrate" in presets[0]["params"]:
        pytest.fail("comm_baudrate was not stripped during preset import")

    old_cookie = client.get_cookie("session").value
    new_secret = secrets.token_urlsafe(14)
    r_pw = client.post(
        "/api/change_password",
        headers={"X-CSRF-Token": authed_csrf},
        json={"old_password": init_secret, "new_password": new_secret},
    )
    if r_pw.status_code != 200:
        pytest.fail("Password change failed")
    stale_client = app_mod.app.test_client()
    stale_client.set_cookie("session", old_cookie)
    if stale_client.get("/api/settings").status_code != 401:
        pytest.fail("Old session cookie must be invalidated after password change")

    if client.get("/?q=" + ("A" * 8192)).status_code >= 500:
        pytest.fail("8KB query returned 5xx")


# =====================================================================
# Group C: Live Safe-Mode Read-Only Tests (runs when TEST_BASE_URL set)
# =====================================================================

LIVE_URL = os.getenv("TEST_BASE_URL", "").rstrip("/")


@pytest.mark.skipif(not LIVE_URL, reason="未設定 TEST_BASE_URL，略過線上唯讀安全驗證")
def test_live_safe_readonly_security_controls() -> None:
    import requests

    for ep in ("/api/settings", "/api/status", "/api/backups"):
        r = requests.get(f"{LIVE_URL}{ep}", allow_redirects=False, timeout=8)
        if r.status_code not in (401, 403, 302):
            pytest.fail(f"Live endpoint {ep} returned unexpected {r.status_code}")

    r_login = requests.get(f"{LIVE_URL}/login", timeout=8)
    if r_login.status_code != 200:
        pytest.fail("Live /login did not return 200")
    if r_login.headers.get("X-Content-Type-Options") != "nosniff":
        pytest.fail("Live /login missing X-Content-Type-Options")
    if r_login.headers.get("X-Frame-Options") != "SAMEORIGIN":
        pytest.fail("Live /login missing X-Frame-Options")

    r_trav = requests.get(f"{LIVE_URL}/%2e%2e/%2e%2e/etc/passwd", allow_redirects=False, timeout=8)
    if "root:x:0:0:" in r_trav.text or r_trav.status_code not in (400, 401, 403, 404):
        pytest.fail("Live path traversal probe returned unexpected response")

    r_big = requests.get(f"{LIVE_URL}/?q={'A' * 8192}", allow_redirects=False, timeout=8)
    if r_big.status_code >= 500:
        pytest.fail("Live 8KB query returned 5xx")
