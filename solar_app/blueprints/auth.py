"""auth Blueprint 路由模組。"""
from flask import Blueprint

from .. import core as _c
from ..core import *  # noqa: F401,F403
from ..core import _calc_pw_sig, _get_client_ip, _get_csrf_token, _get_widget_token, _hmac, _load_i18n_pack, _record_rate_hit

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/api/i18n/<lang>")
def api_i18n(lang):
    if lang not in SUPPORTED_LANGS:
        return jsonify({"ok": False, "error": "Unsupported language"}), 400
    pack = _load_i18n_pack(lang) or {}
    resp = jsonify({"ok": True, "lang": lang, "messages": pack})
    resp.headers["Cache-Control"] = "no-cache"
    return resp



@auth_bp.route("/login", methods=["GET", "POST"])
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
        return redirect(url_for("auth.index"))
    return render_template("login.html", error="帳號或密碼錯誤", csrf_token=_get_csrf_token(), ui_language=ui_lang)



@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))



@auth_bp.route("/api/forgot_password", methods=["POST"])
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



@auth_bp.route("/")
@login_required
def index():
    ui_lang = get_all_settings().get("ui_language", "auto")
    if ui_lang not in ALLOWED_UI_LANGS:
        ui_lang = "auto"
    return render_template("index.html", username=session.get("username", "admin"), csrf_token=_get_csrf_token(), ui_language=ui_lang, csp_nonce=getattr(g, "csp_nonce", ""))



@auth_bp.route("/manifest.json")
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



@auth_bp.route("/api/change_password", methods=["POST"])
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



@auth_bp.route("/pwa-icon-<int:size>.png")
def pwa_icon(size):
    fname = "icon-512.png" if size >= 512 else "icon-192.png"
    fpath = os.path.join(BASE_DIR, "static", fname)
    with open(fpath, "rb") as f:
        return app.response_class(f.read(), mimetype="image/png")



@auth_bp.route("/sw.js")
def pwa_sw():
    js = (
        "self.addEventListener('install', e => self.skipWaiting());\n"
        "self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));\n"
        "self.addEventListener('fetch', e => e.respondWith(fetch(e.request)));\n"
    )
    resp = app.response_class(js, mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp



@auth_bp.route("/api/widget")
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

