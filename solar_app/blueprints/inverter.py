"""inverter Blueprint 路由模組。"""
from flask import Blueprint

from .. import core as _c
from ..core import *  # noqa: F401,F403
from ..core import _get_client_ip, _pending_param_lock, _pending_param_writes, _record_rate_hit

inverter_bp = Blueprint("inverter", __name__)


@inverter_bp.route("/api/inverter_params/sync", methods=["POST"])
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



@inverter_bp.route("/api/inverter_params", methods=["GET", "POST"])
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
    dispatched = []
    failed = []
    errors = []
    other_changed = {}
    confirmed_db_updates = {}

    _c._rpc_batch_active = True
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
        _c._rpc_batch_active = False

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



@inverter_bp.route("/api/param_presets", methods=["GET", "POST"])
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



@inverter_bp.route("/api/param_presets/<int:pid>", methods=["DELETE"])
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



@inverter_bp.route("/api/param_presets/<int:pid>/apply", methods=["POST"])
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

    dispatched, failed, errors = [], [], []
    confirmed_db_updates = {}
    _c._rpc_batch_active = True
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
        _c._rpc_batch_active = False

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



@inverter_bp.route("/api/param_presets/import", methods=["POST"])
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

