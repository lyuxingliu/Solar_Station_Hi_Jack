"""monitor Blueprint 路由模組。"""
from flask import Blueprint

from .. import core as _c
from ..core import *  # noqa: F401,F403
from ..core import _get_tariff_rate_at, _is_safe_mqtt_topic, _refresh_weather_mqtt_subscription, _validate_lan_station_ip, _validate_ntfy_url

monitor_bp = Blueprint("monitor", __name__)


@monitor_bp.route("/api/alerts")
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



@monitor_bp.route("/api/test_push", methods=["POST"])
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



@monitor_bp.route("/api/peak_shave", methods=["POST"])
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



@monitor_bp.route("/api/tou_stats")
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



@monitor_bp.route("/api/status")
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



@monitor_bp.route("/api/history")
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



@monitor_bp.route("/api/control", methods=["POST"])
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



@monitor_bp.route("/api/settings", methods=["GET", "POST"])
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

