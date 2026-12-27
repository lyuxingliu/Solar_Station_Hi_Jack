"""ops Blueprint 路由模組。"""
from flask import Blueprint

from .. import core as _c
from ..core import *  # noqa: F401,F403
from ..core import _BACKUP_FILE_RE, _csv_safe_cell, _get_client_ip, _ingest_ecowitt_or_wu_params, _is_safe_mqtt_topic, _publish_surplus_mqtt, _record_rate_hit, _validate_lan_station_ip, _verify_weather_push_auth

ops_bp = Blueprint("ops", __name__)


@ops_bp.route("/api/reports/summary")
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



@ops_bp.route("/api/reports/export.csv")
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



@ops_bp.route("/api/ha/publish", methods=["POST"])
@login_required
def api_ha_publish():
    cfg = get_all_settings()
    if cfg.get("ha_discovery_enabled", "0") != "1":
        return jsonify({"ok": False, "error": "請先啟用 Home Assistant MQTT 自動探索並儲存設定"}), 400
    ok = publish_ha_discovery(cfg, force=True)
    if ok:
        _c._ha_last_state_ts = 0.0
        publish_ha_state(cfg=cfg)
        add_audit_log(session.get("username", "admin"), "system", "手動發布 Home Assistant MQTT 探索封包")
        return jsonify({"ok": True, "message": "已成功發布 Home Assistant 探索設定與即時狀態"})
    return jsonify({"ok": False, "error": "MQTT 尚未連線或主題格式不正確"}), 500



@ops_bp.route("/api/surplus/test", methods=["POST"])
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



@ops_bp.route("/api/audit_logs")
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



@ops_bp.route("/api/backups")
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



@ops_bp.route("/api/backups/create", methods=["POST"])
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



@ops_bp.route("/api/backups/download/<filename>")
@login_required
def api_backups_download(filename):
    if not _BACKUP_FILE_RE.match(filename or ""):
        return jsonify({"ok": False, "error": "無效的備份檔名"}), 400
    full_path = os.path.join(BACKUP_DIR, filename)
    if not os.path.isfile(full_path):
        return jsonify({"ok": False, "error": "備份檔不存在"}), 404
    add_audit_log(session.get("username", "admin"), "system", f"下載資料庫備份 {filename}")
    return send_file(full_path, as_attachment=True, download_name=filename, mimetype="application/gzip")



@ops_bp.route("/api/weather/push", methods=["GET", "POST"])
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



@ops_bp.route("/api/dtu/ping", methods=["POST"])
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



@ops_bp.route("/api/weather")
@login_required
def api_weather_get():
    return jsonify({"ok": True, "weather": get_weather_snapshot()})



@ops_bp.route("/api/weather/refresh", methods=["POST"])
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

