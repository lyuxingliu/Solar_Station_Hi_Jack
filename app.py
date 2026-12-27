"""Solar_Station_Hi_Jack 應用程式啟動入口（路由與核心邏輯已拆分至 solar_app/）。"""
from solar_app import core as _core
from solar_app.blueprints import register_blueprints
from solar_app.core import (
    _BACKUP_FILE_RE,
    _csv_safe_cell,
    _is_safe_mqtt_topic,
    _soc_state,
    _start_lan_weather_push_server,
    _validate_lan_station_ip,
    _validate_ntfy_url,
    app,
    init_db,
    refresh_daily_summary,
    scheduler_loop,
    start_mqtt,
    update_coulomb_soc,
    update_weather,
    WEB_HOST,
    WEB_PORT,
)

register_blueprints(app)


def __getattr__(name):
    return getattr(_core, name)


if __name__ == "__main__":
    init_db()
    try:
        refresh_daily_summary(days=31)
    except Exception as e:
        print("Initial daily summary error:", e)
    _start_lan_weather_push_server()
    _core.threading.Thread(target=update_weather, args=(None, True), daemon=True).start()
    start_mqtt()
    _core.threading.Thread(target=scheduler_loop, daemon=True).start()
    try:
        from waitress import serve as _waitress_serve
        _waitress_serve(app, host=WEB_HOST, port=WEB_PORT, threads=8, ident="solar-web")
    except ImportError:
        app.run(host=WEB_HOST, port=WEB_PORT, threaded=True)
