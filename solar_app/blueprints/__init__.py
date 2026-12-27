"""Flask Blueprints 註冊入口。"""
from .auth import auth_bp
from .inverter import inverter_bp
from .monitor import monitor_bp
from .ops import ops_bp


def register_blueprints(flask_app):
    """註冊所有功能 Blueprints 至 Flask app 實例。"""
    for bp in (auth_bp, monitor_bp, inverter_bp, ops_bp):
        if bp.name not in flask_app.blueprints:
            flask_app.register_blueprint(bp)
