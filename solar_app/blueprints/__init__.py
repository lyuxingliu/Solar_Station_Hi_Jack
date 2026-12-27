"""Flask Blueprints 註冊入口。"""
from .auth import auth_bp
from .inverter import inverter_bp
from .monitor import monitor_bp
from .ops import ops_bp


def register_blueprints(flask_app):
    """註冊所有功能 Blueprints 至 Flask app 實例。"""
    flask_app.register_blueprint(auth_bp)
    flask_app.register_blueprint(monitor_bp)
    flask_app.register_blueprint(inverter_bp)
    flask_app.register_blueprint(ops_bp)
