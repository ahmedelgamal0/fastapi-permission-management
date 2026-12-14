"""The Piccolo app of this package.

Register it in your ``piccolo_conf.py`` so ``piccolo migrations forwards`` creates the tables::

    from piccolo.conf.apps import AppRegistry

    APP_REGISTRY = AppRegistry(
        apps=["myapp.piccolo_app", "fastapi_permission_management.stores.piccolo.piccolo_app"]
    )
"""

from __future__ import annotations

from pathlib import Path

from piccolo.conf.apps import AppConfig

from fastapi_permission_management.stores.piccolo.models import TABLES

APP_NAME = "fastapi_permission_management"

APP_CONFIG = AppConfig(
    app_name=APP_NAME,
    migrations_folder_path=str(Path(__file__).resolve().parent / "piccolo_migrations"),
    table_classes=list(TABLES),
    migration_dependencies=[],
    commands=[],
)
