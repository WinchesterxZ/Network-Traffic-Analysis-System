"""Application context: wires storage, detection, alerts, pipeline and
capture together and owns operator settings.

Settings and detector configuration are persisted in SQLite so they
survive restarts. Secrets never enter this object.
"""
from __future__ import annotations

import threading
from pathlib import Path

from . import config as app_config
from .alerts import AlertService
from .capture import CaptureEngine
from .detectors import DETECTOR_CLASSES, DetectionEngine
from .detectors.base import ConfigError
from .services.events import EventBroker
from .services.pipeline import Pipeline
from .storage import Database


class AppContext:
    def __init__(self, db_path: Path | None = None,
                 data_dir: Path | None = None):
        self.data_dir = Path(data_dir) if data_dir else app_config.data_dir()
        self.captures_dir = self.data_dir / "captures"
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(db_path or (self.data_dir / "nta.db"))
        self._lock = threading.Lock()
        self._settings = app_config.merge_settings(
            self.db.get_setting("settings"))
        stored_rules = self.db.get_setting("detector_configs") or {}
        self.detector_configs = {}
        for name, cls in DETECTOR_CLASSES.items():
            try:
                self.detector_configs[name] = cls.validate_config(
                    stored_rules.get(name) or {})
            except ConfigError:
                self.detector_configs[name] = cls.defaults()
        self.events = EventBroker()
        self.detectors = DetectionEngine(
            self.detector_configs,
            trusted_arp_mappings=self._settings["network"]
            ["trusted_arp_mappings"],
            gateway_ip=self._settings["network"]["gateway_ip"])
        self.alerts = AlertService(self.db, self.settings, self.events)
        self.pipeline = Pipeline(self.db, self.detectors, self.alerts,
                                 self.settings)
        self.capture = CaptureEngine(self.db, self.pipeline, self.settings,
                                     self.captures_dir)
        # Apply persisted retention before the first capture starts.
        try:
            self.db.prune(self._settings["retention"], enforce_limits=True)
        except Exception:
            pass

    def settings(self) -> dict:
        with self._lock:
            return app_config.merge_settings(self._settings)

    def update_settings(self, candidate: dict) -> dict:
        clean = app_config.validate_settings(candidate)
        with self._lock:
            self.db.set_setting("settings", clean)
            self.db.prune(clean["retention"], enforce_limits=True)
            self._settings = clean
        self.detectors.reconfigure(
            self.detector_configs,
            trusted_arp_mappings=clean["network"]["trusted_arp_mappings"],
            gateway_ip=clean["network"]["gateway_ip"])
        return clean

    def update_detector_config(self, name: str, candidate: dict) -> dict:
        if name not in DETECTOR_CLASSES:
            raise ConfigError(f"Unknown detector: {name}")
        clean = DETECTOR_CLASSES[name].validate_config(candidate)
        with self._lock:
            self.detector_configs[name] = clean
            self.db.set_setting("detector_configs", self.detector_configs)
        settings = self.settings()
        self.detectors.reconfigure(
            self.detector_configs,
            trusted_arp_mappings=settings["network"]["trusted_arp_mappings"],
            gateway_ip=settings["network"]["gateway_ip"])
        return clean

    def reset_detector_config(self, name: str) -> dict:
        if name not in DETECTOR_CLASSES:
            raise ConfigError(f"Unknown detector: {name}")
        return self.update_detector_config(
            name, DETECTOR_CLASSES[name].defaults())

    def shutdown(self):
        self.capture.shutdown()
        self.db.close()
