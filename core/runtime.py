import json,time,threading
from pathlib import Path
from sqlalchemy import select
from core.config import load_config
from core.database import DatabaseManager
from core.logging_config import configure_logging
from detection.rule_loader import RuleLoader
from detection.engine import DetectionEngine
from parsers.registry import ParserRegistry
from services.monitoring_service import MonitoringService
from models import DetectionRule,LogSource

class ApplicationRuntime:
    def __init__(self,config_path="config.yaml"):
        self.config=load_config(config_path);self.started=time.monotonic();self.web_server=None;self.web_thread=None
    def initialize(self):
        configure_logging(self.config.application.debug)
        for p in ("storage","storage/samples","storage/exports"):Path(p).mkdir(parents=True,exist_ok=True)
        self.database=DatabaseManager(self.config.database.url,self.config.database.echo);self.database.initialize()
        loader=RuleLoader(self.config.base_dir/self.config.detection.rules_directory);self.rules=loader.load();self.rule_errors=loader.errors
        self._sync();self.registry=ParserRegistry();self.engine=DetectionEngine(self.database.Session,self.rules)
        self.monitor=MonitoringService(self.config,self.database.Session,self.registry,self.engine)
        return self
    def _sync(self):
        with self.database.Session() as s:
            for r in self.rules:
                row=s.scalar(select(DetectionRule).where(DetectionRule.rule_key==r.id))
                values=dict(name=r.name,description=r.description,category=r.category,severity=r.severity,risk_score=r.risk_score,enabled=r.enabled,
                  source_types_json=json.dumps(r.source_types),event_types_json=json.dumps(r.event_types),conditions_json=json.dumps(r.conditions),
                  group_by_json=json.dumps(r.group_by),threshold=r.threshold,time_window=r.window_seconds,mitre_tactic=r.mitre_tactic,
                  mitre_technique=r.mitre_technique,recommendation=r.recommendation,yaml_path=r.path,version=r.version)
                if row:
                    persisted_enabled=row.enabled
                    for k,v in values.items():
                        if k!="enabled":setattr(row,k,v)
                    r.enabled=persisted_enabled
                else:s.add(DetectionRule(rule_key=r.id,**values))
            configured=list(self.config.sources)
            for src in configured:
                row=s.scalar(select(LogSource).where(LogSource.name==src.name))
                values={"source_type":src.type,"path":src.path if src.type=="journal" else (str((self.config.base_dir/src.path).resolve()) if not Path(src.path).is_absolute() else src.path),
                        "parser":src.parser,"enabled":src.enabled}
                if row:
                    for k,v in values.items():
                        if k!="enabled":setattr(row,k,v)
                else:s.add(LogSource(name=src.name,**values))
            s.commit()
    def start_monitoring(self):
        if self.config.monitoring.enabled:self.monitor.start()
    def reload_rules(self):
        self.rules=RuleLoader(self.config.base_dir/self.config.detection.rules_directory).load()
        with self.database.Session() as s:
            states={row.rule_key:row.enabled for row in s.query(DetectionRule).all()}
        for rule in self.rules:
            if rule.id in states:rule.enabled=states[rule.id]
        self.engine.rules=self.rules;return len(self.rules)
    def shutdown(self):
        if hasattr(self,"monitor"):self.monitor.stop()
        if self.web_server:self.web_server.should_exit=True
        if self.web_thread:self.web_thread.join(timeout=3)
        if hasattr(self,"database"):self.database.close()
