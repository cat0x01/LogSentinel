import pytest
from core.config import AppConfig
from core.database import DatabaseManager
from detection.rule_loader import RuleLoader
from detection.engine import DetectionEngine
@pytest.fixture
def db(tmp_path):
    manager=DatabaseManager(f"sqlite:///{tmp_path/'test.db'}");manager.initialize();yield manager;manager.close()
@pytest.fixture
def engine(db):
    rules=RuleLoader("rules").load();return DetectionEngine(db.Session,rules)
