"""SQLAlchemy models."""
from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, Index
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

def utcnow(): return datetime.now(timezone.utc)
def uuidstr(): return str(uuid4())

class Base(DeclarativeBase): pass

class Event(Base):
    __tablename__="events"
    id: Mapped[int]=mapped_column(primary_key=True)
    uuid: Mapped[str]=mapped_column(String(36),default=uuidstr,unique=True)
    timestamp: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow,index=True)
    received_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    hostname: Mapped[str|None]=mapped_column(String(255))
    source_name: Mapped[str]=mapped_column(String(255),default="unknown")
    source_type: Mapped[str]=mapped_column(String(64),default="generic")
    event_type: Mapped[str]=mapped_column(String(128),default="generic",index=True)
    category: Mapped[str|None]=mapped_column(String(128))
    action: Mapped[str|None]=mapped_column(String(128))
    outcome: Mapped[str|None]=mapped_column(String(32))
    severity: Mapped[str]=mapped_column(String(16),default="info")
    source_ip: Mapped[str|None]=mapped_column(String(64),index=True)
    source_port: Mapped[int|None]=mapped_column(Integer)
    destination_ip: Mapped[str|None]=mapped_column(String(64))
    destination_port: Mapped[int|None]=mapped_column(Integer)
    username: Mapped[str|None]=mapped_column(String(255),index=True)
    process_name: Mapped[str|None]=mapped_column(String(255))
    process_id: Mapped[int|None]=mapped_column(Integer)
    message: Mapped[str]=mapped_column(Text,default="")
    raw_log: Mapped[str]=mapped_column(Text,default="")
    parser_name: Mapped[str]=mapped_column(String(64),default="generic")
    parser_version: Mapped[str]=mapped_column(String(16),default="1")
    metadata_json: Mapped[str]=mapped_column(Text,default="{}")
    fingerprint: Mapped[str]=mapped_column(String(64),index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)

class Incident(Base):
    __tablename__="incidents"
    id: Mapped[int]=mapped_column(primary_key=True)
    uuid: Mapped[str]=mapped_column(String(36),default=uuidstr,unique=True)
    title: Mapped[str]=mapped_column(String(255))
    summary: Mapped[str]=mapped_column(Text,default="")
    severity: Mapped[str]=mapped_column(String(16),default="high")
    risk_score: Mapped[float]=mapped_column(Float,default=0)
    status: Mapped[str]=mapped_column(String(32),default="open")
    assigned_to: Mapped[str|None]=mapped_column(String(255))
    first_seen: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    last_seen: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    alert_count: Mapped[int]=mapped_column(Integer,default=0)
    event_count: Mapped[int]=mapped_column(Integer,default=0)
    source_ips_json: Mapped[str]=mapped_column(Text,default="[]")
    usernames_json: Mapped[str]=mapped_column(Text,default="[]")
    mitre_techniques_json: Mapped[str]=mapped_column(Text,default="[]")
    evidence_json: Mapped[str]=mapped_column(Text,default="{}")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow,onupdate=utcnow)
    closed_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True))

class Alert(Base):
    __tablename__="alerts"
    id: Mapped[int]=mapped_column(primary_key=True)
    uuid: Mapped[str]=mapped_column(String(36),default=uuidstr,unique=True)
    title: Mapped[str]=mapped_column(String(255))
    description: Mapped[str]=mapped_column(Text,default="")
    severity: Mapped[str]=mapped_column(String(16),index=True)
    risk_score: Mapped[float]=mapped_column(Float,default=0)
    status: Mapped[str]=mapped_column(String(32),default="open",index=True)
    rule_id: Mapped[int|None]=mapped_column(ForeignKey("detection_rules.id"))
    rule_name: Mapped[str]=mapped_column(String(255))
    event_id: Mapped[int|None]=mapped_column(ForeignKey("events.id"))
    incident_id: Mapped[int|None]=mapped_column(ForeignKey("incidents.id"))
    source_ip: Mapped[str|None]=mapped_column(String(64),index=True)
    username: Mapped[str|None]=mapped_column(String(255))
    hostname: Mapped[str|None]=mapped_column(String(255))
    occurrence_count: Mapped[int]=mapped_column(Integer,default=1)
    first_seen: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    last_seen: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    mitre_tactic: Mapped[str|None]=mapped_column(String(128))
    mitre_technique: Mapped[str|None]=mapped_column(String(128))
    recommendation: Mapped[str]=mapped_column(Text,default="")
    evidence_json: Mapped[str]=mapped_column(Text,default="{}")
    assigned_to: Mapped[str|None]=mapped_column(String(255))
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow,onupdate=utcnow)
    resolved_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True))
    event: Mapped[Event|None]=relationship()

class DetectionRule(Base):
    __tablename__="detection_rules"
    id: Mapped[int]=mapped_column(primary_key=True)
    rule_key: Mapped[str]=mapped_column(String(128),unique=True,index=True)
    name: Mapped[str]=mapped_column(String(255))
    description: Mapped[str]=mapped_column(Text,default="")
    category: Mapped[str]=mapped_column(String(128),default="detection")
    severity: Mapped[str]=mapped_column(String(16))
    risk_score: Mapped[float]=mapped_column(Float)
    enabled: Mapped[bool]=mapped_column(Boolean,default=True)
    source_types_json: Mapped[str]=mapped_column(Text,default="[]")
    event_types_json: Mapped[str]=mapped_column(Text,default="[]")
    conditions_json: Mapped[str]=mapped_column(Text,default="[]")
    group_by_json: Mapped[str]=mapped_column(Text,default="[]")
    threshold: Mapped[int]=mapped_column(Integer,default=1)
    time_window: Mapped[int]=mapped_column(Integer,default=60)
    mitre_tactic: Mapped[str|None]=mapped_column(String(128))
    mitre_technique: Mapped[str|None]=mapped_column(String(128))
    recommendation: Mapped[str]=mapped_column(Text,default="")
    yaml_path: Mapped[str]=mapped_column(String(512))
    version: Mapped[int]=mapped_column(Integer,default=1)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow,onupdate=utcnow)

class LogSource(Base):
    __tablename__="log_sources"
    id: Mapped[int]=mapped_column(primary_key=True)
    name: Mapped[str]=mapped_column(String(255),unique=True)
    source_type: Mapped[str]=mapped_column(String(64))
    path: Mapped[str]=mapped_column(String(1024))
    parser: Mapped[str]=mapped_column(String(64))
    enabled: Mapped[bool]=mapped_column(Boolean,default=True)
    status: Mapped[str]=mapped_column(String(32),default="stopped")
    last_event_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True))
    last_error: Mapped[str|None]=mapped_column(Text)
    events_processed: Mapped[int]=mapped_column(Integer,default=0)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow,onupdate=utcnow)

class Comment(Base):
    __tablename__="comments"
    id: Mapped[int]=mapped_column(primary_key=True)
    alert_id: Mapped[int|None]=mapped_column(ForeignKey("alerts.id"))
    incident_id: Mapped[int|None]=mapped_column(ForeignKey("incidents.id"))
    author: Mapped[str]=mapped_column(String(255),default="analyst")
    content: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)

class Setting(Base):
    __tablename__="settings"
    id: Mapped[int]=mapped_column(primary_key=True)
    key: Mapped[str]=mapped_column(String(255),unique=True)
    value: Mapped[str]=mapped_column(Text)

class AuditLog(Base):
    __tablename__="audit_logs"
    id: Mapped[int]=mapped_column(primary_key=True)
    action: Mapped[str]=mapped_column(String(128))
    entity_type: Mapped[str]=mapped_column(String(64))
    entity_id: Mapped[str]=mapped_column(String(64))
    details_json: Mapped[str]=mapped_column(Text,default="{}")
    actor: Mapped[str]=mapped_column(String(255),default="analyst")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)

class IncidentEvent(Base):
    __tablename__="incident_events"
    incident_id: Mapped[int]=mapped_column(ForeignKey("incidents.id"),primary_key=True)
    event_id: Mapped[int]=mapped_column(ForeignKey("events.id"),primary_key=True)
