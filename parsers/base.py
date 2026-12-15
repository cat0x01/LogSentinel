from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

@dataclass
class ParsedEvent:
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    hostname: str | None = None
    event_type: str = "generic"
    category: str = "system"
    action: str | None = None
    outcome: str | None = None
    severity: str = "info"
    source_ip: str | None = None
    source_port: int | None = None
    username: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    message: str = ""
    raw_log: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

class BaseParser(ABC):
    name="base"; version="1"
    @abstractmethod
    def can_parse(self,line:str)->bool: ...
    @abstractmethod
    def parse(self,line:str,source=None)->ParsedEvent|None: ...

def syslog_parts(line: str):
    import re
    m=re.match(r"^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$",line)
    if not m: return None
    return m.groups()
