"""Parsers for real system/application logs not using access-log formats."""
import re
from parsers.base import BaseParser,ParsedEvent

class PackageParser(BaseParser):
    name="package"
    def can_parse(self,line):return bool(re.search(r"\b(install|upgrade|remove|purge|Start-Date:|Commandline:)\b",line,re.I))
    def parse(self,line,source=None):
        if not line.strip():return None
        op=re.search(r"\b(install|upgrade|remove|purge|configure|trigproc|startup)\b",line,re.I)
        package=re.search(r"(?:install|upgrade|remove|purge|configure)\s+([^\s:]+)",line,re.I)
        return ParsedEvent(event_type="package_change",category="software",action=op.group(1).lower() if op else "package_activity",
          message=line,raw_log=line,metadata={"operation":op.group(1).lower() if op else None,"package":package.group(1) if package else None})

class WebErrorParser(BaseParser):
    name="web_error"
    def can_parse(self,line):return bool(line.strip())
    def parse(self,line,source=None):
        if not line.strip():return None
        level=re.search(r"\[(?:\w+:)?(emerg|alert|crit|error|warn|notice|info|debug)\]",line,re.I)
        ip=re.search(r"(?:client|remote)\s*:?\s*([0-9a-fA-F:.]+)",line,re.I)
        return ParsedEvent(event_type="web_server_error",category="web",outcome="failure",
          severity="high" if level and level.group(1).lower() in {"emerg","alert","crit"} else "medium",
          source_ip=ip.group(1) if ip else None,message=line,raw_log=line,
          metadata={"log_level":level.group(1).lower() if level else "error"})

class PostgresParser(BaseParser):
    name="postgres"
    def can_parse(self,line):return bool(line.strip())
    def parse(self,line,source=None):
        if not line.strip():return None
        user=re.search(r"user=([^\s,]+)",line);ip=re.search(r"host=([0-9a-fA-F:.]+)",line)
        failure=bool(re.search(r"\b(FATAL|PANIC|authentication failed|password authentication failed)\b",line,re.I))
        return ParsedEvent(event_type="database_event",category="database",outcome="failure" if failure else None,
          severity="high" if failure else "info",source_ip=ip.group(1) if ip else None,username=user.group(1) if user else None,
          message=line,raw_log=line,metadata={"fatal":failure})

class VPNParser(BaseParser):
    name="vpn"
    def can_parse(self,line):return bool(line.strip())
    def parse(self,line,source=None):
        if not line.strip():return None
        ip=re.search(r"\b(?:endpoint|peer|server)[^0-9a-fA-F]*([0-9a-fA-F:.]+)",line,re.I)
        disconnected=bool(re.search(r"(disconnect|tunnel.*down|connection.*failed|offline)",line,re.I))
        return ParsedEvent(event_type="vpn_connection",category="network",action="disconnect" if disconnected else "connection",
          outcome="failure" if disconnected else None,source_ip=ip.group(1) if ip else None,message=line,raw_log=line)

class NetworkParser(BaseParser):
    name="network"
    def can_parse(self,line):return bool(line.strip())
    def parse(self,line,source=None):
        old=re.search(r"(?:old|permanent|Current MAC):?\s*([0-9a-f:]{17})",line,re.I)
        new=re.search(r"(?:new|New MAC):?\s*([0-9a-f:]{17})",line,re.I)
        return ParsedEvent(event_type="network_configuration",category="network",action="mac_change",
          message=line,raw_log=line,metadata={"old_mac":old.group(1) if old else None,"new_mac":new.group(1) if new else None})
