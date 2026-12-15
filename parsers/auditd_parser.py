import re
from parsers.base import BaseParser, ParsedEvent
class AuditdParser(BaseParser):
    name="auditd"
    def can_parse(self,line): return "type=" in line and "audit(" in line
    def parse(self,line,source=None):
        if not self.can_parse(line): return None
        kind=(re.search(r"type=(\w+)",line) or [None,"AUDIT"])[1]
        user=(re.search(r'(?:acct|name)="?([^" ]+)',line) or [None,None])[1]
        mapping={"ADD_USER":"user_created","USER_CHAUTHTOK":"user_modified","DEL_USER":"user_deleted","ADD_GROUP":"group_modified","SERVICE_STOP":"service_stopped"}
        return ParsedEvent(event_type=mapping.get(kind,kind.lower()),category="audit",action=kind.lower(),username=user,message=line,raw_log=line,metadata={"audit_type":kind})
