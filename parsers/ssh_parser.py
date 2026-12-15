import re
from parsers.base import BaseParser, ParsedEvent, syslog_parts

class SSHParser(BaseParser):
    name="ssh"
    def can_parse(self,line): return "sshd" in line.lower()
    def parse(self,line,source=None):
        if not line or len(line)>65536: return None
        p=syslog_parts(line); message=p[4] if p else line
        ev=ParsedEvent(hostname=p[1] if p else None,process_name="sshd",process_id=int(p[3]) if p and p[3] else None,
                       event_type="ssh_authentication",category="authentication",raw_log=line,message=message)
        failed=re.search(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port (\d+)",message,re.I)
        invalid=re.search(r"Invalid user (\S+) from ([0-9a-fA-F:.]+)",message,re.I)
        accepted=re.search(r"Accepted (password|publickey) for (\S+) from ([0-9a-fA-F:.]+) port (\d+)",message,re.I)
        pam=re.search(r"authentication failure.*?rhost=([^ ]+).*?user=([^ ]*)",message,re.I)
        if failed:
            ev.username,ev.source_ip,port=failed.groups(); ev.source_port=int(port); ev.outcome="failure"; ev.action="login"; ev.severity="low"
        elif invalid:
            ev.username,ev.source_ip=invalid.groups(); ev.outcome="failure"; ev.action="login"; ev.severity="low"; ev.metadata["invalid_user"]=True
        elif accepted:
            method,ev.username,ev.source_ip,port=accepted.groups(); ev.source_port=int(port); ev.outcome="success"; ev.action="login"; ev.metadata["auth_method"]=method
            if ev.username=="root": ev.metadata["root_login"]=True
        elif pam:
            ev.source_ip,ev.username=pam.groups(); ev.outcome="failure"; ev.action="login"
        elif any(x in message.lower() for x in ("connection closed","disconnected")):
            ev.event_type="ssh_connection"; ev.action="disconnect"
        else: return None
        return ev
