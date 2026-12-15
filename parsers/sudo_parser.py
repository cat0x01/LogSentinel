import re
from parsers.base import BaseParser, ParsedEvent, syslog_parts
class SudoParser(BaseParser):
    name="sudo"
    def can_parse(self,line): return "sudo" in line.lower()
    def parse(self,line,source=None):
        p=syslog_parts(line); msg=p[4] if p else line
        if "sudo" not in line.lower(): return None
        user=(re.search(r"(?:sudo:\s*)?(\S+)\s*:",msg) or re.search(r"user=(\S+)",msg,re.I))
        fail=any(x in msg.lower() for x in ("authentication failure","incorrect password","not allowed"))
        cmd=re.search(r"COMMAND=(.*)$",msg)
        return ParsedEvent(hostname=p[1] if p else None,event_type="sudo_authentication" if fail else "sudo_command",category="privilege",
          action="sudo",outcome="failure" if fail else "success",severity="medium" if fail else "info",username=user.group(1) if user else None,
          message=msg,raw_log=line,metadata={"command":cmd.group(1) if cmd else None})
