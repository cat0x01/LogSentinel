import re
from datetime import datetime
from parsers.base import BaseParser, ParsedEvent

PAT=re.compile(r'^(\S+) \S+ \S+ \[([^]]+)\] "(\S+) ([^ ]+) ([^"]+)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
class NginxParser(BaseParser):
    name="nginx"
    def can_parse(self,line): return bool(PAT.match(line))
    def parse(self,line,source=None):
        m=PAT.match(line)
        if not m or len(line)>65536:return None
        ip,ts,method,path,proto,status,size,ref,agent=m.groups()
        try: dt=datetime.strptime(ts,"%d/%b/%Y:%H:%M:%S %z")
        except ValueError: dt=ParsedEvent().timestamp
        return ParsedEvent(timestamp=dt,event_type="web_request",category="web",action=method,outcome="success" if int(status)<400 else "failure",
          source_ip=ip,message=f"{method} {path} {status}",raw_log=line,metadata={"method":method,"path":path,"protocol":proto,"status_code":int(status),"response_size":int(size) if size.isdigit() else 0,"referrer":ref,"user_agent":agent})
class ApacheParser(NginxParser): name="apache"
