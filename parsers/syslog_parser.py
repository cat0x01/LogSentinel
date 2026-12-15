from parsers.base import BaseParser,ParsedEvent,syslog_parts
class SyslogParser(BaseParser):
    name="syslog"
    def can_parse(self,line): return syslog_parts(line) is not None
    def parse(self,line,source=None):
        p=syslog_parts(line)
        if not p:return None
        return ParsedEvent(hostname=p[1],process_name=p[2],process_id=int(p[3]) if p[3] else None,message=p[4],raw_log=line)
