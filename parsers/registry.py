from parsers.ssh_parser import SSHParser
from parsers.sudo_parser import SudoParser
from parsers.nginx_parser import NginxParser,ApacheParser
from parsers.auditd_parser import AuditdParser
from parsers.syslog_parser import SyslogParser
from parsers.generic_parser import GenericParser
from parsers.system_parser import PackageParser,WebErrorParser,PostgresParser,VPNParser,NetworkParser
class ParserRegistry:
    def __init__(self):
        self.parsers={p.name:p for p in [SSHParser(),SudoParser(),NginxParser(),ApacheParser(),AuditdParser(),SyslogParser(),
          PackageParser(),WebErrorParser(),PostgresParser(),VPNParser(),NetworkParser(),GenericParser()]}
    def parse(self,line,name="generic",source=None):
        if name=="auto":
            for parser_name in ("ssh","sudo","auditd","nginx","apache","syslog"):
                candidate=self.parsers[parser_name]
                try:
                    if candidate.can_parse(line):
                        result=candidate.parse(line,source)
                        if result:
                            result.metadata["_parser"]=parser_name
                            return result
                except (ValueError,TypeError,OverflowError):
                    continue
            result=self.parsers["generic"].parse(line,source)
            if result:result.metadata["_parser"]="journal"
            return result
        parser=self.parsers.get(name,self.parsers["generic"])
        try:
            result=parser.parse(line,source)
            if result:
                result.metadata["_parser"]=parser.name
                return result
            for candidate in self.parsers.values():
                if candidate is not parser and candidate.name!="generic" and candidate.can_parse(line):
                    result=candidate.parse(line,source)
                    if result:
                        result.metadata["_parser"]=candidate.name
                        return result
            result=self.parsers["generic"].parse(line,source)
            if result:result.metadata["_parser"]="generic"
            return result
        except (ValueError,TypeError,OverflowError):return None
