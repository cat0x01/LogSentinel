from parsers.base import BaseParser,ParsedEvent
class GenericParser(BaseParser):
    name="generic"
    def can_parse(self,line): return bool(line.strip())
    def parse(self,line,source=None): return ParsedEvent(message=line,raw_log=line) if line.strip() else None
