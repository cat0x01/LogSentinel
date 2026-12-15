from cli.parser import parse_command
from cli.shell import live_event_context
from parsers.nginx_parser import NginxParser
def test_cli_parser():
    c=parse_command('show alerts severity=high status=open limit=25')
    assert c.name=="show" and c.args==["alerts"] and c.options["severity"]=="high"

def test_live_web_alert_context_includes_full_payload():
    event=NginxParser().parse('192.0.2.82 - - [25/Jul/2026:14:20:00 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 400 20 "-" "pytest"')
    from types import SimpleNamespace
    stored=SimpleNamespace(event_type=event.event_type,action=event.action,message=event.message,metadata_json=__import__('json').dumps(event.metadata))
    assert live_event_context(stored)=="request=GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E"
