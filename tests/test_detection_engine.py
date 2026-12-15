from parsers.ssh_parser import SSHParser
from parsers.nginx_parser import NginxParser
def line(i,outcome="Failed password for root"):
    return f"Jul 25 14:20:0{i} host sshd[42]: {outcome} from 192.0.2.44 port {5000+i} ssh2"
def test_single_and_threshold(engine,db):
    for i in range(5):
        _,alerts=engine.process(SSHParser().parse(line(i)),"test","ssh")
    from models import Alert
    with db.Session() as s:
        names={a.title for a in s.query(Alert).all()}
        assert "Failed SSH Login" in names and "SSH Brute Force" in names
def test_success_after_bruteforce(engine,db):
    for i in range(5):engine.process(SSHParser().parse(line(i)),"test","ssh")
    success="Jul 25 14:20:09 host sshd[42]: Accepted password for root from 192.0.2.44 port 6000 ssh2"
    engine.process(SSHParser().parse(success),"test","ssh")
    from models import Alert,Incident
    with db.Session() as s:
        assert s.query(Alert).filter_by(rule_name="Successful Login After Brute Force").count()==1
        assert s.query(Incident).count()==1

def test_web_metadata_rule_matches(engine,db):
    line='192.0.2.80 - - [25/Jul/2026:14:20:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 20 "-" "pytest"'
    _,alerts=engine.process(NginxParser().parse(line),"nginx-access","nginx")
    assert any(a.title=="Web Directory Traversal" for a in alerts)

def test_web_flood_counts_only_matching_requests(engine,db):
    for i in range(10):
        line=f'192.0.2.81 - - [25/Jul/2026:14:20:00 +0000] "GET /page-{i} HTTP/1.1" 200 20 "-" "pytest"'
        _,alerts=engine.process(NginxParser().parse(line),"nginx-access","nginx")
        assert not any(a.title=="HTTP Request Flood From Client" for a in alerts)
    final='192.0.2.81 - - [25/Jul/2026:14:20:00 +0000] "GET /page-final HTTP/1.1" 200 20 "-" "pytest"'
    _,alerts=engine.process(NginxParser().parse(final),"nginx-access","nginx")
    assert any(a.title=="HTTP Request Flood From Client" for a in alerts)

def test_web_os_command_injection_detection(engine,db):
    line='192.0.2.82 - - [25/Jul/2026:14:20:00 +0000] "GET /search?q=%3Bwhoami HTTP/1.1" 400 20 "-" "pytest"'
    _,alerts=engine.process(NginxParser().parse(line),"nginx-access","nginx")
    assert any(a.title=="OS Command Injection Indicator" for a in alerts)
