from parsers.ssh_parser import SSHParser
from parsers.nginx_parser import NginxParser
from parsers.registry import ParserRegistry
from parsers.system_parser import PackageParser,PostgresParser
def test_ssh_failed_login():
    e=SSHParser().parse("Jul 25 14:20:01 host sshd[42]: Failed password for root from 192.0.2.4 port 5000 ssh2")
    assert (e.outcome,e.username,e.source_ip)==("failure","root","192.0.2.4")
def test_ssh_success():
    e=SSHParser().parse("Jul 25 14:20:01 host sshd[42]: Accepted publickey for analyst from 192.0.2.5 port 5001 ssh2")
    assert e.outcome=="success" and e.metadata["auth_method"]=="publickey"
def test_invalid_user():
    e=SSHParser().parse("Jul 25 14:20:01 host sshd[42]: Invalid user ghost from 192.0.2.6")
    assert e.metadata["invalid_user"] is True
def test_nginx():
    e=NginxParser().parse('192.0.2.8 - - [25/Jul/2026:14:20:00 +0000] "GET / HTTP/1.1" 200 12 "-" "pytest"')
    assert e.metadata["status_code"]==200 and e.metadata["path"]=="/"
def test_malformed():
    assert SSHParser().parse("not ssh") is None

def test_auto_parser_records_real_parser():
    e=ParserRegistry().parse("Jul 25 14:20:01 host sshd[42]: Failed password for root from 192.0.2.4 port 5000 ssh2","auto")
    assert e.metadata["_parser"]=="ssh"

def test_package_and_database_parsers():
    package=PackageParser().parse("2026-07-25 10:00:00 remove fail2ban:all 1.0")
    database=PostgresParser().parse("FATAL: password authentication failed for user=admin host=192.0.2.20")
    assert package.metadata["operation"]=="remove"
    assert database.outcome=="failure" and database.source_ip=="192.0.2.20"
