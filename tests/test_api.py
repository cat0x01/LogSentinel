from fastapi.testclient import TestClient
from types import SimpleNamespace
from web.application import create_app
def test_health_and_alerts(db):
    runtime=SimpleNamespace(database=db,rules=[],monitor=SimpleNamespace(active=False,counters={}),started=0,reload_rules=lambda:0)
    client=TestClient(create_app(runtime))
    assert client.get("/api/v1/health").status_code==200
    body=client.get("/api/v1/alerts").json()
    assert body["pagination"]["page"]==1
