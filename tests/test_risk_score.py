from types import SimpleNamespace
from detection.risk_score import score,severity_for
def test_score_clamps_and_modifies():
    value,reasons=score(90,SimpleNamespace(username="root"),security_disabled=True)
    assert value==100 and severity_for(value)=="critical" and reasons
