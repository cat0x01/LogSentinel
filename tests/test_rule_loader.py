from detection.rule_loader import RuleLoader
def test_rules_load():
    loader=RuleLoader("rules")
    assert len(loader.load())>=50
    assert loader.errors==[]
