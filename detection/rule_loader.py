from dataclasses import dataclass,field
from pathlib import Path
from typing import Any
import yaml
from core.exceptions import RuleValidationError

OPS={"equals","not_equals","contains","not_contains","starts_with","ends_with","regex","in","not_in","greater_than","greater_than_or_equal","less_than","less_than_or_equal","exists","not_exists","cidr_contains"}
@dataclass
class Rule:
    id:str; name:str; description:str; version:int; enabled:bool
    source_types:list[str]; event_types:list[str]; conditions:list[dict[str,Any]]
    condition_mode:str; severity:str; risk_score:int; group_by:list[str]
    threshold:int; window_seconds:int; mitre_tactic:str|None; mitre_technique:str|None
    recommendation:str; path:str=""; category:str="detection"

class RuleLoader:
    def __init__(self,directory): self.directory=Path(directory); self.errors=[]
    def load(self):
        rules=[]; self.errors=[]
        for path in sorted(self.directory.glob("*.yaml")):
            try:
                d=yaml.safe_load(path.read_text()) or {}; match=d.get("match",{}); threshold=d.get("threshold",{})
                if not d.get("id") or not d.get("name"): raise RuleValidationError("id and name are required")
                conditions=match.get("conditions",[])
                for c in conditions:
                    if c.get("operator") not in OPS: raise RuleValidationError(f"unsupported operator {c.get('operator')}")
                rules.append(Rule(d["id"],d["name"],d.get("description",""),int(d.get("version",1)),bool(d.get("enabled",True)),
                    match.get("source_types",[]),match.get("event_types",[]),conditions,match.get("condition_mode","all"),
                    d.get("severity","info"),int(d.get("risk_score",0)),d.get("group_by",[]),
                    int(threshold.get("count",1)),int(threshold.get("window_seconds",60)),d.get("mitre",{}).get("tactic"),
                    d.get("mitre",{}).get("technique_id"),d.get("recommendation",""),str(path),d.get("category","detection")))
            except Exception as e:self.errors.append(f"{path.name}: {e}")
        return rules
