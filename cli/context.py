from dataclasses import dataclass,field
@dataclass
class PaginationState:
    kind:str="alerts";page:int=1;page_size:int=10;filters:dict=field(default_factory=dict)
@dataclass
class CommandContext:
    runtime:object;selected_rule_id:int|None=None;selected_alert_id:int|None=None;selected_incident_id:int|None=None
    pagination:PaginationState=field(default_factory=PaginationState)
