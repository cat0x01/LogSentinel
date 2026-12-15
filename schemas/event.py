from pydantic import BaseModel
class EventFilter(BaseModel): event_type:str|None=None;source_ip:str|None=None;username:str|None=None
