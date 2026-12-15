from pydantic import BaseModel
class AlertUpdate(BaseModel): status:str|None=None;assigned_to:str|None=None
