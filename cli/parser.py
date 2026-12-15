import shlex
from dataclasses import dataclass
@dataclass
class ParsedCommand:
    name:str;args:list[str];options:dict[str,str]
def parse_command(text):
    parts=shlex.split(text)
    if not parts:return ParsedCommand("",[],{})
    args=[];options={}
    for p in parts[1:]:
        if "=" in p:k,v=p.split("=",1);options[k.lower()]=v
        else:args.append(p)
    return ParsedCommand(parts[0].lower(),args,options)
