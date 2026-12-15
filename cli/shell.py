import json,os,time,subprocess
from collections import deque
from pathlib import Path
from prompt_toolkit import PromptSession
from prompt_toolkit.history import FileHistory
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from sqlalchemy import or_
from cli.parser import parse_command
from cli.context import CommandContext
from cli.completer import completer
from cli.formatter import rows_table,severity
from cli.help import HELP,COMMAND_HELP
from core.constants import VERSION,PAGE_SIZES
from models import Alert,Event,Incident,DetectionRule,LogSource,Comment,utcnow
from detection.matcher import rule_matches
from services.statistics_service import statistics
from services.health_service import health
from services.export_service import export_rows
BANNER="""[bold bright_cyan]╔══════════════════════════════════════════════════════════╗
║                    LogSentinel                           ║
║            Python SOC Analysis Framework                 ║
╚══════════════════════════════════════════════════════════╝[/]"""

def live_event_context(event):
    """Build a safe, complete context line for the event that triggered an alert."""
    if not event:
        return None
    if event.event_type == "web_request":
        try:
            metadata = json.loads(event.metadata_json or "{}")
        except (TypeError, json.JSONDecodeError):
            metadata = {}
        method = metadata.get("method") or event.action or "HTTP"
        path = metadata.get("path") or event.message
        # Keep the full payload while preventing terminal-control characters.
        path = "".join(char if char >= " " else repr(char)[1:-1] for char in str(path))
        return f"request={method} {path}"
    return f"event={event.message}"

class Shell:
    def __init__(self,runtime):
        self.ctx=CommandContext(runtime);self.console=Console();self.running=True
        self.session=PromptSession(history=FileHistory(runtime.config.cli.history_file),completer=completer())
    def prompt(self):
        if self.ctx.selected_alert_id:return f"logsentinel(alert/{self.ctx.selected_alert_id}) > "
        if self.ctx.selected_rule_id:return f"logsentinel(rule/{self.ctx.selected_rule_id}) > "
        return self.ctx.runtime.config.cli.prompt
    def run(self):
        while self.running:
            try:text=self.session.prompt(self.prompt())
            except KeyboardInterrupt:continue
            except EOFError:break
            try:self.execute(text)
            except Exception as e:self.console.print(f"[red]Error:[/] {e}")
    def execute(self,text):
        c=parse_command(text)
        if not c.name:return
        if c.name in {"exit","quit"}:self.running=False;return
        if c.name=="help":
            self.console.print(COMMAND_HELP.get(c.args[0].lower(),HELP) if c.args else HELP);return
        if c.name=="commands":
            from pathlib import Path
            self.console.print(Panel(Path("COMMANDS.md").read_text(),title="Complete command reference",border_style="cyan"));return
        if c.name=="banner":self.console.print(BANNER);return
        if c.name=="version":self.console.print(f"LogSentinel {VERSION}");return
        if c.name=="clear":self.console.clear();return
        if c.name in {"status","health"}:self.console.print_json(data=health(self.ctx.runtime));return
        if c.name=="show":return self._show(c.args,c.options)
        if c.name=="source":return self._source(c.args,c.options)
        if c.name=="rule":return self._rule(c.args)
        if c.name in {"next","previous","prev","page","limit","first","last"}:return self._navigate(c)
        if c.name=="open":return self._open(c.args)
        if c.name=="back":self.ctx.selected_alert_id=self.ctx.selected_rule_id=self.ctx.selected_incident_id=None;return
        if c.name=="set" and c.args and c.args[0]=="status":return self._status(c.args[1:])
        if c.name in {"resolve","reopen"}:return self._status(([str(self.ctx.selected_alert_id)] if self.ctx.selected_alert_id else c.args)+(["resolved" if c.name=="resolve" else "open"]))
        if c.name=="assign":return self._assign(c.args)
        if c.name=="comment":return self._comment(c.args)
        if c.name=="monitor":return self._monitor(c.args,c.options)
        if c.name=="reload" and c.args==["rules"]:self.console.print(f"[green]+[/] {self.ctx.runtime.reload_rules()} rules loaded");return
        if c.name=="search":return self._search(" ".join(c.args),c.options)
        if c.name=="export":return self._export(c.args)
        self.console.print("[yellow]Unknown command.[/] Type [bold]help[/].")
    def _show(self,args,opts):
        kind=args[0].lower() if args else "alerts"; aliases={"critical":"alerts","high":"alerts","medium":"alerts","low":"alerts","info":"alerts","open":"alerts","investigating":"alerts","resolved":"alerts"}
        if kind=="techniques":return self._techniques()
        if kind=="parsers":
            table=Table(title="AVAILABLE PARSERS",header_style="bold cyan")
            table.add_column("Parser");table.add_column("Purpose")
            purposes={"ssh":"SSH authentication","sudo":"Privilege commands","nginx":"Nginx access","apache":"Apache access","auditd":"Linux audit",
              "syslog":"System journal","package":"APT/dpkg changes","web_error":"Web server errors","postgres":"PostgreSQL","vpn":"VPN connectivity",
              "network":"Network configuration","generic":"Fallback"}
            for name in self.ctx.runtime.registry.parsers:table.add_row(name,purposes.get(name,"Normalized logs"))
            self.console.print(table);return
        if kind=="stats":
            with self.ctx.runtime.database.Session() as s:self.console.print_json(data=statistics(s))
            return
        if kind in aliases:
            if kind in {"critical","high","medium","low","info"}:opts["severity"]=kind
            else:opts["status"]=kind
            kind=aliases[kind]
        models={"alerts":Alert,"events":Event,"incidents":Incident,"rules":DetectionRule,"sources":LogSource}
        if kind not in models:raise ValueError("show expects alerts, events, incidents, rules, sources, or stats")
        page=int(opts.get("page",1));limit=int(opts.get("limit",self.ctx.pagination.page_size));limit=limit if limit in PAGE_SIZES else 10
        with self.ctx.runtime.database.Session() as s:
            q=s.query(models[kind])
            for key,val in opts.items():
                attr={"ip":"source_ip","user":"username"}.get(key,key)
                if hasattr(models[kind],attr) and key not in {"page","limit"}:q=q.filter(getattr(models[kind],attr)==val)
            rows=q.order_by(models[kind].id.desc()).offset((page-1)*limit).limit(limit).all()
            self.console.print(rows_table(kind,rows))
        self.ctx.pagination.kind=kind;self.ctx.pagination.page=page;self.ctx.pagination.page_size=limit;self.ctx.pagination.filters=opts
    def _navigate(self,c):
        p=self.ctx.pagination
        if c.name=="next":p.page+=1
        elif c.name in {"previous","prev"}:p.page=max(1,p.page-1)
        elif c.name=="first":p.page=1
        elif c.name=="page" and c.args:p.page=max(1,int(c.args[0]))
        elif c.name=="limit" and c.args:p.page_size=int(c.args[0]);p.page=1
        self._show([p.kind],{**p.filters,"page":str(p.page),"limit":str(p.page_size)})
    def _open(self,args):
        if not args:raise ValueError("open [alert|event|incident|rule] <id>")
        kind="alert" if len(args)==1 else args[0];item=int(args[-1])
        model={"alert":Alert,"event":Event,"incident":Incident,"rule":DetectionRule}.get(kind)
        if not model:raise ValueError("unknown entity type")
        with self.ctx.runtime.database.Session() as s:
            row=s.get(model,item)
            if not row:raise ValueError(f"{kind} {item} not found")
            self.console.print(Panel(json.dumps({c.name:getattr(row,c.name) for c in row.__table__.columns},default=str,indent=2),title=f"{kind.title()} #{item}",border_style="cyan"))
        if kind=="alert":self.ctx.selected_alert_id=item
        elif kind=="rule":self.ctx.selected_rule_id=item
        elif kind=="incident":self.ctx.selected_incident_id=item
    def _status(self,args):
        if len(args)==1 and self.ctx.selected_alert_id:item,status=self.ctx.selected_alert_id,args[0]
        elif len(args)>=2:item,status=int(args[0]),args[1]
        else:raise ValueError("set status [id] <status>")
        if status not in {"open","investigating","resolved","false_positive","ignored"}:raise ValueError("invalid status")
        with self.ctx.runtime.database.Session() as s:
            row=s.get(Alert,item)
            if not row:raise ValueError("alert not found")
            row.status=status;row.resolved_at=utcnow() if status=="resolved" else None;s.commit()
        self.console.print(f"[green]+[/] Alert #{item} => {status}")
    def _assign(self,args):
        if len(args)==1 and self.ctx.selected_alert_id:item,name=self.ctx.selected_alert_id,args[0]
        elif len(args)>=2:item,name=int(args[0]),args[1]
        else:raise ValueError("assign [id] <analyst>")
        with self.ctx.runtime.database.Session() as s:row=s.get(Alert,item);row.assigned_to=name;s.commit()
    def _comment(self,args):
        if len(args)==1 and self.ctx.selected_alert_id:item,text=self.ctx.selected_alert_id,args[0]
        elif len(args)>=2:item,text=int(args[0])," ".join(args[1:])
        else:raise ValueError('comment [id] "text"')
        with self.ctx.runtime.database.Session() as s:s.add(Comment(alert_id=item,author="cli-analyst",content=text));s.commit()
        self.console.print("[green]+[/] Comment added")
    def _monitor(self,args,opts=None):
        action=args[0] if args else "status";m=self.ctx.runtime.monitor
        if action=="start":m.start()
        elif action=="stop":m.stop()
        elif action=="restart":m.restart()
        elif action=="live":return self._live(opts or {})
        self.console.print(f"Monitoring: [{'green' if m.active else 'yellow'}]{'active' if m.active else 'stopped'}[/] {m.counters}")
    def _live(self,opts):
        severity_filter=opts.get("severity");source_filter=opts.get("source");last_id=0
        with self.ctx.runtime.database.Session() as s:last_id=s.query(Alert.id).order_by(Alert.id.desc()).limit(1).scalar() or 0
        self.console.print("[cyan]Live alert stream started.[/] Press Ctrl+C to return.")
        try:
            while True:
                with self.ctx.runtime.database.Session() as s:
                    q=s.query(Alert).filter(Alert.id>last_id)
                    if severity_filter:q=q.filter(Alert.severity==severity_filter)
                    if source_filter:q=q.filter(Alert.rule_name.ilike(f"%{source_filter}%"))
                    rows=q.order_by(Alert.id).limit(100).all()
                    for row in rows:
                        self.console.print(f"[dim]{str(row.last_seen)[11:19]}[/] {severity(row.severity):<18} {row.title} ip={row.source_ip or '—'} user={row.username or '—'}")
                        context=live_event_context(s.get(Event,row.event_id) if row.event_id else None)
                        if context:self.console.print(Text(f"  ↳ {context}",style="dim cyan"),soft_wrap=True)
                        last_id=max(last_id,row.id)
                time.sleep(.5)
        except KeyboardInterrupt:self.console.print("[cyan]Live mode stopped; monitoring remains active.[/]")
    def _techniques(self):
        table=Table(title="MITRE ATT&CK COVERAGE",header_style="bold cyan")
        table.add_column("Technique");table.add_column("Tactic");table.add_column("Rules",justify="right");table.add_column("Detections")
        with self.ctx.runtime.database.Session() as s:rules=s.query(DetectionRule).filter(DetectionRule.mitre_technique.is_not(None)).all()
        groups={}
        for rule in rules:
            key=(rule.mitre_technique,rule.mitre_tactic or "—");groups.setdefault(key,[]).append(rule.name)
        for (technique,tactic),items in sorted(groups.items()):
            table.add_row(technique,tactic,str(len(items)),", ".join(items[:3])+("…" if len(items)>3 else ""))
        self.console.print(table)
    def _source(self,args,opts):
        if not args:raise ValueError("source enable|disable|test|tail|add <id-or-name>")
        action=args[0]
        if action=="add":
            required={"name","path","parser"}
            if not required.issubset(opts):raise ValueError("source add name=<name> path=<path> parser=<parser> [type=file]")
            path=Path(opts["path"]).resolve()
            if not path.is_file():raise ValueError("source path must be an existing file")
            if opts["parser"] not in self.ctx.runtime.registry.parsers:raise ValueError("unknown parser; run show parsers")
            with self.ctx.runtime.database.Session() as s:
                if s.query(LogSource).filter_by(name=opts["name"]).first():raise ValueError("source name already exists")
                row=LogSource(name=opts["name"],source_type=opts.get("type","file"),path=str(path),parser=opts["parser"],enabled=True,status="waiting")
                s.add(row);s.commit();self.console.print(f"[green]+[/] Added source #{row.id} {row.name}")
            return
        if len(args)<2:raise ValueError(f"source {action} <id-or-name>")
        target=args[1]
        with self.ctx.runtime.database.Session() as s:
            row=s.get(LogSource,int(target)) if target.isdigit() else s.query(LogSource).filter_by(name=target).first()
            if not row:raise ValueError("source not found")
            if action in {"enable","disable"}:
                row.enabled=action=="enable";row.status="waiting" if row.enabled else "stopped";s.commit()
                self.console.print(f"[green]+[/] {row.name} => {'enabled' if row.enabled else 'disabled'}");return
            if action=="test":
                ok=True if row.source_type=="journal" else Path(row.path).is_file() and os.access(row.path,os.R_OK)
                self.console.print(f"[{'green' if ok else 'red'}]{'READABLE' if ok else 'UNAVAILABLE'}[/] {row.path} parser={row.parser}");return
            if action=="tail":
                if row.source_type=="journal":
                    result=subprocess.run(["journalctl","--no-pager","-n",str(int(opts.get("lines",20))),"-o","short"],capture_output=True,text=True,timeout=10)
                    text=result.stdout or result.stderr
                else:
                    with Path(row.path).open(errors="replace") as handle:text="".join(deque(handle,maxlen=int(opts.get("lines",20))))
                self.console.print(Panel(text or "No log lines.",title=f"Tail: {row.name}",border_style="cyan"));return
        raise ValueError("source action must be add, enable, disable, test, or tail")
    def _rule(self,args):
        if len(args)<2:raise ValueError("rule enable|disable|test <id-or-key>")
        action,target=args[0],args[1]
        with self.ctx.runtime.database.Session() as s:
            row=s.get(DetectionRule,int(target)) if target.isdigit() else s.query(DetectionRule).filter_by(rule_key=target).first()
            if not row:raise ValueError("rule not found")
            runtime_rule=next((r for r in self.ctx.runtime.rules if r.id==row.rule_key),None)
            if action in {"enable","disable"}:
                row.enabled=action=="enable"
                if runtime_rule:runtime_rule.enabled=row.enabled
                s.commit();self.console.print(f"[green]+[/] {row.rule_key} => {'enabled' if row.enabled else 'disabled'}");return
            if action=="test":
                if not runtime_rule:raise ValueError("rule is not loaded")
                events=s.query(Event).order_by(Event.id.desc()).limit(1000).all()
                count=sum(1 for event in events if rule_matches(runtime_rule,event))
                self.console.print(f"[green]+[/] Tested against {len(events)} recent events: {count} single-event matches");return
        raise ValueError("rule action must be enable, disable, or test")
    def _search(self,text,opts):
        term=next(iter(opts.values()),text)
        with self.ctx.runtime.database.Session() as s:
            alerts=s.query(Alert).filter(or_(Alert.title.ilike(f"%{term}%"),Alert.source_ip==term,Alert.username==term)).limit(20).all()
            self.console.print(rows_table("alerts",alerts))
    def _export(self,args):
        if len(args)<2:raise ValueError("export alerts|incidents csv|json")
        with self.ctx.runtime.database.Session() as s:path=export_rows(s,args[0],args[1])
        self.console.print(f"[green]+[/] Exported to {path.resolve()}")
