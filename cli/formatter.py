from rich.table import Table
from core.constants import SEVERITY_COLORS
def severity(value):return f"[{SEVERITY_COLORS.get(value,'white')}]{value.upper()}[/]"
def rows_table(kind,rows):
    t=Table(title=f"{kind.upper()} — {len(rows)} shown",header_style="bold cyan",border_style="bright_black")
    columns={"alerts":["ID","Severity","Risk","Detection","Source IP","User","Status"],"events":["ID","Time","Type","Source IP","User","Outcome"],"incidents":["ID","Severity","Risk","Title","Alerts","Status"],"rules":["ID","Severity","Rule","Threshold","Enabled"],"sources":["ID","Name","Parser","Status","Processed"]}
    for c in columns[kind]:t.add_column(c)
    for r in rows:
        if kind=="alerts":vals=[str(r.id),severity(r.severity),str(int(r.risk_score)),r.title,r.source_ip or "—",r.username or "—",r.status]
        elif kind=="events":vals=[str(r.id),str(r.timestamp)[:19],r.event_type,r.source_ip or "—",r.username or "—",r.outcome or "—"]
        elif kind=="incidents":vals=[str(r.id),severity(r.severity),str(int(r.risk_score)),r.title,str(r.alert_count),r.status]
        elif kind=="rules":vals=[str(r.id),severity(r.severity),r.name,f"{r.threshold}/{r.time_window}s","yes" if r.enabled else "no"]
        else:vals=[str(r.id),r.name,r.parser,r.status,str(r.events_processed)]
        t.add_row(*vals)
    return t
