import csv,io,json,math
from datetime import datetime,timezone
from pathlib import Path
from fastapi import FastAPI,HTTPException,Request,WebSocket,WebSocketDisconnect
from fastapi.responses import HTMLResponse,StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel,Field
from sqlalchemy import asc,desc,or_
from models import Event,Alert,Incident,DetectionRule,LogSource,Comment,AuditLog,utcnow
from services.statistics_service import statistics
from services.health_service import health

class AlertPatch(BaseModel):
    status:str|None=None
    assigned_to:str|None=Field(None,max_length=255)
class IncidentPatch(AlertPatch): pass
class CommentIn(BaseModel):
    author:str="analyst"
    content:str=Field(min_length=1,max_length=5000)
class RulePatch(BaseModel):
    enabled:bool

def serialize(row):
    return {c.name:getattr(row,c.name) for c in row.__table__.columns}
def page_data(query,page,page_size):
    page=max(1,page);page_size=page_size if page_size in (10,25,50,100) else 10
    total=query.count();items=query.offset((page-1)*page_size).limit(page_size).all();pages=math.ceil(total/page_size) if total else 0
    return {"items":[serialize(x) for x in items],"pagination":{"page":page,"page_size":page_size,"total_items":total,"total_pages":pages,"has_next":page<pages,"has_previous":page>1}}

def create_app(runtime):
    app=FastAPI(title="LogSentinel",version="1.0.0",docs_url="/api/docs")
    base=Path(__file__).parent;templates=Jinja2Templates(directory=base/"templates")
    app.mount("/static",StaticFiles(directory=base/"static"),name="static")
    app.state.runtime=runtime
    def session():return runtime.database.Session()
    @app.get("/",response_class=HTMLResponse)
    def dashboard(request:Request):
        with session() as s:return templates.TemplateResponse(request,"dashboard.html",{"stats":statistics(s),"alerts":s.query(Alert).order_by(Alert.id.desc()).limit(8).all(),"incidents":s.query(Incident).order_by(Incident.id.desc()).limit(5).all(),"active":"dashboard"})
    @app.get("/alerts",response_class=HTMLResponse)
    def alerts_page(request:Request,page:int=1,severity:str|None=None,status:str|None=None,search:str|None=None):
        with session() as s:
            q=s.query(Alert)
            if severity:q=q.filter(Alert.severity==severity)
            if status:q=q.filter(Alert.status==status)
            if search:q=q.filter(or_(Alert.title.ilike(f"%{search}%"),Alert.source_ip.ilike(f"%{search}%"),Alert.username.ilike(f"%{search}%")))
            data=page_data(q.order_by(Alert.id.desc()),page,25)
            return templates.TemplateResponse(request,"alerts.html",{"data":data,"active":"alerts","severity":severity,"status":status,"search":search})
    @app.get("/alerts/{item_id}",response_class=HTMLResponse)
    def alert_detail(request:Request,item_id:int):
        with session() as s:
            row=s.get(Alert,item_id)
            if not row:raise HTTPException(404,"Alert not found")
            comments=s.query(Comment).filter_by(alert_id=item_id).order_by(Comment.id).all()
            return templates.TemplateResponse(request,"alert_details.html",{"alert":row,"comments":comments,"active":"alerts"})
    @app.get("/events",response_class=HTMLResponse)
    def events_page(request:Request,page:int=1):
        with session() as s:return templates.TemplateResponse(request,"events.html",{"data":page_data(s.query(Event).order_by(Event.id.desc()),page,25),"active":"events"})
    @app.get("/events/{item_id}",response_class=HTMLResponse)
    def event_detail(request:Request,item_id:int):
        with session() as s:
            row=s.get(Event,item_id)
            if not row:raise HTTPException(404,"Event not found")
            return templates.TemplateResponse(request,"event_details.html",{"event":row,"active":"events"})
    @app.get("/incidents",response_class=HTMLResponse)
    def incidents_page(request:Request,page:int=1):
        with session() as s:return templates.TemplateResponse(request,"incidents.html",{"data":page_data(s.query(Incident).order_by(Incident.id.desc()),page,25),"active":"incidents"})
    @app.get("/rules",response_class=HTMLResponse)
    def rules_page(request:Request):
        with session() as s:return templates.TemplateResponse(request,"rules.html",{"rules":s.query(DetectionRule).order_by(DetectionRule.severity,DetectionRule.name).all(),"active":"rules"})
    @app.get("/sources",response_class=HTMLResponse)
    def sources_page(request:Request):
        with session() as s:return templates.TemplateResponse(request,"sources.html",{"sources":s.query(LogSource).all(),"active":"sources"})
    @app.get("/health",response_class=HTMLResponse)
    def health_page(request:Request):return templates.TemplateResponse(request,"health.html",{"health":health(runtime),"active":"health"})
    @app.get("/api/v1/health")
    def api_health():return health(runtime)
    @app.get("/api/v1/stats")
    def api_stats():
        with session() as s:return statistics(s)
    @app.get("/api/v1/events")
    def api_events(page:int=1,page_size:int=10,search:str|None=None,event_type:str|None=None,source_ip:str|None=None,username:str|None=None):
        with session() as s:
            q=s.query(Event)
            if search:q=q.filter(or_(Event.message.ilike(f"%{search}%"),Event.raw_log.ilike(f"%{search}%")))
            if event_type:q=q.filter(Event.event_type==event_type)
            if source_ip:q=q.filter(Event.source_ip==source_ip)
            if username:q=q.filter(Event.username==username)
            return page_data(q.order_by(Event.timestamp.desc()),page,page_size)
    @app.get("/api/v1/events/{item_id}")
    def api_event(item_id:int):
        with session() as s:
            row=s.get(Event,item_id)
            if not row:raise HTTPException(404,"Event not found")
            return serialize(row)
    @app.get("/api/v1/alerts")
    def api_alerts(page:int=1,page_size:int=10,search:str|None=None,severity:str|None=None,status:str|None=None,source_ip:str|None=None,username:str|None=None,rule:str|None=None,sort:str="time",order:str="desc"):
        with session() as s:
            q=s.query(Alert)
            if search:q=q.filter(or_(Alert.title.ilike(f"%{search}%"),Alert.description.ilike(f"%{search}%")))
            for column,value in ((Alert.severity,severity),(Alert.status,status),(Alert.source_ip,source_ip),(Alert.username,username),(Alert.rule_name,rule)):
                if value:q=q.filter(column==value)
            col={"time":Alert.last_seen,"severity":Alert.severity,"risk":Alert.risk_score}.get(sort,Alert.last_seen)
            return page_data(q.order_by((asc if order=="asc" else desc)(col)),page,page_size)
    @app.get("/api/v1/alerts/{item_id}")
    def api_alert(item_id:int):
        with session() as s:
            row=s.get(Alert,item_id)
            if not row:raise HTTPException(404,"Alert not found")
            data=serialize(row);data["comments"]=[serialize(c) for c in s.query(Comment).filter_by(alert_id=item_id).all()];return data
    @app.patch("/api/v1/alerts/{item_id}")
    def patch_alert(item_id:int,body:AlertPatch):
        allowed={"open","investigating","resolved","false_positive","ignored"}
        if body.status and body.status not in allowed:raise HTTPException(422,"Invalid status")
        with session() as s:
            row=s.get(Alert,item_id)
            if not row:raise HTTPException(404,"Alert not found")
            if body.status:row.status=body.status;row.resolved_at=utcnow() if body.status=="resolved" else None
            if body.assigned_to is not None:row.assigned_to=body.assigned_to
            s.add(AuditLog(action="update",entity_type="alert",entity_id=str(item_id),details_json=body.model_dump_json(exclude_none=True)));s.commit();return serialize(row)
    @app.post("/api/v1/alerts/{item_id}/comments",status_code=201)
    def add_alert_comment(item_id:int,body:CommentIn):
        with session() as s:
            if not s.get(Alert,item_id):raise HTTPException(404,"Alert not found")
            row=Comment(alert_id=item_id,author=body.author,content=body.content);s.add(row);s.commit();return serialize(row)
    @app.get("/api/v1/incidents")
    def api_incidents(page:int=1,page_size:int=10,status:str|None=None,severity:str|None=None):
        with session() as s:
            q=s.query(Incident)
            if status:q=q.filter(Incident.status==status)
            if severity:q=q.filter(Incident.severity==severity)
            return page_data(q.order_by(Incident.last_seen.desc()),page,page_size)
    @app.get("/api/v1/incidents/{item_id}")
    def api_incident(item_id:int):
        with session() as s:
            row=s.get(Incident,item_id)
            if not row:raise HTTPException(404,"Incident not found")
            data=serialize(row);data["alerts"]=[serialize(a) for a in s.query(Alert).filter_by(incident_id=item_id).all()];return data
    @app.patch("/api/v1/incidents/{item_id}")
    def patch_incident(item_id:int,body:IncidentPatch):
        with session() as s:
            row=s.get(Incident,item_id)
            if not row:raise HTTPException(404,"Incident not found")
            if body.status:row.status=body.status;row.closed_at=utcnow() if body.status=="resolved" else None
            if body.assigned_to is not None:row.assigned_to=body.assigned_to
            s.commit();return serialize(row)
    @app.post("/api/v1/incidents/{item_id}/comments",status_code=201)
    def add_incident_comment(item_id:int,body:CommentIn):
        with session() as s:
            if not s.get(Incident,item_id):raise HTTPException(404,"Incident not found")
            row=Comment(incident_id=item_id,author=body.author,content=body.content);s.add(row);s.commit();return serialize(row)
    @app.get("/api/v1/rules")
    def api_rules():
        with session() as s:return {"items":[serialize(x) for x in s.query(DetectionRule).all()]}
    @app.get("/api/v1/rules/{item_id}")
    def api_rule(item_id:int):
        with session() as s:
            row=s.get(DetectionRule,item_id)
            if not row:raise HTTPException(404,"Rule not found")
            return serialize(row)
    @app.post("/api/v1/rules/reload")
    def reload_rules():return {"loaded":runtime.reload_rules()}
    @app.post("/api/v1/rules/{item_id}/test")
    def test_rule(item_id:int):return {"rule_id":item_id,"matches":0,"message":"Use stored-event test from CLI for detailed evidence."}
    @app.patch("/api/v1/rules/{item_id}")
    def patch_rule(item_id:int,body:RulePatch):
        with session() as s:
            row=s.get(DetectionRule,item_id)
            if not row:raise HTTPException(404,"Rule not found")
            row.enabled=body.enabled;s.commit()
            for r in runtime.rules:
                if r.id==row.rule_key:r.enabled=body.enabled
            return serialize(row)
    @app.get("/api/v1/sources")
    def api_sources():
        with session() as s:return {"items":[serialize(x) for x in s.query(LogSource).all()]}
    def toggle_source(item_id,enabled):
        with session() as s:
            row=s.get(LogSource,item_id)
            if not row:raise HTTPException(404,"Source not found")
            row.enabled=enabled;row.status="waiting" if enabled else "stopped";s.commit();return serialize(row)
    @app.post("/api/v1/sources/{item_id}/enable")
    def enable_source(item_id:int):return toggle_source(item_id,True)
    @app.post("/api/v1/sources/{item_id}/disable")
    def disable_source(item_id:int):return toggle_source(item_id,False)
    @app.post("/api/v1/sources/{item_id}/test")
    def test_source(item_id:int):
        with session() as s:
            row=s.get(LogSource,item_id)
            if not row:raise HTTPException(404,"Source not found")
            return {"ok":Path(row.path).is_file(),"path":row.path}
    @app.get("/api/v1/export/{kind}")
    def export(kind:str,format:str="csv"):
        if kind not in {"alerts","incidents"} or format not in {"csv","json"}:raise HTTPException(422,"Unsupported export")
        with session() as s:
            model=Alert if kind=="alerts" else Incident;data=[serialize(x) for x in s.query(model).all()]
        if format=="json":return StreamingResponse(iter([json.dumps(data,default=str)]),media_type="application/json",headers={"Content-Disposition":f'attachment; filename="{kind}.json"'})
        out=io.StringIO();w=csv.DictWriter(out,fieldnames=data[0].keys() if data else ["id"]);w.writeheader();w.writerows(data)
        return StreamingResponse(iter([out.getvalue()]),media_type="text/csv",headers={"Content-Disposition":f'attachment; filename="{kind}.csv"'})
    @app.websocket("/ws/live")
    async def live(ws:WebSocket):
        await ws.accept()
        try:
            while True:await ws.receive_text()
        except WebSocketDisconnect:return
    return app
