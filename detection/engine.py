"""Rule evaluation, database thresholds, aggregation and correlation."""
from datetime import timedelta
import hashlib,json
from sqlalchemy import select,func
from models import Event,Alert,Incident,IncidentEvent,utcnow
from detection.matcher import rule_matches
from detection.risk_score import score,severity_for

class DetectionEngine:
    def __init__(self,session_factory,rules): self.Session=session_factory; self.rules=rules
    def process(self,parsed,source_name,source_type):
        raw=parsed.raw_log[:65536]
        event=Event(timestamp=parsed.timestamp,hostname=parsed.hostname,source_name=source_name,source_type=source_type,
          event_type=parsed.event_type,category=parsed.category,action=parsed.action,outcome=parsed.outcome,severity=parsed.severity,
          source_ip=parsed.source_ip,source_port=parsed.source_port,username=parsed.username,process_name=parsed.process_name,
          process_id=parsed.process_id,message=parsed.message[:65536],raw_log=raw,parser_name=source_type,
          metadata_json=json.dumps(parsed.metadata,default=str),fingerprint=hashlib.sha256(f"{source_name}|{raw}".encode()).hexdigest())
        alerts=[]
        with self.Session() as s:
            s.add(event); s.flush()
            for rule in self.rules:
                if not rule_matches(rule,event):continue
                since=event.timestamp-timedelta(seconds=rule.window_seconds)
                if rule.id=="ssh_success_after_bruteforce":
                    failures=s.scalar(select(func.count(Event.id)).where(
                        Event.timestamp>=since,Event.event_type=="ssh_authentication",
                        Event.outcome=="failure",Event.source_ip==event.source_ip)) or 0
                    if failures<5:continue
                # A threshold must count only events that match this rule.  Counting every
                # event of the same type made a single malicious request appear to meet a
                # threshold after unrelated traffic from the same client.
                q=select(Event).where(Event.timestamp>=since,Event.event_type==event.event_type)
                for field in rule.group_by:
                    val=getattr(event,field,None)
                    if hasattr(Event,field):q=q.where(getattr(Event,field)==val)
                count=sum(1 for candidate in s.scalars(q) if rule_matches(rule,candidate))
                if count<rule.threshold:continue
                active=s.scalar(select(Alert).where(Alert.rule_name==rule.name,Alert.status.in_(["open","investigating"]),
                    Alert.source_ip==event.source_ip,Alert.username==event.username,Alert.last_seen>=since).order_by(Alert.id.desc()))
                risk,reasons=score(rule.risk_score,event,previous_alerts=bool(active),repeated=count>1,
                  success_after_failures=rule.id=="ssh_success_after_bruteforce",security_disabled=event.event_type=="service_stopped")
                evidence={"event_ids":[event.id],"match_count":count,"risk_explanation":reasons}
                if active:
                    active.occurrence_count=max(active.occurrence_count+1,count); active.last_seen=event.timestamp
                    active.risk_score=risk; active.severity=severity_for(risk,rule.severity)
                    old=json.loads(active.evidence_json); old.setdefault("event_ids",[]).append(event.id); old["match_count"]=count
                    active.evidence_json=json.dumps(old); alert=active
                else:
                    alert=Alert(title=rule.name,description=rule.description,severity=severity_for(risk,rule.severity),risk_score=risk,
                      rule_name=rule.name,event_id=event.id,source_ip=event.source_ip,username=event.username,hostname=event.hostname,
                      occurrence_count=count,first_seen=event.timestamp,last_seen=event.timestamp,mitre_tactic=rule.mitre_tactic,
                      mitre_technique=rule.mitre_technique,recommendation=rule.recommendation,evidence_json=json.dumps(evidence))
                    s.add(alert)
                s.flush(); alerts.append(alert)
            self._correlate(s,event,alerts); s.commit()
            return event,alerts
    def _correlate(self,s,event,alerts):
        compromise=any(a.title=="Successful Login After Brute Force" for a in alerts) or (
          event.event_type=="sudo_command" and event.outcome=="success" and event.username)
        if not compromise:return
        since=event.timestamp-timedelta(minutes=10)
        related=s.scalars(select(Alert).where(Alert.last_seen>=since,
          (Alert.source_ip==event.source_ip) if event.source_ip else (Alert.username==event.username))).all()
        if not any("Brute Force" in a.title for a in related):return
        incident=s.scalar(select(Incident).where(Incident.title=="Possible SSH Account Compromise",Incident.status!="resolved",
          Incident.last_seen>=since).order_by(Incident.id.desc()))
        ips=sorted({a.source_ip for a in related if a.source_ip}); users=sorted({a.username for a in related if a.username})
        if not incident:
            first_seen=min((a.first_seen for a in related),key=lambda value:value.replace(tzinfo=None))
            incident=Incident(title="Possible SSH Account Compromise",summary="Failures followed by successful authentication or privileged activity.",
              severity="critical",risk_score=100,first_seen=first_seen,last_seen=event.timestamp,
              alert_count=len(related),event_count=len(related),source_ips_json=json.dumps(ips),usernames_json=json.dumps(users),
              mitre_techniques_json=json.dumps(sorted({a.mitre_technique for a in related if a.mitre_technique})))
            s.add(incident);s.flush()
        else:
            incident.last_seen=event.timestamp;incident.alert_count=len(related);incident.event_count+=1
        for a in related:a.incident_id=incident.id
