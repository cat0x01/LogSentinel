from datetime import timedelta
from sqlalchemy import func
from models import Event,Alert,Incident,LogSource,utcnow
def statistics(session):
    today=utcnow().replace(hour=0,minute=0,second=0,microsecond=0)
    return {
      "events_today":session.query(func.count(Event.id)).filter(Event.timestamp>=today).scalar() or 0,
      "open_alerts":session.query(func.count(Alert.id)).filter(Alert.status.in_(["open","investigating"])).scalar() or 0,
      "critical_alerts":session.query(func.count(Alert.id)).filter(Alert.severity=="critical",Alert.status.in_(["open","investigating"])).scalar() or 0,
      "high_alerts":session.query(func.count(Alert.id)).filter(Alert.severity=="high",Alert.status.in_(["open","investigating"])).scalar() or 0,
      "active_incidents":session.query(func.count(Incident.id)).filter(Incident.status!="resolved").scalar() or 0,
      "monitored_sources":session.query(func.count(LogSource.id)).filter(LogSource.enabled==True).scalar() or 0}
