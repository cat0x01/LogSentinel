from datetime import timedelta
from models import Event,Alert,utcnow
def cleanup(session,event_days=30,alert_days=90):
    session.query(Event).filter(Event.created_at<utcnow()-timedelta(days=event_days)).delete()
    session.query(Alert).filter(Alert.created_at<utcnow()-timedelta(days=alert_days),Alert.status.in_(["resolved","false_positive","ignored"])).delete()
    session.commit()
