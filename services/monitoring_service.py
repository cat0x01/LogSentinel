import logging,threading,time
from collectors.file_collector import FileCollector
from collectors.journal_collector import JournalCollector
from models import LogSource,utcnow
class MonitoringService:
    def __init__(self,config,session_factory,registry,engine):
        self.config=config;self.Session=session_factory;self.registry=registry;self.engine=engine
        self.stop_event=threading.Event();self.thread=None
        self.counters={"processed":0,"skipped":0,"invalid":0,"alerted":0}
        self.collectors={}
    @property
    def active(self):return bool(self.thread and self.thread.is_alive())
    def start(self):
        if self.active:return
        with self.Session() as s:
            s.query(LogSource).filter_by(enabled=True).update({"status":"waiting"})
            s.commit()
        self.stop_event.clear();self.thread=threading.Thread(target=self._run,name="monitor",daemon=True);self.thread.start()
    def stop(self):
        self.stop_event.set()
        if self.thread and self.thread is not threading.current_thread():self.thread.join(timeout=3)
        with self.Session() as s:
            s.query(LogSource).filter_by(enabled=True).update({"status":"stopped"})
            s.commit()
    def restart(self):self.stop();self.start()
    def _run(self):
        while not self.stop_event.is_set():
            with self.Session() as s:sources=s.query(LogSource).filter_by(enabled=True).all()
            for source in sources:
                try:
                    collector_type = JournalCollector if source.source_type == "journal" else FileCollector
                    collector=self.collectors.setdefault(source.id,collector_type(source.path,self.config.monitoring.process_existing_lines))
                    with self.Session() as s:
                        row=s.get(LogSource,source.id);row.status="active";row.last_error=None;s.commit()
                    for line in collector.poll():
                        if len(line)>self.config.monitoring.max_line_length:self.counters["skipped"]+=1;continue
                        parsed=self.registry.parse(line,source.parser,source)
                        if not parsed:self.counters["invalid"]+=1;continue
                        detected_type=parsed.metadata.pop("_parser",source.parser)
                        _,alerts=self.engine.process(parsed,source.name,detected_type)
                        self.counters["processed"]+=1;self.counters["alerted"]+=len(alerts)
                        with self.Session() as s:
                            row=s.get(LogSource,source.id);row.events_processed+=1;row.last_event_at=utcnow();row.status="active";s.commit()
                except Exception as exc:
                    logging.exception("source %s failed",source.name)
                    with self.Session() as s:
                        row=s.get(LogSource,source.id);row.last_error=str(exc)[:1000];row.status="error";s.commit()
            self.stop_event.wait(self.config.monitoring.polling_interval)
