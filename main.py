#!/usr/bin/env python3
"""LogSentinel unified launcher."""
import argparse,signal,sys,threading,time
import uvicorn
from rich.console import Console
from core.runtime import ApplicationRuntime
from cli.shell import Shell,BANNER
from web.application import create_app

def arguments():
    p=argparse.ArgumentParser(description="Defensive SOC log analysis framework")
    p.add_argument("--cli-only",action="store_true");p.add_argument("--web-only",action="store_true")
    p.add_argument("--no-monitor",action="store_true");p.add_argument("--host");p.add_argument("--port",type=int);p.add_argument("--log")
    p.add_argument("--config",default="config.yaml");p.add_argument("--debug",action="store_true");return p.parse_args()
def start_web(runtime,host,port):
    runtime.web_server=uvicorn.Server(uvicorn.Config(create_app(runtime),host=host,port=port,log_level="warning",reload=False))
    runtime.web_thread=threading.Thread(target=runtime.web_server.run,name="web-server",daemon=True);runtime.web_thread.start()
def main():
    args=arguments();console=Console();runtime=ApplicationRuntime(args.config).initialize()
    def request_shutdown(_signum,_frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,request_shutdown)
    if args.debug:runtime.config.application.debug=True
    if args.host:runtime.config.web.host=args.host
    if args.port:runtime.config.web.port=args.port
    if args.log:
        from models import LogSource
        with runtime.database.Session() as s:s.add(LogSource(name="command-line",source_type="file",path=args.log,parser="generic",enabled=True));s.commit()
    if runtime.config.web.host=="0.0.0.0":console.print("[bold yellow]Warning:[/] dashboard is exposed on every network interface.")
    if not args.no_monitor:runtime.start_monitoring()
    if not args.cli_only:start_web(runtime,runtime.config.web.host,runtime.config.web.port)
    console.print(BANNER)
    console.print(f"[green]+[/] Database          : Connected\n[green]+[/] Detection rules   : {len(runtime.rules)} loaded\n[green]+[/] Monitoring engine : {'Active' if runtime.monitor.active else 'Stopped'}")
    if not args.cli_only:console.print(f"[green]+[/] Web dashboard     : [link=http://{runtime.config.web.host}:{runtime.config.web.port}]http://{runtime.config.web.host}:{runtime.config.web.port}[/link]")
    try:
        if args.web_only:
            while runtime.web_thread and runtime.web_thread.is_alive():time.sleep(.25)
        else:Shell(runtime).run()
    except KeyboardInterrupt:pass
    finally:runtime.shutdown();console.print("[cyan]LogSentinel stopped cleanly.[/]")
if __name__=="__main__":main()
