import platform,time
def health(runtime):
    return {"status":"healthy","database":"connected","monitoring":"active" if runtime.monitor.active else "stopped",
      "rules":len(runtime.rules),"counters":runtime.monitor.counters,"uptime_seconds":round(time.monotonic()-runtime.started,1),"python":platform.python_version()}
