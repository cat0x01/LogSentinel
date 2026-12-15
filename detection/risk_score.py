from core.constants import SEVERITY_RANK
def score(base,event,previous_alerts=0,repeated=False,success_after_failures=False,allowlisted=False,security_disabled=False):
    points=int(base); reasons=[{"reason":"rule base score","points":points}]
    def add(reason,value):
        nonlocal points
        points+=value; reasons.append({"reason":reason,"points":value})
    if (event.username or "").lower() in {"root","administrator","admin"}:add("privileged target",15)
    if previous_alerts:add("source has previous alerts",10)
    if repeated:add("repeated activity",10)
    if success_after_failures:add("success after failures",30)
    if security_disabled:add("security control disabled",25)
    if allowlisted:add("allowlisted source",-20)
    return max(0,min(100,points)),reasons
def severity_for(score_value,minimum="info"):
    calculated="info" if score_value<20 else "low" if score_value<40 else "medium" if score_value<60 else "high" if score_value<80 else "critical"
    return calculated if SEVERITY_RANK[calculated]>=SEVERITY_RANK[minimum] else minimum
