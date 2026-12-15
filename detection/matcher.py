import ipaddress,json,re
def get_value(event,field):
    if hasattr(event,field): return getattr(event,field)
    metadata=getattr(event,"metadata",None)
    if isinstance(metadata,dict): return metadata.get(field)
    if hasattr(event,"metadata_json"):
        try:return json.loads(event.metadata_json or "{}").get(field)
        except (TypeError,json.JSONDecodeError):return None
    return None
def condition_matches(event,c):
    value=get_value(event,c["field"]); target=c.get("value"); op=c["operator"]
    if op=="exists": return value is not None
    if op=="not_exists": return value is None
    if value is None:return False
    a,b=value,target
    if op=="equals":return a==b
    if op=="not_equals":return a!=b
    if op=="contains":return str(b).lower() in str(a).lower()
    if op=="not_contains":return str(b).lower() not in str(a).lower()
    if op=="starts_with":return str(a).startswith(str(b))
    if op=="ends_with":return str(a).endswith(str(b))
    if op=="regex":
        try:return re.search(str(b),str(a),re.I) is not None
        except re.error:return False
    if op=="in":return a in b
    if op=="not_in":return a not in b
    if op=="greater_than":return a>b
    if op=="greater_than_or_equal":return a>=b
    if op=="less_than":return a<b
    if op=="less_than_or_equal":return a<=b
    if op=="cidr_contains":
        try:return ipaddress.ip_address(a) in ipaddress.ip_network(b,strict=False)
        except ValueError:return False
    return False
def rule_matches(rule,event):
    if not rule.enabled:return False
    if rule.source_types and event.source_type not in rule.source_types:return False
    if rule.event_types and event.event_type not in rule.event_types:return False
    results=[condition_matches(event,c) for c in rule.conditions]
    return any(results) if rule.condition_mode=="any" else all(results)
