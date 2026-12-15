from enum import StrEnum

VERSION = "1.0.0"

class Severity(StrEnum):
    CRITICAL="critical"; HIGH="high"; MEDIUM="medium"; LOW="low"; INFO="info"

class AlertStatus(StrEnum):
    OPEN="open"; INVESTIGATING="investigating"; RESOLVED="resolved"
    FALSE_POSITIVE="false_positive"; IGNORED="ignored"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_COLORS = {"critical":"bright_red","high":"red","medium":"yellow","low":"cyan","info":"blue"}
PAGE_SIZES = (10, 25, 50, 100)
