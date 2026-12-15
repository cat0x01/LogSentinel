class LogSentinelError(Exception): pass
class ConfigurationError(LogSentinelError): pass
class RuleValidationError(LogSentinelError): pass
class ParserError(LogSentinelError): pass
class CollectorError(LogSentinelError): pass
class DatabaseError(LogSentinelError): pass
class MonitoringError(LogSentinelError): pass
class ExportError(LogSentinelError): pass
