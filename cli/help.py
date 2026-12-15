HELP="""[bold cyan]Core[/]  help · banner · version · status · health · clear · exit
[bold cyan]Data[/]  show alerts|events|incidents|rules|sources|stats|techniques|parsers [severity=high status=open page=1 limit=25]
[bold cyan]Investigate[/]  open alert <id> · set status <id> <status> · assign <id> <name> · comment <id> "text"
[bold cyan]Monitor[/]  monitor start|stop|restart|status|live
[bold cyan]Sources[/]  source add|enable|disable|test|tail
[bold cyan]Rules[/]  rule enable|disable|test · reload rules
[bold cyan]Navigation[/]  next · previous · page <n> · limit <10|25|50|100> · back
[dim]Severity colors: CRITICAL bright red · HIGH red · MEDIUM yellow · LOW cyan · INFO blue[/]"""

COMMAND_HELP={
 "show":"show alerts|events|incidents|rules|sources|stats plus filters such as severity=high status=open ip=192.0.2.10 user=root page=2 limit=25",
 "open":"open alert|event|incident|rule <id>. Event IDs and alert IDs are separate; use the entity name.",
 "monitor":"monitor start|stop|restart|status|live [severity=high source=ssh] — live mode includes the triggering web request and full URL payload.",
 "source":"source add name=<name> path=<path> parser=<parser> [type=file] · source enable|disable|test|tail <id-or-name>",
 "rule":"rule enable|disable|test <id-or-key> · reload rules",
 "set":"set status [alert-id] open|investigating|resolved|false_positive|ignored",
 "assign":"assign [alert-id] <analyst-name>",
 "comment":'comment [alert-id] "investigation note"',
 "search":"search <text> or search ip=<address> or search user=<name>",
 "export":"export alerts|incidents csv|json",
 "commands":"Display the complete command reference from COMMANDS.md",
}
