# LogSentinel

LogSentinel is a local log monitoring and investigation tool for Linux. It reads logs from sources like the system journal, Nginx, Apache, and PostgreSQL, then flags events that match detection rules. Review the original log entries, triage alerts, and track related activity as incidents.

![LogSentinel dashboard showing event counts, alert severity, and recent alerts](./images/preview.png)

*Screenshot from the running app with synthetic logs. The activity chart uses sample values.*

### Command line

![LogSentinel CLI showing filtered SSH alerts and a related incident](./images/logsentinel-cli.png)

*CLI output from the same synthetic SSH logs.*

## Features

- Monitor configured log files and the system journal.
- Run 103 YAML detection rules for activity such as repeated SSH login failures and suspicious web requests.
- Review raw logs, update alert status, and leave investigation notes.
- Use the web dashboard, interactive CLI, or REST API. Export alerts and incidents as CSV or JSON.
- Store events, alerts, and incidents locally in SQLite.

## Run locally

Tested on Linux with Python 3.14. Run these commands from the project folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py --web-only
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). API docs are at [`/api/docs`](http://127.0.0.1:8000/api/docs). For terminal-only use, run `python main.py --cli-only` and type `help`.

## Review your first event

1. In [`config.yaml`](./config.yaml), enable a log source and set its path to a log your user can read.
2. Start LogSentinel and open **Events** to see new entries. By default, it watches for new lines rather than importing old ones.
3. Open **Alerts** when a rule matches. Review the evidence and record your decision.

Keep the dashboard on localhost: it has no built-in login, and log entries can contain sensitive information.



---

## ☕ Buy me a coffee

If this project saved you some time, you can support it with Bitcoin (BTC).

**Bitcoin address**

```text
bc1qxy9mak6vtxknul4vzdavszw8axaunmu4t57lgp
```

---

<h3 align="center">REACH ME HERE</h3>

<p align="center">
  <a href="https://www.linkedin.com/in/redaenneg/"><img alt="LinkedIn" src="https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&amp;logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHRleHQgeD0iMSIgeT0iMTkiIGZvbnQtZmFtaWx5PSJBcmlhbCxzYW5zLXNlcmlmIiBmb250LXdlaWdodD0iYm9sZCIgZm9udC1zaXplPSIyMSIgZmlsbD0id2hpdGUiPmluPC90ZXh0Pjwvc3ZnPg%3D%3D"></a>
  <a href="https://x.com/cat0x01"><img alt="X" src="https://img.shields.io/badge/X-111111?style=for-the-badge&amp;logo=x&amp;logoColor=white"></a>
  <a href="https://cat0x01.vercel.app/"><img alt="Blog" src="https://img.shields.io/badge/Blog-9A3412?style=for-the-badge&amp;logo=rss&amp;logoColor=white"></a>
  <a href="https://redaen.vercel.app/"><img alt="Portfolio" src="https://img.shields.io/badge/Portfolio-6D28D9?style=for-the-badge&amp;logo=vercel&amp;logoColor=white"></a>
</p>