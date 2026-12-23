"""Flask search UI for Mini SIEM (auto-escaped against XSS with strict CSP)."""

from flask import Flask, render_template_string, request
from store import EventStore

TEMPLATE = """<!doctype html>
<html>
<head><title>Mini SIEM</title></head>
<body>
  <h1>Mini SIEM Events</h1>
  <form method="get">
    Type: <input name="event_type" value="{{ event_type }}">
    IP: <input name="src_ip" value="{{ src_ip }}">
    Query: <input name="q" value="{{ q }}">
    <button type="submit">Search</button>
  </form>
  <ul>
  {% for e in events %}
    <li>[{{ e.event_type }}] {{ e.host }} {{ e.src_ip }} - {{ e.raw }}</li>
  {% endfor %}
  </ul>
</body>
</html>"""


def create_app(store: EventStore) -> Flask:
    app = Flask(__name__)

    @app.after_request
    def set_security_headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.get("/")
    def index():
        et = request.args.get("event_type", "")
        ip = request.args.get("src_ip", "")
        q = request.args.get("q", "")
        events = store.query(
            event_type=et or None,
            src_ip=ip or None,
            search_text=q or None,
        )
        return render_template_string(TEMPLATE, events=events, event_type=et, src_ip=ip, q=q)

    return app
