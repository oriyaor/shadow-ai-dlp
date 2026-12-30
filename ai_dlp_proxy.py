"""Shadow AI DLP proxy - mitmproxy addon (lab / portfolio use)."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from mitmproxy import http

AI_DOMAINS = (
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "anthropic.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
)

DLP_PATTERNS = {
    "ISRAELI_ID": re.compile(r"(?<![A-Za-z0-9])\d{9}(?![A-Za-z0-9])"),
    "AWS_ACCESS_KEY": re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
    # covers OpenAI (sk-, sk-proj-) and Anthropic (sk-ant-) formats
    "AI_API_KEY": re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}"),
    "INTERNAL_CONFIDENTIAL": re.compile(r"confidential|internal only|סודי ביותר", re.I),
}

LOG_FILE = Path(__file__).parent / "logs" / "siem_ai_dlp_events.json"


def is_ai_domain(host):
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in AI_DOMAINS)


def valid_israeli_id(number):
    if number == "000000000":
        return False
    total = 0
    for i, char in enumerate(number):
        value = int(char) * (1 + i % 2)
        total += value // 10 + value % 10
    return total % 10 == 0


def strings_in(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)
    elif value is not None:
        yield str(value)


def normalize(text):
    """Return the text to scan: decode JSON escapes (Hebrew) and URL encoding."""
    try:
        return "\n".join(strings_in(json.loads(text)))
    except (ValueError, RecursionError):
        return text + "\n" + unquote_plus(text)


def find_violation(text):
    for rule, pattern in DLP_PATTERNS.items():
        for match in pattern.finditer(text):
            if rule == "ISRAELI_ID" and not valid_israeli_id(match.group()):
                continue
            return rule, match.group()
    return None


def mask(rule, value):
    if rule in ("AWS_ACCESS_KEY", "AI_API_KEY"):
        return value[:4] + "****"
    if rule == "ISRAELI_ID":
        return "*******" + value[-2:]
    return value  # a classification keyword is not a secret


def log_event(action, flow, rule=None, value=None):
    peer = flow.client_conn.peername
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "AI_DLP_VIOLATION" if action == "BLOCKED" else "SHADOW_AI_USAGE",
        "action": action,
        "destination_domain": flow.request.pretty_host,
        "path": flow.request.path.split("?")[0],
        "dlp_rule": rule or "NONE",
        "source_ip": peer[0] if peer else None,
        "masked_match": mask(rule, value) if value else "",
    }
    LOG_FILE.parent.mkdir(exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
    print(f"[{action}] {event['destination_domain']} | {event['dlp_rule']}")


def request(flow: http.HTTPFlow) -> None:
    if not is_ai_domain(flow.request.pretty_host):
        return

    body = flow.request.get_text(strict=False) or ""
    text = normalize(body) + "\n" + unquote_plus(flow.request.path)
    violation = find_violation(text)

    if violation:
        rule, value = violation
        log_event("BLOCKED", flow, rule, value)
        flow.response = http.Response.make(
            403,
            f"BLOCKED BY CORPORATE DLP: Sensitive data detected ({rule}). Action logged.",
            {"Content-Type": "text/plain; charset=utf-8"},
        )
    elif flow.request.method == "POST":
        log_event("ALLOWED_MONITORED", flow)


def websocket_message(flow: http.HTTPFlow) -> None:
    if not is_ai_domain(flow.request.pretty_host):
        return
    message = flow.websocket.messages[-1]
    if not message.from_client:
        return
    violation = find_violation(normalize(message.content.decode("utf-8", "replace")))
    if violation:
        message.drop()
        log_event("BLOCKED", flow, *violation)
