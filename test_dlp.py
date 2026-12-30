import json
import tempfile
from pathlib import Path

from mitmproxy.test import tflow

import ai_dlp_proxy as dlp

dlp.LOG_FILE = Path(tempfile.mkdtemp()) / "events.json"


def send(body, host="chatgpt.com"):
    flow = tflow.tflow()
    flow.request.method = "POST"
    flow.request.host = host
    flow.request.headers["host"] = host
    flow.request.set_text(body)
    dlp.request(flow)
    return flow.response.status_code if flow.response else None


def chat(text):
    return json.dumps({"message": text})  # escapes Hebrew, like many web clients


assert send(chat("שלום, תן לי רעיון לארוחת ערב")) is None
assert send(chat("ת.ז 123456782")) == 403
assert send(chat("מספר 123456789")) is None  # bad check digit
assert send(chat("key AKIA1234567890ABCDEF")) == 403
assert send(chat("sk-proj-" + "a1B2_" * 6)) == 403
assert send(chat("sk-ant-api03-" + "a1B2-" * 6)) == 403
assert send(chat("מסמך סודי ביותר")) == 403
assert send(chat("Confidential"), host="gemini.google.com") == 403
assert send("f.req=%D7%A1%D7%95%D7%93%D7%99+%D7%91%D7%99%D7%95%D7%AA%D7%A8") == 403
assert send(chat("Confidential"), host="www.google.com") is None
assert send(chat("Confidential"), host="notclaude.ai") is None

log = dlp.LOG_FILE.read_text(encoding="utf-8")
assert "123456782" not in log and "AKIA1234567890ABCDEF" not in log
print("All tests passed")
