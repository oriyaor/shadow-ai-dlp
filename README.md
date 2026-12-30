# Shadow AI DLP Proxy

A lab proof of concept that monitors traffic to AI tools, blocks sensitive data before it leaves the browser session, and visualizes the events in Splunk.

## The problem
Employees may paste personal data, access keys or internal text into AI tools that the organization has not approved ("Shadow AI"). Security teams need to see that usage and reduce data leakage.

## How it works

```mermaid
flowchart LR
  B[Firefox] --> P[mitmproxy + Python] --> C{Sensitive data?}
  C -- No --> A[AI service]
  C -- Yes --> X[Blocked with 403]
  P --> L[JSON log] --> S[Splunk dashboard]
```

## What it detects
| Rule | Detects |
|---|---|
| `ISRAELI_ID` | 9-digit Israeli ID with a valid check digit |
| `AWS_ACCESS_KEY` | AWS access key IDs |
| `AI_API_KEY` | `sk-` style API keys |
| `INTERNAL_CONFIDENTIAL` | Classification keywords in English and Hebrew |

IDs and keys are masked in the log.

## Tech stack
Python, mitmproxy, Docker, Splunk

## Setup (macOS)

**1. Install**
```bash
python3 -m venv venv
source venv/bin/activate
pip install mitmproxy
```

**2. Run the tests**
```bash
python test_dlp.py
```

**3. Start the proxy**
```bash
mitmdump -s ai_dlp_proxy.py --listen-host 127.0.0.1 --listen-port 8080
```

**4. Configure a dedicated Firefox**
- Set a manual HTTP and HTTPS proxy: `127.0.0.1:8080`
- Open `http://mitm.it`, download the certificate and import it under Authorities

**5. Start Splunk** (after at least one event was logged)
```bash
export SPLUNK_PASSWORD='<your-password>'
docker compose up -d
```
Open `http://localhost:8000` (user `admin`), add `/var/dlp/siem_ai_dlp_events.json` as a monitored file with source type `_json`.

**6. Dashboard searches**
```
source="/var/dlp/*" action=BLOCKED | stats count by dlp_rule
source="/var/dlp/*" | timechart count by action
source="/var/dlp/*" | stats count by destination_domain
```

**7. Clean up**
Remove the proxy setting and delete the mitmproxy certificate from Firefox.

## Screenshots
![Splunk dashboard](dashboard.png)
![Blocked event in the terminal](blocked.png)

## Limitations
- Lab proof of concept, not a production DLP. Use fake data only, on a personal machine.
- Blocking was verified in the browser with ChatGPT.
- Gemini: usage is logged, but prompt content was not detected. I checked the proxy log, tried decoding common encodings and searched the browser network tools. The cause is still unknown.
- Uploaded files (PDF, DOCX, images) are not parsed.
- Encoded, split or reformatted values can bypass the rules.

## Possible improvements
- A browser extension that scans text before it is sent
- File content inspection
- Real-time alerts to a webhook

---

**Author:** Orya Or · [github.com/oriyaor](https://github.com/oriyaor)
