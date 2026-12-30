# Shadow AI DLP Proxy

## Problem
Employees paste personal data, secrets and internal text into unapproved AI tools.

## Solution
A mitmproxy addon that inspects traffic to AI services, blocks sensitive data and writes JSON events for a SIEM.

```mermaid
flowchart LR
  B[Browser] --> P[DLP proxy] --> C{Sensitive?}
  C -- No --> A[AI service]
  C -- Yes --> X[Blocked]
  P --> L[JSON log] --> S[Splunk]
```

## Detects
Israeli ID numbers (with check digit), AWS access key IDs, `sk-` style AI API keys, classification keywords.

## Run
    pip install mitmproxy
    python test_dlp.py
    mitmdump -s ai_dlp_proxy.py --listen-host 127.0.0.1 --listen-port 8080

## Limitations
- Lab proof of concept, not a production DLP.
- Compressed or binary uploads (PDF, DOCX, images) are not parsed.
- Encoded, split or reformatted values (e.g. an ID with dashes) can bypass the rules.
- Only the listed domains are inspected, and only for clients configured to use the proxy.
- Any 9-digit number with a valid check digit is treated as an ID.
- DLP blocking was verified in the browser with ChatGPT.
- Gemini: usage is logged, but prompt content was not detected, even after inspecting traffic and testing common encodings.
