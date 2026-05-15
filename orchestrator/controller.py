import json
import re
from ai_engine.factory import get_ai
from orchestrator.router import route
from orchestrator.session_manager import SessionManager
from orchestrator.logger import log

session_mgr = SessionManager()

# NOTE: all literal {{ and }} in JSON examples are escaped so that
# str.format(scenario=...) only substitutes the {scenario} placeholder.
PROMPT = """
You are a telecom and network traffic generation engine.
Generate a STRICT JSON configuration for the given scenario.

Rules:
- Output ONLY valid JSON — no markdown, no explanation, no code fences
- Choose the correct protocol based on the scenario description
- Use realistic values for counts, ports, and IPs

Available protocols and their JSON schema:

=== TELECOM / CORE NETWORK ===

1. 5G NR UE registration
   {{"mode":"scenario","protocol":"5G","ue_count":<int>,"target":"<ip>"}}

2. VoLTE call (NAS + GTP + SIP + RTP)
   {{"mode":"scenario","protocol":"VOLTE","ue_count":<int>,"target":"<ip>"}}

3. SIP call flow
   {{"mode":"scenario","protocol":"SIP","target":"<ip>","ue_count":<int>}}

4. GTP-C session (Create/Modify/Delete)
   {{"mode":"scenario","protocol":"GTP","target":"<ip>","ue_count":<int>}}

5. GTP full session (control + user plane)
   {{"mode":"scenario","protocol":"GTPSESSION","target":"<ip>","ue_count":<int>}}

6. Diameter S6a / HSS auth
   {{"mode":"scenario","protocol":"S6A","target":"<ip>","ue_count":<int>}}

7. Diameter Gx (PCRF policy)
   {{"mode":"scenario","protocol":"GX","target":"<ip>","ue_count":<int>}}

8. PFCP / N4 (SMF-UPF session)
   {{"mode":"scenario","protocol":"PFCP","target":"<ip>","ue_count":<int>}}

9. NGAP / N2 (gNB-AMF)
   {{"mode":"scenario","protocol":"NGAP","target":"<ip>","ue_count":<int>}}

=== WEB / APPLICATION PROTOCOLS ===

10. HTTP/1.1 session
    {{"mode":"scenario","protocol":"HTTP","target":"<ip>","port":<int>,"ue_count":<int>}}

11. HTTP/2 session
    {{"mode":"scenario","protocol":"HTTP2","target":"<ip>","port":<int>,"ue_count":<int>}}

12. HTTP/3 or QUIC stream
    {{"mode":"scenario","protocol":"QUIC","target":"<ip>","port":<int>,"ue_count":<int>}}

13. WebSocket session
    {{"mode":"scenario","protocol":"WEBSOCKET","target":"<ip>","port":<int>,"ue_count":<int>}}

14. gRPC call
    {{"mode":"scenario","protocol":"GRPC","target":"<ip>","port":<int>,"ue_count":<int>}}

=== TRANSPORT / BASIC ===

15. UDP traffic
    {{"mode":"scenario","protocol":"UDP","target":"<ip>","port":<int>,"count":<int>}}

16. TCP traffic
    {{"mode":"scenario","protocol":"TCP","target":"<ip>","port":<int>,"count":<int>}}

17. ICMP ping
    {{"mode":"scenario","protocol":"ICMP","target":"<ip>","count":<int>}}

=== SECURITY ===

18. TLS 1.3 handshake with JA3 fingerprint mimicry
    {{"mode":"scenario","protocol":"TLS","target":"<ip>","port":443,"hostname":"<hostname>","ja3_profile":"chrome_124"}}
    (ja3_profile options: chrome_124 firefox_125 safari_17 edge_124 curl_8)

=== MESSAGING / IOT ===

19. MQTT IoT session
    {{"mode":"scenario","protocol":"MQTT","target":"<ip>","port":1883,"ue_count":<int>}}

20. SMPP SMS gateway
    {{"mode":"scenario","protocol":"SMPP","target":"<ip>","port":2775,"ue_count":<int>}}

21. RADIUS AAA
    {{"mode":"scenario","protocol":"RADIUS","target":"<ip>","ue_count":<int>}}

22. LDAP directory query
    {{"mode":"scenario","protocol":"LDAP","target":"<ip>","ue_count":<int>}}

=== MEDIA STREAMING ===

23. RTP media stream
    {{"mode":"scenario","protocol":"RTP","target":"<ip>","port":5004,"codec":"opus","count":200}}

24. HLS adaptive streaming
    {{"mode":"scenario","protocol":"HLS","target":"<ip>","port":80,"segment_count":6}}

25. DASH adaptive streaming
    {{"mode":"scenario","protocol":"DASH","target":"<ip>","port":80,"segment_count":6}}

=== AI-DRIVEN MULTI-STEP FLOWS ===

26. AI flow — multi-step application simulation (BEST for realistic traffic)
    Use this when asked to simulate a named app or realistic session.
    {{"mode":"scenario","protocol":"FLOW","query":"<natural language description>","target":"<ip>"}}
    Examples:
      simulate WhatsApp call    -> {{"mode":"scenario","protocol":"FLOW","query":"simulate WhatsApp call","target":"<ip>"}}
      YouTube 1080p stream      -> {{"mode":"scenario","protocol":"FLOW","query":"YouTube 1080p stream","target":"<ip>"}}
      Zoom meeting              -> {{"mode":"scenario","protocol":"FLOW","query":"Zoom meeting","target":"<ip>"}}
      IoT sensor telemetry      -> {{"mode":"scenario","protocol":"FLOW","query":"IoT sensor telemetry","target":"<ip>"}}
      FPS game session          -> {{"mode":"scenario","protocol":"FLOW","query":"FPS game session","target":"<ip>"}}
      Netflix streaming         -> {{"mode":"scenario","protocol":"FLOW","query":"Netflix streaming","target":"<ip>"}}

27. AI learned session (single-protocol, distribution-tuned)
    {{"mode":"scenario","protocol":"LEARNED","query":"<session description>","target":"<ip>"}}

=== ATTACK SIMULATION ===

28. SIP INVITE flood
    {{"mode":"attack","attack":"sip_flood","target":"<ip>","count":<int>}}

29. GTP Create Session flood
    {{"mode":"attack","attack":"gtp_flood","target":"<ip>","count":<int>}}

30. RTP media flood
    {{"mode":"attack","attack":"rtp_flood","target":"<ip>","count":<int>}}

=== PCAP REPLAY ===

31. Replay a PCAP file
    {{"mode":"scenario","protocol":"REPLAY","pcap":"<path>"}}

=== PROTOCOL SELECTION GUIDE ===
- Named apps (WhatsApp, Zoom, YouTube, Netflix, game, IoT): use FLOW
- Raw transport (just UDP/TCP packets): use UDP or TCP
- Telecom core (5G, LTE, VoLTE): use 5G / VOLTE / GTP / NGAP
- Web session: use HTTP, HTTP2, or QUIC
- Security testing: use TLS with a specific ja3_profile
- Streaming media: use RTP, HLS, or DASH

Scenario: {scenario}

Generate JSON now:
"""


def run(scenario: str, provider: str) -> dict:
    log("INFO", "Controller", "Running scenario: '%s' with provider: %s" % (
        scenario, provider))

    log("INFO", "AI", "Calling %s... (waiting for response)" % provider)
    ai  = get_ai(provider)
    raw = ai.generate(PROMPT.format(scenario=scenario))
    log("INFO", "AI", "Response received (%d chars)" % len(raw))
    log("DEBUG", "AI", "Raw output: %s" % raw[:300])

    # Strip markdown fences if present
    clean = re.sub(r"```(?:json)?|```", "", raw).strip()

    # Pull out the first {...} block in case the model adds commentary
    m = re.search(r'\{.*\}', clean, re.DOTALL)
    if m:
        clean = m.group(0)

    try:
        data = json.loads(clean)
    except json.JSONDecodeError as e:
        raise ValueError("AI returned invalid JSON: %s\nRaw: %s" % (e, raw[:300]))

    log("INFO", "Controller", "Parsed config: %s" % json.dumps(data))
    route(data, session_mgr)
    return data


def run_direct(data: dict) -> dict:
    """Run a pre-built scenario dict directly without AI."""
    log("INFO", "Controller", "Direct run: %s" % json.dumps(data))
    route(data, session_mgr)
    return data
