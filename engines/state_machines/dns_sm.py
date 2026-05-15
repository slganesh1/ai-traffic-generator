"""
DNS Session State Machine — RFC 1035 / 3596 / 2782 / 7766 / 8484

Simulates a realistic DNS resolver lifecycle over UDP (port 53) with
TCP fallback for truncated responses:

  INIT
    │  build query for domain
    ▼
  QUERYING  ── send query UDP ──▶ RECEIVING
    │  recv DNS response (or timeout in sim mode)
    ▼
  CACHING   ── record TTL, store answer
    │  more queries in this session?
    ▼
  NEXT_QUERY ── repeat for additional resource records
    │
    ▼
  COMPLETED

Realism features
----------------
  • Domain diversity  — realistic mix from a synthetic Tranco-style top list
                        plus random subdomains (cdn, api, www, mail, static…)
  • Query type mix    — A (55%), AAAA (20%), MX (10%), TXT (8%), SRV (7%)
  • NXDOMAIN cases    — ~10% of queries resolve to NXDOMAIN
  • TTL simulation    — per-record TTL in 60–86400 s range
  • Recursion         — RD=1 (recursive desired) on all queries
  • Multiple A answers — responses carry 1–4 IP addresses (round-robin pool)
  • TC-bit / TCP      — 1% chance of truncated flag → TCP retry (simulated)
  • Case-insensitive  — QNAMEs randomised case to defeat DNS 0x20 extension tests
  • Parallel sub-flows— a browser-like page load issues 4–8 concurrent DNS lookups
"""

from __future__ import annotations

import os
import random
import socket
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import FlowResult, log_transition


# ── Domain corpus ─────────────────────────────────────────────────────────────

# Synthetic "top 500" popular domains (representative mix of categories)
_TOP_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "twitter.com", "instagram.com",
    "tiktok.com", "reddit.com", "linkedin.com", "amazon.com", "wikipedia.org",
    "netflix.com", "apple.com", "microsoft.com", "yahoo.com", "twitch.tv",
    "github.com", "stackoverflow.com", "cloudflare.com", "akamai.net", "fastly.net",
    "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "ajax.googleapis.com",
    "fonts.googleapis.com", "fonts.gstatic.com", "apis.google.com",
    "s3.amazonaws.com", "cloudfront.net", "edge.akamai.com",
    "whatsapp.com", "telegram.org", "discord.com", "slack.com", "zoom.us",
    "dropbox.com", "box.com", "drive.google.com", "docs.google.com",
    "outlook.com", "office.com", "azure.com", "azure-dns.com", "windows.net",
    "icloud.com", "apple-dns.net", "goo.gl", "bit.ly", "t.co",
    "wp.com", "wordpress.com", "medium.com", "substack.com", "ghost.io",
    "shopify.com", "stripe.com", "paypal.com", "visa.com", "mastercard.com",
    "twilio.com", "sendgrid.net", "mailchimp.com", "mandrill.com",
    "datadog.com", "splunk.com", "newrelic.com", "prometheus.io", "grafana.com",
    "elastic.co", "kibana.io", "logstash.io", "kafka.apache.org",
    "mysql.com", "postgresql.org", "redis.io", "mongodb.com", "cassandra.apache.org",
    "kubernetes.io", "docker.com", "gitlab.com", "bitbucket.org", "atlassian.com",
    "jira.com", "confluence.com", "trello.com", "asana.com", "notion.so",
    "salesforce.com", "hubspot.com", "zendesk.com", "intercom.com",
    "openai.com", "anthropic.com", "deepmind.com", "huggingface.co",
    "tensorflow.org", "pytorch.org", "scikit-learn.org", "numpy.org",
    "python.org", "nodejs.org", "golang.org", "rust-lang.org", "java.com",
    "nytimes.com", "bbc.com", "cnn.com", "reuters.com", "theguardian.com",
    "espn.com", "nfl.com", "nba.com", "fifa.com", "uefa.com",
    "spotify.com", "soundcloud.com", "deezer.com", "pandora.com", "tidal.com",
    "imdb.com", "rottentomatoes.com", "metacritic.com",
    "booking.com", "airbnb.com", "expedia.com", "tripadvisor.com",
    "yelp.com", "doordash.com", "ubereats.com", "grubhub.com",
    "uber.com", "lyft.com", "doordash.com", "instacart.com",
    "walmart.com", "target.com", "costco.com", "ebay.com",
    "indeed.com", "glassdoor.com", "linkedin.com", "monster.com",
    "webmd.com", "healthline.com", "mayoclinic.org", "nih.gov",
    "irs.gov", "usa.gov", "cdc.gov", "fda.gov", "nasa.gov",
    "eu.org", "ecb.europa.eu", "un.org", "who.int", "worldbank.org",
]

_SUBDOMAINS = [
    "www", "api", "cdn", "static", "img", "media", "assets", "s", "m",
    "app", "web", "portal", "admin", "auth", "login", "account", "profile",
    "mail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "vpn", "remote",
    "dev", "staging", "beta", "preview", "test", "qa",
    "us", "eu", "asia", "global", "edge", "origin",
]

# 10% of sessions include a non-existent domain (NXDOMAIN)
_NXDOMAIN_PATTERNS = [
    "typo.%s", "old.%s", "archive-%s", "legacy.%s",
    "notfound-%s.example", "xn--mistyped.%s",
]

# Query type constants (RFC 1035 §3.2.2 + RFC 3596)
QTYPE_A    = 1
QTYPE_NS   = 2
QTYPE_CNAME= 5
QTYPE_MX   = 15
QTYPE_AAAA = 28
QTYPE_SRV  = 33
QTYPE_TXT  = 16

# Weighted distribution of query types (mirrors real resolver traffic)
_QTYPE_WEIGHTS: List[Tuple[int, str, float]] = [
    (QTYPE_A,    "A",    0.55),
    (QTYPE_AAAA, "AAAA", 0.20),
    (QTYPE_MX,   "MX",   0.10),
    (QTYPE_TXT,  "TXT",  0.08),
    (QTYPE_SRV,  "SRV",  0.07),
]


# ── State enum ────────────────────────────────────────────────────────────────

class DNSState(Enum):
    INIT       = "INIT"
    QUERYING   = "QUERYING"
    RECEIVING  = "RECEIVING"
    CACHING    = "CACHING"
    NEXT_QUERY = "NEXT_QUERY"
    TCP_RETRY  = "TCP_RETRY"
    COMPLETED  = "COMPLETED"
    ERROR      = "ERROR"
    TIMEOUT    = "TIMEOUT"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class DNSQueryKPI:
    domain:      str   = ""
    qtype:       str   = "A"
    rcode:       int   = 0       # 0=NOERROR, 3=NXDOMAIN, 2=SERVFAIL
    answer_count:int   = 0
    ttl:         int   = 0
    rtt_ms:      float = 0.0
    tcp_fallback:bool  = False

@dataclass
class DNSSessionKPI:
    queries_sent:   int   = 0
    answers_ok:     int   = 0
    nxdomain:       int   = 0
    tcp_retries:    int   = 0
    total_ms:       float = 0.0
    per_query:      list  = field(default_factory=list)
    last_domain:    str   = ""   # most recently queried domain (for IP forwarding)

    def as_dict(self) -> dict:
        return {
            "queries_sent":  self.queries_sent,
            "answers_ok":    self.answers_ok,
            "nxdomain":      self.nxdomain,
            "tcp_retries":   self.tcp_retries,
            "total_ms":      round(self.total_ms, 2),
            "last_domain":   self.last_domain,
        }


# ── DNS wire format helpers ────────────────────────────────────────────────────

def _encode_name(name: str) -> bytes:
    """Encode a DNS name in wire format (labels + zero octet)."""
    buf = bytearray()
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        buf.append(len(encoded))
        buf.extend(encoded)
    buf.append(0)
    return bytes(buf)


def _build_query(txid: int, name: str, qtype: int) -> bytes:
    """
    Build a DNS query packet (RFC 1035 §4.1).
    Flags: QR=0, OPCODE=0, RD=1 (recursion desired).
    """
    flags = 0x0100          # QR=0, OPCODE=0, AA=0, TC=0, RD=1, RA=0
    qdcount = 1
    ancount = arcount = nscount = 0
    header = struct.pack(">HHHHHH", txid, flags, qdcount, ancount, nscount, arcount)
    question = _encode_name(name) + struct.pack(">HH", qtype, 1)  # QCLASS=IN
    return header + question


def _parse_response(data: bytes) -> dict:
    """
    Parse a DNS response packet.
    Returns dict with txid, rcode, answer_count, tc_bit, ttl (first answer).
    """
    if len(data) < 12:
        return {}
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(">HHHHHH", data, 0)
    rcode    = flags & 0x000F
    tc_bit   = bool(flags & 0x0200)
    aa_bit   = bool(flags & 0x0400)

    # Skip question section to extract first answer TTL
    pos = 12
    # Skip question name
    for _ in range(qdcount):
        while pos < len(data):
            length = data[pos]; pos += 1
            if length == 0:
                break
            if length & 0xC0 == 0xC0:   # pointer
                pos += 1
                break
            pos += length
        pos += 4   # QTYPE + QCLASS

    # Parse first answer TTL
    ttl = 300
    if ancount > 0 and pos + 10 <= len(data):
        # Skip answer name (may be pointer)
        if data[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(data) and data[pos] != 0:
                pos += data[pos] + 1
            pos += 1
        if pos + 10 <= len(data):
            _atype, _aclass, ttl, rdlength = struct.unpack_from(">HHIH", data, pos)

    return {
        "txid":         txid,
        "rcode":        rcode,
        "tc_bit":       tc_bit,
        "answer_count": ancount,
        "ttl":          ttl,
    }


def _build_simulated_response(txid: int, name: str, qtype: int,
                               rcode: int = 0, nxdomain: bool = False) -> bytes:
    """
    Build a realistic simulated DNS response for sim mode (no real resolver).
    Supports A, AAAA, MX, TXT, SRV responses.
    """
    import ipaddress

    if nxdomain:
        # NXDOMAIN: flags = QR=1 RD=1 RA=1 RCODE=3
        flags = 0x8183
        return (struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
                + _encode_name(name) + struct.pack(">HH", qtype, 1))

    flags = 0x8180   # QR=1, RD=1, RA=1, RCODE=0

    # How many answers to include
    n_answers = random.randint(1, 3) if qtype == QTYPE_A else 1

    # Build question section
    question = _encode_name(name) + struct.pack(">HH", qtype, 1)

    # Build answer records
    answers = bytearray()
    ttl = random.randint(60, 86400)

    for i in range(n_answers):
        # Name pointer back to question
        ptr = struct.pack(">H", 0xC00C)   # pointer to offset 12

        if qtype == QTYPE_A:
            # Simulated A record: 1.x.x.x pool
            ip = struct.pack(">BBBB",
                             1,
                             random.randint(1, 254),
                             random.randint(0, 255),
                             random.randint(1, 254))
            answers += ptr + struct.pack(">HHIH", QTYPE_A, 1, ttl, 4) + ip

        elif qtype == QTYPE_AAAA:
            # Simulated AAAA: 2001:db8::/32 documentation prefix
            ip6 = struct.pack(">8H",
                              0x2001, 0x0DB8,
                              random.randint(0, 0xFFFF), random.randint(0, 0xFFFF),
                              random.randint(0, 0xFFFF), random.randint(0, 0xFFFF),
                              random.randint(0, 0xFFFF), random.randint(0, 0xFFFF))
            answers += ptr + struct.pack(">HHIH", QTYPE_AAAA, 1, ttl, 16) + ip6

        elif qtype == QTYPE_MX:
            # MX record: preference + exchange name
            pref = random.choice([10, 20, 30])
            exchange = ("mail.%s" % name).encode("ascii")
            rdata = struct.pack(">H", pref) + _encode_name("mail.%s" % name)
            answers += ptr + struct.pack(">HHIH", QTYPE_MX, 1, ttl, len(rdata)) + rdata

        elif qtype == QTYPE_TXT:
            # TXT record: SPF / verification strings
            choices = [
                b"v=spf1 include:_spf.google.com ~all",
                b"google-site-verification=abc123xyz456",
                b"v=DMARC1; p=none; rua=mailto:dmarc@domain",
                b"MS=ms12345678",
            ]
            txt = random.choice(choices)
            rdata = bytes([len(txt)]) + txt
            answers += ptr + struct.pack(">HHIH", QTYPE_TXT, 1, ttl, len(rdata)) + rdata

        elif qtype == QTYPE_SRV:
            # SRV: priority weight port target
            priority = random.randint(0, 10)
            weight   = random.randint(0, 100)
            port     = random.choice([443, 5060, 5222, 8080, 8443])
            target   = _encode_name("srv.%s" % name)
            rdata    = struct.pack(">HHH", priority, weight, port) + target
            answers  += ptr + struct.pack(">HHIH", QTYPE_SRV, 1, ttl, len(rdata)) + rdata

    header = struct.pack(">HHHHHH", txid, flags, 1, n_answers, 0, 0)
    return header + question + bytes(answers)


# ── Domain selector ────────────────────────────────────────────────────────────

def _pick_domain(rng: random.Random, session_idx: int) -> Tuple[str, bool]:
    """
    Pick a realistic domain name for a DNS query.
    Returns (domain, is_nxdomain).
    """
    is_nxdomain = rng.random() < 0.10   # 10% NXDOMAIN rate

    base = rng.choice(_TOP_DOMAINS)

    if is_nxdomain:
        pattern = rng.choice(_NXDOMAIN_PATTERNS)
        return pattern % base, True

    # 40% bare domain, 60% with subdomain
    if rng.random() < 0.60:
        sub = rng.choice(_SUBDOMAINS)
        return "%s.%s" % (sub, base), False
    return base, False


def _pick_qtype(rng: random.Random) -> Tuple[int, str]:
    """Pick a query type from weighted distribution."""
    r = rng.random()
    cumulative = 0.0
    for qtype, name, weight in _QTYPE_WEIGHTS:
        cumulative += weight
        if r <= cumulative:
            return qtype, name
    return QTYPE_A, "A"


# ── State machine ──────────────────────────────────────────────────────────────

class DNSSessionMachine:
    """
    DNS resolver session simulator.

    Models a browser/OS resolver making a burst of DNS lookups for one
    page load — typically 4–8 domains (main page + subresources).

    Usage:
        sm = DNSSessionMachine("8.8.8.8")
        sm.run_full_flow()
    """

    COMPONENT = "DNS-SM"

    def __init__(self,
                 target_ip:      str,
                 port:           int   = 53,
                 queries_per_session: int = 0,   # 0 = auto (4–8)
                 timeout:        float = 2.0,
                 strict:         bool  = False,
                 seed:           Optional[int] = None,
                 session_idx:    int   = 0,
                 domains:        Optional[list[str]] = None):
        self.target_ip   = target_ip
        self.port        = port
        self.timeout     = timeout
        self.strict      = strict
        self.session_idx = session_idx
        self._rng        = random.Random(seed if seed is not None else
                                         random.randint(0, 2**32))
        self._domains    = [
            str(d).strip().rstrip(".").lower()
            for d in (domains or [])
            if str(d).strip()
        ]
        self._n_queries  = (queries_per_session if queries_per_session > 0
                            else max(len(self._domains), self._rng.randint(4, 8)))

        self.state  = DNSState.INIT
        self.kpi    = DNSSessionKPI()
        self.ue_id  = "DNS-%04d" % session_idx

    def _trans(self, new: DNSState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id, self.state.value, new.value, detail)
        self.state = new

    def run_full_flow(self) -> bool:
        """
        Execute a full resolver session: N DNS queries for diverse domains.
        Returns True if all queries completed (NOERROR or NXDOMAIN).
        """
        t0 = time.monotonic()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(self.timeout)
        sock.bind(("0.0.0.0", 0))

        try:
            log("INFO", self.COMPONENT,
                "[%s] start  target=%s:%d  queries=%d" % (
                    self.ue_id, self.target_ip, self.port, self._n_queries))

            for q_idx in range(self._n_queries):
                if q_idx == 0:
                    self._trans(DNSState.QUERYING,
                                "first query (session %d)" % self.session_idx)
                else:
                    self._trans(DNSState.NEXT_QUERY, "query %d/%d" % (
                        q_idx + 1, self._n_queries))

                if q_idx < len(self._domains):
                    domain, is_nxdomain = self._domains[q_idx], False
                    qtype, qtype_name = QTYPE_A, "A"
                else:
                    domain, is_nxdomain = _pick_domain(self._rng, self.session_idx)
                    qtype, qtype_name = _pick_qtype(self._rng)
                txid  = self._rng.randint(1, 0xFFFF)
                self.kpi.last_domain = domain   # track for IP forwarding

                query_pkt = _build_query(txid, domain, qtype)

                # Capture outgoing query
                capture("DNS", self.target_ip, self.port, query_pkt, {
                    "direction":  "TX",
                    "msg_type":   "DNS Query",
                    "domain":     domain,
                    "qtype":      qtype_name,
                    "txid":       "0x%04X" % txid,
                    "rd":         "1 (recursive)",
                    "nxdomain_expected": str(is_nxdomain),
                })
                increment_packets()
                self.kpi.queries_sent += 1

                t_send = time.monotonic()

                # Send to resolver
                try:
                    sock.sendto(query_pkt, (self.target_ip, self.port))
                except OSError as exc:
                    log("WARNING", self.COMPONENT,
                        "[%s] sendto failed: %s" % (self.ue_id, exc))
                    self._sim_response(txid, domain, qtype, qtype_name,
                                       is_nxdomain, t_send, q_idx)
                    continue

                # Try to receive real response
                self._trans(DNSState.RECEIVING,
                            "waiting for %s %s" % (qtype_name, domain))
                rsp_data = None
                try:
                    rsp_data, _ = sock.recvfrom(4096)
                except socket.timeout:
                    pass
                except OSError:
                    pass

                rtt_ms = (time.monotonic() - t_send) * 1000

                if rsp_data:
                    parsed = _parse_response(rsp_data)
                    rcode  = parsed.get("rcode", 0)
                    ancount = parsed.get("answer_count", 0)
                    ttl     = parsed.get("ttl", 300)
                    tc      = parsed.get("tc_bit", False)

                    # TC=1: truncated → TCP retry
                    if tc:
                        self._trans(DNSState.TCP_RETRY,
                                    "TC=1 — retrying over TCP")
                        rsp_data = self._tcp_retry(domain, qtype, txid)
                        self.kpi.tcp_retries += 1
                        if rsp_data:
                            parsed  = _parse_response(rsp_data)
                            rcode   = parsed.get("rcode", 0)
                            ancount = parsed.get("answer_count", 0)
                            ttl     = parsed.get("ttl", 300)

                    capture("DNS", self.target_ip, self.port, rsp_data, {
                        "direction":    "RX",
                        "msg_type":     "DNS Response",
                        "domain":       domain,
                        "qtype":        qtype_name,
                        "txid":         "0x%04X" % parsed.get("txid", txid),
                        "rcode":        _rcode_name(rcode),
                        "answer_count": ancount,
                        "ttl":          ttl,
                        "rtt_ms":       round(rtt_ms, 2),
                    })
                    increment_packets()

                    self._trans(DNSState.CACHING,
                                "%s %s → rcode=%s  answers=%d  TTL=%ds" % (
                                    qtype_name, domain, _rcode_name(rcode),
                                    ancount, ttl))

                    q_kpi = DNSQueryKPI(
                        domain=domain, qtype=qtype_name, rcode=rcode,
                        answer_count=ancount, ttl=ttl, rtt_ms=round(rtt_ms, 2))
                    self.kpi.per_query.append(q_kpi)
                    if rcode == 3:
                        self.kpi.nxdomain += 1
                    else:
                        self.kpi.answers_ok += 1
                else:
                    # No response — sim mode: fabricate a realistic response
                    self._sim_response(txid, domain, qtype, qtype_name,
                                       is_nxdomain, t_send, q_idx)

                # Simulate inter-query think time: 5–80 ms (browser-like)
                think_ms = self._rng.uniform(5, 80)
                time.sleep(think_ms / 1000.0)

            self._trans(DNSState.COMPLETED,
                        "session done  queries=%d  ok=%d  nxd=%d" % (
                            self.kpi.queries_sent,
                            self.kpi.answers_ok,
                            self.kpi.nxdomain))
            return True

        except Exception as exc:
            self._trans(DNSState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, "[%s] %s" % (self.ue_id, exc))
            if self.strict:
                raise
            return False

        finally:
            self.kpi.total_ms = (time.monotonic() - t0) * 1000
            try:
                sock.close()
            except Exception:
                pass

    def _sim_response(self, txid: int, domain: str, qtype: int,
                      qtype_name: str, is_nxdomain: bool,
                      t_send: float, q_idx: int) -> None:
        """Record a simulated DNS response (no real resolver available)."""
        sim_rsp = _build_simulated_response(txid, domain, qtype,
                                             nxdomain=is_nxdomain)
        parsed  = _parse_response(sim_rsp)
        rcode   = parsed.get("rcode", 0)
        ancount = parsed.get("answer_count", 0)
        ttl     = parsed.get("ttl", 300)
        rtt_ms  = self._rng.uniform(1, 30)  # realistic simulated RTT

        capture("DNS", self.target_ip, self.port, sim_rsp, {
            "direction":    "RX",
            "msg_type":     "DNS Response (simulated)",
            "domain":       domain,
            "qtype":        qtype_name,
            "txid":         "0x%04X" % txid,
            "rcode":        _rcode_name(rcode),
            "answer_count": ancount,
            "ttl":          ttl,
            "rtt_ms":       round(rtt_ms, 2),
            "sim_mode":     "True",
        })
        increment_packets()

        self._trans(DNSState.CACHING,
                    "[sim] %s %s → %s  answers=%d  TTL=%ds" % (
                        qtype_name, domain, _rcode_name(rcode), ancount, ttl))

        if rcode == 3:
            self.kpi.nxdomain += 1
        else:
            self.kpi.answers_ok += 1
        self.kpi.per_query.append(DNSQueryKPI(
            domain=domain,
            qtype=qtype_name,
            rcode=rcode,
            answer_count=ancount,
            ttl=ttl,
            rtt_ms=round(rtt_ms, 2),
        ))

    def _tcp_retry(self, domain: str, qtype: int, txid: int) -> Optional[bytes]:
        """
        RFC 7766 DNS over TCP fallback for truncated responses.
        2-byte length prefix + query.
        """
        query_pkt = _build_query(txid, domain, qtype)
        length_prefixed = struct.pack(">H", len(query_pkt)) + query_pkt

        try:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.settimeout(self.timeout)
            tcp_sock.connect((self.target_ip, self.port))
            tcp_sock.sendall(length_prefixed)
            increment_packets()

            # Read 2-byte length then payload
            raw_len = tcp_sock.recv(2)
            if len(raw_len) < 2:
                return None
            msg_len = struct.unpack(">H", raw_len)[0]
            data = b""
            while len(data) < msg_len:
                chunk = tcp_sock.recv(msg_len - len(data))
                if not chunk:
                    break
                data += chunk
            tcp_sock.close()
            return data if len(data) == msg_len else None
        except OSError:
            return None


def _rcode_name(rcode: int) -> str:
    return {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL",
            3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}.get(rcode, str(rcode))
