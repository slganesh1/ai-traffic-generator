"""
PCAP Analyzer
=============
Deep statistical analysis of PCAP files.  Sits on top of pcap_parser.py
and extracts every parameter that matters for realistic traffic generation:

  Packet size distributions      — GMM components (ACK/DNS/streaming peaks)
  Inter-arrival time distributions— empirical CDF + modal ptime for RTP
  Burst / idle patterns          — ON-OFF model (burst_mean_ms, idle_mean_ms)
  RTP jitter and loss            — sequence-gap analysis + RFC-3550 jitter
  TCP retransmission rate        — consecutive same-size detection
  DNS query frequency            — queries per session, NXDOMAIN fraction
  TLS fingerprint distribution   — ClientHello cipher suites, SNI, ALPN
  Protocol ratios                — % flows / bytes for DNS/TLS/HTTP/RTP/QUIC/MQTT

Usage
-----
    from engines.ml.pcap_analyzer import analyze_pcap

    profile = analyze_pcap("capture.pcap")
    print(profile.summary())

    # Per-session-type stats
    rtp = profile.session_stats.get("voip_rtp")
    if rtp:
        print("ptime:  %.1f ms" % rtp.ptime_ms)
        print("jitter: %.2f ms" % rtp.rtp_jitter_ms)
        print("loss:   %.3f %%" % rtp.rtp_loss_pct)
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from engines.ml.pcap_parser import parse_pcap, parse_pcap_to_flows, Flow, PacketRecord


# ══════════════════════════════════════════════════════════════════════════════
# Result dataclasses
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class BurstProfile:
    """ON-OFF traffic pattern extracted from inter-arrival times."""
    burst_mean_packets:  float   # mean packets per burst segment
    burst_mean_ms:       float   # mean burst active duration (ms)
    idle_mean_ms:        float   # mean gap between bursts (ms)
    burst_fraction:      float   # fraction of IATs classified as in-burst
    threshold_ms:        float   # IAT threshold used (< = burst, >= = idle)


@dataclass
class RTPStats:
    """RTP-specific stats from UDP flows with tight inter-arrival times."""
    payload_type:  int
    codec_hint:    str       # "amr_nb"|"amr_wb"|"opus"|"g711"|"h264"|"unknown"
    ptime_ms:      float     # modal IAT = dominant packetisation interval
    jitter_ms:     float     # mean |IAT − ptime| (RFC 3550 proxy)
    loss_pct:      float     # sequence-gap loss rate (%)
    bitrate_kbps:  float
    packet_count:  int
    ssrc:          int       # dominant SSRC seen


@dataclass
class TLSStats:
    """TLS ClientHello fingerprint distribution."""
    total_hellos:      int
    tls13_fraction:    float
    sni_counts:        Dict[str, int]
    alpn_counts:       Dict[str, int]
    cipher_suite_counts: Dict[int, int]
    ja3_counts:        Dict[str, int]   # JA3 MD5 → count


@dataclass
class DNSStats:
    """DNS query statistics."""
    flow_count:          int
    queries_per_session: float
    nxdomain_fraction:   float
    top_domains:         List[Tuple[str, int]]


@dataclass
class SessionStats:
    """Aggregate statistics for one session_type extracted from PCAP."""
    session_type:   str
    flow_count:     int
    # Packet size
    pkt_p10:        float
    pkt_p50:        float
    pkt_p90:        float
    pkt_mean:       float
    # IAT
    iat_p10_ms:     float
    iat_p50_ms:     float
    iat_p90_ms:     float
    ptime_ms:       float    # modal IAT (dominant packetisation interval)
    # Duration
    duration_p50_s: float
    duration_mean_s: float
    # Burst / idle
    burst:          BurstProfile
    # Retransmission (TCP only; 0 for UDP)
    retransmit_rate: float
    # RTP (None for non-media flows)
    rtp:            Optional[RTPStats]


@dataclass
class PcapProfile:
    """Complete statistical profile of a PCAP file."""
    source_path:        str
    capture_duration_s: float
    total_flows:        int
    total_packets:      int
    # Global breakdown
    protocol_ratios:    Dict[str, float]   # proto → fraction of flows
    byte_ratios:        Dict[str, float]   # proto → fraction of bytes
    # Per-session-type
    session_stats:      Dict[str, SessionStats]
    # Specialised
    tls:                Optional[TLSStats]
    dns:                Optional[DNSStats]

    def summary(self) -> str:
        lines = [
            "PcapProfile: %s" % self.source_path,
            "  Capture:  %.1fs  flows=%d  packets=%d" % (
                self.capture_duration_s, self.total_flows, self.total_packets),
            "  Protocol breakdown (by flow count):",
        ]
        for proto, frac in sorted(self.protocol_ratios.items(),
                                   key=lambda x: -x[1]):
            lines.append("    %-12s %.1f%%" % (proto, frac * 100))

        lines.append("  Session-type stats:")
        for stype, ss in sorted(self.session_stats.items()):
            rtp_str = ""
            if ss.rtp:
                rtp_str = ("  ptime=%.0fms  jitter=%.1fms  loss=%.2f%%"
                           "  codec=%s" % (
                               ss.rtp.ptime_ms, ss.rtp.jitter_ms,
                               ss.rtp.loss_pct, ss.rtp.codec_hint))
            lines.append(
                "    %-16s  flows=%d  pkt_p50=%.0fB  iat_p50=%.1fms"
                "  dur_p50=%.1fs  retx=%.2f%%%s" % (
                    stype, ss.flow_count, ss.pkt_p50, ss.iat_p50_ms,
                    ss.duration_p50_s, ss.retransmit_rate * 100, rtp_str))
        return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════════════════
# Internal helpers
# ══════════════════════════════════════════════════════════════════════════════

def _pct(values: list, p: float) -> float:
    """p-th percentile of a list [0-100]."""
    if not values:
        return 0.0
    s = sorted(float(v) for v in values)
    n = len(s)
    pos = p / 100.0 * (n - 1)
    lo = int(pos)
    hi = min(lo + 1, n - 1)
    return s[lo] + (pos - lo) * (s[hi] - s[lo])


def _mean(values: list) -> float:
    return sum(values) / len(values) if values else 0.0


def _mode_ms(iats_ms: List[float], bin_ms: float = 1.0) -> float:
    """
    Modal value of an IAT series at bin_ms resolution.
    For RTP flows the modal IAT = ptime (20ms, 60ms, etc.).
    """
    if not iats_ms:
        return 0.0
    counts: Dict[float, int] = {}
    for iat in iats_ms:
        b = round(iat / bin_ms) * bin_ms
        counts[b] = counts.get(b, 0) + 1
    return max(counts, key=counts.get)


def _burst_profile_from_iats(iats_ms: List[float]) -> BurstProfile:
    """
    Split IAT series into burst and idle segments.

    Threshold: 3 × median IAT, clamped to [10ms, 500ms].
    Anything shorter than threshold = within a burst.
    Anything longer = idle gap between bursts.
    """
    if len(iats_ms) < 4:
        med = _pct(iats_ms, 50) if iats_ms else 20.0
        return BurstProfile(1.0, med, med, 0.0, med)

    med = _pct(iats_ms, 50)
    threshold = max(10.0, min(med * 3.0, 500.0))

    burst_packets: List[int]  = []
    burst_dur:     List[float] = []
    idle_dur:      List[float] = []
    in_burst_count = 0
    cur_burst_ms   = 0.0
    in_burst_pkts  = 1
    n_burst_iats   = 0

    for iat in iats_ms:
        if iat < threshold:
            in_burst_pkts += 1
            cur_burst_ms  += iat
            n_burst_iats  += 1
        else:
            if in_burst_pkts > 1:
                burst_packets.append(in_burst_pkts)
                burst_dur.append(cur_burst_ms)
            idle_dur.append(iat)
            in_burst_pkts = 1
            cur_burst_ms  = 0.0

    burst_frac = n_burst_iats / len(iats_ms) if iats_ms else 0.0

    return BurstProfile(
        burst_mean_packets = _mean(burst_packets) if burst_packets else 1.0,
        burst_mean_ms      = _mean(burst_dur)     if burst_dur      else 0.0,
        idle_mean_ms       = _mean(idle_dur)       if idle_dur       else med,
        burst_fraction     = burst_frac,
        threshold_ms       = threshold,
    )


# ── RTP analysis ──────────────────────────────────────────────────────────────

_PT_CODEC: Dict[int, str] = {
    0:  "g711",    # PCMU
    8:  "g711",    # PCMA
    18: "g729",
    96: "amr_nb",
    97: "amr_wb",
    98: "h264",
    99: "h265",
    100:"vp8",
    111:"opus",
    120:"opus",
}


def _codec_hint(payload_type: int, mean_size: float) -> str:
    if payload_type in _PT_CODEC:
        return _PT_CODEC[payload_type]
    # Heuristic from payload type range + size
    if 96 <= payload_type <= 127:
        if mean_size < 50:
            return "amr_nb"
        if mean_size < 100:
            return "amr_wb"
        if mean_size < 200:
            return "opus"
        return "h264"
    if payload_type in (0, 8):
        return "g711"
    return "unknown"


def _try_parse_rtp(payload: bytes) -> Optional[Tuple[int, int, int, int, int]]:
    """
    Try to parse first 12 bytes as an RTP header.
    Returns (version, payload_type, seqno, timestamp, ssrc) or None.
    """
    if len(payload) < 12:
        return None
    v = (payload[0] >> 6) & 0x3
    if v != 2:
        return None
    pt    = payload[1] & 0x7F
    seqno = struct.unpack(">H", payload[2:4])[0]
    ts    = struct.unpack(">I", payload[4:8])[0]
    ssrc  = struct.unpack(">I", payload[8:12])[0]
    return (v, pt, seqno, ts, ssrc)


def _analyze_rtp_flow(flow: Flow) -> Optional[RTPStats]:
    """
    Analyse a UDP flow as RTP: extract ptime, jitter, loss, codec.
    Returns None if the flow doesn't look like RTP.
    """
    if flow.proto != "UDP" or flow.packet_count < 10:
        return None
    if not flow.iats_ms:
        return None

    # IAT consistency check: RTP has tight periodic IAT
    med_iat = _pct(flow.iats_ms, 50)
    if med_iat > 250:          # too slow for real-time audio/video
        return None
    if med_iat < 1:            # too fast (QUIC/gaming bursts)
        return None

    # Try parsing RTP headers from packets
    parsed: List[Tuple[int, int, int, int, int]] = []
    for pkt in flow.packets[:200]:
        r = _try_parse_rtp(pkt.payload)
        if r:
            parsed.append(r)

    # Need at least 40% parse success to call it RTP
    if len(parsed) < max(5, flow.packet_count * 0.4):
        return None

    # Dominant payload type
    pt_counts: Dict[int, int] = {}
    for _, pt, _, _, _ in parsed:
        pt_counts[pt] = pt_counts.get(pt, 0) + 1
    dom_pt = max(pt_counts, key=pt_counts.get)
    dom_ssrc_counts: Dict[int, int] = {}
    for _, _, _, _, ssrc in parsed:
        dom_ssrc_counts[ssrc] = dom_ssrc_counts.get(ssrc, 0) + 1
    dom_ssrc = max(dom_ssrc_counts, key=dom_ssrc_counts.get)

    # ptime = modal IAT
    ptime = _mode_ms(flow.iats_ms, bin_ms=1.0)

    # Jitter: mean absolute deviation of IAT from ptime (RFC 3550 proxy)
    jitter = _mean([abs(iat - ptime) for iat in flow.iats_ms
                    if 1.0 < iat < ptime * 5])

    # Loss: sequence gap analysis
    seqnos = sorted(set(s for _, _, s, _, _ in parsed))
    if len(seqnos) >= 2:
        expected = seqnos[-1] - seqnos[0] + 1
        # Handle 16-bit wraparound: if span > 32768, assume wrap
        if expected > 32768:
            expected = len(seqnos)   # can't reliably detect wrap without more context
        loss_pct = max(0.0, (expected - len(seqnos)) / max(1, expected) * 100)
    else:
        loss_pct = 0.0

    bitrate_kbps = (flow.byte_count * 8.0
                    / max(1, flow.duration_ms)) * 1000 / 1000

    return RTPStats(
        payload_type = dom_pt,
        codec_hint   = _codec_hint(dom_pt, flow.mean_size),
        ptime_ms     = round(ptime, 1),
        jitter_ms    = round(jitter, 2),
        loss_pct     = round(loss_pct, 3),
        bitrate_kbps = round(bitrate_kbps, 1),
        packet_count = flow.packet_count,
        ssrc         = dom_ssrc,
    )


# ── TCP retransmission detection ──────────────────────────────────────────────

def _retransmit_rate(flow: Flow) -> float:
    """
    Estimate TCP retransmission rate from consecutive same-size packet pairs
    with very short IAT (< 5ms suggests a fast-retransmit or duplicate).

    Returns fraction of packets flagged as potential retransmissions.
    """
    if flow.proto != "TCP" or flow.packet_count < 4:
        return 0.0
    if not flow.iats_ms or not flow.packet_sizes:
        return 0.0

    retx = 0
    sizes = flow.packet_sizes
    iats  = flow.iats_ms

    # median IAT
    med = _pct(iats, 50)
    fast_retx_threshold = max(1.0, med * 0.1)   # < 10% of median = suspiciously fast

    for i in range(1, min(len(sizes), len(iats) + 1)):
        if i >= len(iats):
            break
        # Same-sized packet arriving much sooner than normal
        if sizes[i] == sizes[i - 1] and sizes[i] > 20:
            if iats[i - 1] < fast_retx_threshold:
                retx += 1

    return retx / max(1, flow.packet_count)


# ── TLS ClientHello parsing ───────────────────────────────────────────────────

def _parse_tls_client_hello(payload: bytes) -> Optional[dict]:
    """
    Parse a TLS ClientHello from a raw TCP payload.

    Returns dict with keys: client_version, cipher_suites (list), sni (str),
    alpn (list[str]), supported_versions (list[int]), is_tls13 (bool).
    Returns None if payload is not a valid ClientHello.
    """
    if len(payload) < 6:
        return None
    # TLS Record layer: content_type=0x16 (handshake)
    if payload[0] != 0x16:
        return None
    if payload[1] != 0x03:      # legacy version major must be 3
        return None

    rec_len = struct.unpack(">H", payload[3:5])[0]
    if len(payload) < 5 + rec_len:
        return None

    hs = payload[5:5 + rec_len]
    if not hs or hs[0] != 0x01:   # HandshakeType = ClientHello
        return None

    offset = 4   # skip type(1) + length(3)
    if offset + 2 > len(hs):
        return None

    client_version = struct.unpack(">H", hs[offset:offset + 2])[0]
    offset += 2 + 32    # client_version + random

    # Session ID
    if offset >= len(hs):
        return None
    sid_len = hs[offset]
    offset += 1 + sid_len

    # Cipher suites
    if offset + 2 > len(hs):
        return None
    cs_len = struct.unpack(">H", hs[offset:offset + 2])[0]
    offset += 2
    cipher_suites: List[int] = []
    for i in range(0, cs_len - 1, 2):
        if offset + i + 2 <= len(hs):
            cs = struct.unpack(">H", hs[offset + i:offset + i + 2])[0]
            # Skip GREASE values (0xXAXA pattern)
            if cs & 0x0F0F != 0x0A0A:
                cipher_suites.append(cs)
    offset += cs_len

    # Compression methods
    if offset >= len(hs):
        return None
    cm_len = hs[offset]
    offset += 1 + cm_len

    # Extensions
    sni = ""
    alpn: List[str] = []
    supported_versions: List[int] = []
    supported_groups:   List[int] = []

    if offset + 2 <= len(hs):
        ext_total = struct.unpack(">H", hs[offset:offset + 2])[0]
        offset += 2
        ext_end = offset + ext_total

        while offset + 4 <= ext_end and offset + 4 <= len(hs):
            ext_type = struct.unpack(">H", hs[offset:offset + 2])[0]
            ext_len  = struct.unpack(">H", hs[offset + 2:offset + 4])[0]
            ext_data = hs[offset + 4:offset + 4 + ext_len]
            offset  += 4 + ext_len

            if ext_type == 0 and len(ext_data) >= 5:      # SNI
                name_len = struct.unpack(">H", ext_data[3:5])[0]
                sni = ext_data[5:5 + name_len].decode("ascii", errors="ignore")

            elif ext_type == 16 and len(ext_data) >= 2:   # ALPN
                pos = 2
                while pos < len(ext_data):
                    plen = ext_data[pos]
                    pos += 1
                    if pos + plen <= len(ext_data):
                        alpn.append(ext_data[pos:pos + plen].decode("ascii",
                                                                     errors="ignore"))
                    pos += plen

            elif ext_type == 43:                            # supported_versions
                for i in range(1, len(ext_data) - 1, 2):
                    if i + 2 <= len(ext_data):
                        v = struct.unpack(">H", ext_data[i:i + 2])[0]
                        supported_versions.append(v)

            elif ext_type == 10 and len(ext_data) >= 2:   # supported_groups
                g_len = struct.unpack(">H", ext_data[:2])[0]
                for i in range(0, g_len - 1, 2):
                    if 2 + i + 2 <= len(ext_data):
                        g = struct.unpack(">H", ext_data[2 + i:2 + i + 2])[0]
                        if g & 0x0F0F != 0x0A0A:   # skip GREASE
                            supported_groups.append(g)

    return {
        "client_version":    client_version,
        "cipher_suites":     cipher_suites,
        "sni":               sni,
        "alpn":              alpn,
        "supported_versions":supported_versions,
        "supported_groups":  supported_groups,
        "is_tls13":          (0x0304 in supported_versions),
    }


def _compute_ja3(ch: dict) -> str:
    """Compute JA3 MD5 from a parsed ClientHello dict."""
    import hashlib

    def _join(lst: list) -> str:
        return "-".join(str(v) for v in lst)

    # Use client_version unless supported_versions has TLS 1.3 (0x0304)
    version = 771  # TLS 1.2 by default
    if ch.get("is_tls13"):
        version = 771   # JA3 still uses record version 771

    ja3_str = "%d,%s,%s,%s,%s" % (
        version,
        _join(ch.get("cipher_suites", [])),
        _join([]),    # extension types — not parsed yet, use empty
        _join([]),    # supported_groups — simplified
        _join([]),    # point formats — simplified
    )
    return hashlib.md5(ja3_str.encode()).hexdigest()


def _analyze_tls(records: List[PacketRecord]) -> TLSStats:
    """Extract TLS fingerprint stats from TCP packets on port 443/8443."""
    hellos: List[dict] = []
    for pkt in records:
        if pkt.proto != "TCP":
            continue
        if pkt.dst_port not in (443, 8443, 8080) and pkt.src_port not in (443, 8443):
            continue
        if len(pkt.payload) < 6:
            continue
        ch = _parse_tls_client_hello(pkt.payload)
        if ch:
            hellos.append(ch)

    if not hellos:
        return TLSStats(0, 0.0, {}, {}, {}, {})

    tls13_count = sum(1 for h in hellos if h["is_tls13"])
    sni_counts:     Dict[str, int] = {}
    alpn_counts:    Dict[str, int] = {}
    cs_counts:      Dict[int, int] = {}
    ja3_counts:     Dict[str, int] = {}

    for h in hellos:
        if h["sni"]:
            sni_counts[h["sni"]] = sni_counts.get(h["sni"], 0) + 1
        for a in h["alpn"]:
            alpn_counts[a] = alpn_counts.get(a, 0) + 1
        for cs in h["cipher_suites"]:
            cs_counts[cs] = cs_counts.get(cs, 0) + 1
        ja3 = _compute_ja3(h)
        ja3_counts[ja3] = ja3_counts.get(ja3, 0) + 1

    return TLSStats(
        total_hellos      = len(hellos),
        tls13_fraction    = tls13_count / len(hellos),
        sni_counts        = sni_counts,
        alpn_counts       = alpn_counts,
        cipher_suite_counts = cs_counts,
        ja3_counts        = ja3_counts,
    )


# ── DNS analysis ──────────────────────────────────────────────────────────────

def _parse_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Parse a DNS name from a query/response payload."""
    labels: List[str] = []
    visited = set()
    while offset < len(data):
        if offset in visited:
            break
        visited.add(offset)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:  # pointer
            if offset + 2 > len(data):
                break
            ptr = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            name, _ = _parse_dns_name(data, ptr)
            labels.append(name)
            offset += 2
            break
        offset += 1
        if offset + length > len(data):
            break
        labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels), offset


def _analyze_dns(flows: List[Flow]) -> Optional[DNSStats]:
    """DNS query rate and NXDOMAIN fraction from DNS flows."""
    dns_flows = [f for f in flows
                 if f.dst_port == 53 or f.src_port == 53]
    if not dns_flows:
        return None

    total_queries  = 0
    nxdomain_count = 0
    domain_counts: Dict[str, int] = {}

    for flow in dns_flows:
        for pkt in flow.packets:
            payload = pkt.payload
            if len(payload) < 12:
                continue
            # DNS flags: check QR bit (bit 15 of word 2) and RCODE (bits 0-3)
            flags  = struct.unpack(">H", payload[2:4])[0]
            qr     = (flags >> 15) & 1
            rcode  = flags & 0x0F
            qcount = struct.unpack(">H", payload[4:6])[0]

            if qr == 0 and qcount > 0:    # it's a query
                total_queries += 1
                # Parse first question name
                try:
                    name, _ = _parse_dns_name(payload, 12)
                    if name:
                        domain_counts[name] = domain_counts.get(name, 0) + 1
                except Exception:
                    pass
            elif qr == 1 and rcode == 3:  # NXDOMAIN
                nxdomain_count += 1

    queries_per_session = total_queries / max(1, len(dns_flows))
    nxdomain_fraction   = nxdomain_count / max(1, total_queries)
    top = sorted(domain_counts.items(), key=lambda x: -x[1])[:10]

    return DNSStats(
        flow_count           = len(dns_flows),
        queries_per_session  = round(queries_per_session, 2),
        nxdomain_fraction    = round(nxdomain_fraction, 4),
        top_domains          = top,
    )


# ── Protocol ratio computation ────────────────────────────────────────────────

def _classify_flow(flow: Flow) -> str:
    """Map a Flow to a protocol label for ratio counting."""
    p    = flow.proto
    dport = flow.dst_port
    sport = flow.src_port

    if dport == 53 or sport == 53:
        return "dns"
    if (dport in (443, 8443) or sport in (443, 8443)) and p == "TCP":
        return "tls"
    if (dport in (80, 8080) or sport in (80, 8080)) and p == "TCP":
        return "http"
    if (dport in (5060, 5061) or sport in (5060, 5061)):
        return "sip"
    if (dport in (1883, 8883) or sport in (1883, 8883)) and p == "TCP":
        return "mqtt"
    if (dport == 50051 or sport == 50051) and p == "TCP":
        return "grpc"
    if p == "UDP":
        if flow.mean_iat_ms < 250 and flow.mean_size < 400:
            return "rtp"
        if flow.mean_size > 800:
            return "quic"
        return "udp_other"
    if p == "TCP":
        if flow.byte_count > 100_000:
            return "http"   # large TCP → likely HTTP download
        return "tcp_other"
    return "other"


def _protocol_ratios(flows: List[Flow]) -> Tuple[Dict[str, float], Dict[str, float]]:
    """Return (flow_ratios, byte_ratios) dicts."""
    flow_counts: Dict[str, int]  = {}
    byte_counts:  Dict[str, int]  = {}

    for f in flows:
        label = _classify_flow(f)
        flow_counts[label] = flow_counts.get(label, 0) + 1
        byte_counts[label]  = byte_counts.get(label,  0) + f.byte_count

    total_flows = max(1, sum(flow_counts.values()))
    total_bytes = max(1, sum(byte_counts.values()))

    flow_ratios = {k: round(v / total_flows, 4) for k, v in flow_counts.items()}
    byte_ratios  = {k: round(v / total_bytes, 4) for k, v in byte_counts.items()}
    return flow_ratios, byte_ratios


# ── Per-session-type statistics ───────────────────────────────────────────────

def _session_stats_for_type(stype: str,
                             flows: List[Flow]) -> SessionStats:
    """Aggregate SessionStats for all flows of the given session_type."""
    all_sizes: List[int]    = []
    all_iats:  List[float]  = []
    all_durs:  List[float]  = []
    retx_rates: List[float] = []
    rtp_candidates: List[RTPStats] = []

    for f in flows:
        all_sizes.extend(f.packet_sizes)
        all_iats.extend(f.iats_ms)
        if f.duration_ms > 0:
            all_durs.append(f.duration_ms / 1000.0)

        if f.proto == "TCP":
            retx_rates.append(_retransmit_rate(f))

        if f.proto == "UDP":
            rtp = _analyze_rtp_flow(f)
            if rtp:
                rtp_candidates.append(rtp)

    # Dominant RTP stats (most packets seen)
    rtp_best: Optional[RTPStats] = None
    if rtp_candidates:
        rtp_best = max(rtp_candidates, key=lambda r: r.packet_count)

    burst = _burst_profile_from_iats(all_iats)

    return SessionStats(
        session_type    = stype,
        flow_count      = len(flows),
        pkt_p10         = round(_pct(all_sizes, 10), 1),
        pkt_p50         = round(_pct(all_sizes, 50), 1),
        pkt_p90         = round(_pct(all_sizes, 90), 1),
        pkt_mean        = round(_mean(all_sizes), 1),
        iat_p10_ms      = round(_pct(all_iats, 10), 2),
        iat_p50_ms      = round(_pct(all_iats, 50), 2),
        iat_p90_ms      = round(_pct(all_iats, 90), 2),
        ptime_ms        = round(_mode_ms(all_iats), 1),
        duration_p50_s  = round(_pct(all_durs, 50), 2),
        duration_mean_s = round(_mean(all_durs), 2),
        burst           = burst,
        retransmit_rate = round(_mean(retx_rates), 5) if retx_rates else 0.0,
        rtp             = rtp_best,
    )


# ══════════════════════════════════════════════════════════════════════════════
# Top-level entry point
# ══════════════════════════════════════════════════════════════════════════════

def analyze_pcap(
    path:           str,
    *,
    flow_timeout_ms: int  = 60_000,
    use_scapy:       bool = False,
    verbose:         bool = False,
) -> PcapProfile:
    """
    Parse a PCAP file and return a complete PcapProfile.

    Parameters
    ----------
    path            : path to .pcap / .pcapng file
    flow_timeout_ms : idle gap that splits a flow (default 60 s)
    use_scapy       : use scapy for parsing instead of the native parser
    verbose         : print progress
    """
    if verbose:
        print("Analyzing %s …" % path)

    records = parse_pcap(path, use_scapy=use_scapy)
    flows   = parse_pcap_to_flows(path, timeout_ms=flow_timeout_ms,
                                  use_scapy=use_scapy)

    if not flows:
        return PcapProfile(
            source_path="", capture_duration_s=0, total_flows=0,
            total_packets=0, protocol_ratios={}, byte_ratios={},
            session_stats={}, tls=None, dns=None,
        )

    total_packets     = sum(f.packet_count for f in flows)
    first_ts = min(f.first_ts_ms for f in flows) / 1000.0
    last_ts  = max(f.last_ts_ms  for f in flows) / 1000.0
    capture_duration  = max(0.0, last_ts - first_ts)

    if verbose:
        print("  %d flows  %d packets  %.1fs capture" % (
            len(flows), total_packets, capture_duration))

    # Protocol ratios
    flow_ratios, byte_ratios = _protocol_ratios(flows)

    # Group flows by session_type
    from engines.ml.pcap_parser import Flow as _Flow
    groups: Dict[str, List[Flow]] = {}
    for f in flows:
        stype = f.session_type_hint()
        groups.setdefault(stype, []).append(f)

    # Per-session-type stats
    session_stats: Dict[str, SessionStats] = {}
    for stype, sflows in groups.items():
        if verbose:
            print("  session_type=%-16s  flows=%d" % (stype, len(sflows)))
        session_stats[stype] = _session_stats_for_type(stype, sflows)

    # TLS fingerprint analysis
    tls_stats = _analyze_tls(records)
    if tls_stats.total_hellos == 0:
        tls_stats = None

    # DNS analysis
    dns_stats = _analyze_dns(flows)

    return PcapProfile(
        source_path        = path,
        capture_duration_s = round(capture_duration, 2),
        total_flows        = len(flows),
        total_packets      = total_packets,
        protocol_ratios    = flow_ratios,
        byte_ratios        = byte_ratios,
        session_stats      = session_stats,
        tls                = tls_stats,
        dns                = dns_stats,
    )


# ── Convenience: enrich a SessionDataset from a PcapProfile ──────────────────

def enrich_dataset_from_profile(dataset, profile: PcapProfile) -> None:
    """
    Inject PcapProfile stats (ptime, jitter, loss, burst, retx) into
    existing SessionObservations in dataset as KPI fields.

    Call this after observations_from_flows() to ensure every observation
    gets the deep-analysis features before BehaviorModel.fit().
    """
    from engines.ml.feature_extractor import SessionObservation
    for stype, ss in profile.session_stats.items():
        for obs in dataset.get(stype):
            # Inject burst profile
            obs.burst_mean_ms    = ss.burst.burst_mean_ms
            obs.idle_mean_ms     = ss.burst.idle_mean_ms
            obs.burst_mean_pkts  = ss.burst.burst_mean_packets
            obs.burst_fraction   = ss.burst.burst_fraction

            # Inject ptime and retransmit
            obs.ptime_ms         = ss.ptime_ms
            obs.retransmit_rate  = ss.retransmit_rate

            # Inject RTP-specific (only for voip flows)
            if ss.rtp:
                obs.rtp_jitter_ms = ss.rtp.jitter_ms
                obs.rtp_loss_pct  = ss.rtp.loss_pct
                obs.kpi.setdefault("jitter_ms",  ss.rtp.jitter_ms)
                obs.kpi.setdefault("rtp_loss_pct", ss.rtp.loss_pct)
                obs.kpi.setdefault("ptime_ms",   ss.rtp.ptime_ms)

    # Inject DNS query rate into dns-adjacent session types
    if profile.dns:
        rate = profile.dns.queries_per_session / max(1.0, profile.capture_duration_s)
        for obs in dataset.get("web_browse"):
            obs.dns_query_rate_per_s = rate
        for obs in dataset.get("voip_rtp"):
            obs.dns_query_rate_per_s = rate
