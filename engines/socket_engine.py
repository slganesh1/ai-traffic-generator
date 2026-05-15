import errno
import socket
import struct
import time
import random
import uuid
from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture


def run_socket(data: dict):
    target    = data.get("target", "127.0.0.1")
    protocol  = data.get("protocol", "UDP").upper()
    port      = int(data.get("port", 12345))
    count     = int(data.get("count", 100))
    pps_limit = int(data.get("pps", 0))   # 0 = unlimited

    # Build timing engine (timing_model overrides legacy pps when present)
    from engines.timing import timer_from_config
    _tmr_data = dict(data)
    if pps_limit > 0 and "mean_ms" not in _tmr_data and "timing_model" not in _tmr_data:
        _tmr_data["pps"] = pps_limit
    _timer = timer_from_config(_tmr_data)

    model_hint = data.get("timing_model", "constant")
    rate_note  = (f"  timing={model_hint}  mean={_timer.cfg.mean_ms:.1f}ms"
                  f"  jitter={_timer.cfg.jitter_ms:.1f}ms"
                  if _timer.cfg.mean_ms > 0
                  else "  unlimited")
    log("INFO", "Engine", f"▶ {protocol} → {target}:{port}  ({count} packets{rate_note})")

    dispatch = {
        "UDP":  lambda: _udp(target, port, count, _timer),
        "TCP":  lambda: _tcp(target, port, count),
        "SIP":  lambda: _sip(target, count, _timer),
        "GTP":  lambda: _gtp(target, count, _timer),
        "RTP":  lambda: _rtp(target, port, count),     # RTP has fixed 20ms ptime
        "ICMP": lambda: _udp(target, 7, count, _timer),
    }

    fn = dispatch.get(protocol)
    if fn:
        fn()
    else:
        log("WARNING", "Engine", f"No handler for {protocol}, defaulting to UDP")
        _udp(target, port, count, _timer)

    ts = _timer.stats()
    log("INFO", "Engine",
        f"Done — {count} {protocol} packets sent"
        + (f"  mean_ipd={ts['mean_ms']}ms  jitter={ts['jitter_ms']}ms"
           if ts["sent"] > 0 else ""))


# ── UDP ───────────────────────────────────────────────────────────────────────

def _udp(target, port, count, timer=None):
    from engines.timing import InterPacketTimer, TimingConfig
    if timer is None:
        timer = InterPacketTimer(TimingConfig())
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(count):
            pkt = f"AT-Gen|seq={i}|proto=UDP|ts={time.time():.3f}".encode()
            try:
                sock.sendto(pkt, (target, port))
                increment_packets()
                capture("UDP", target, port, pkt, {
                    "seq": i, "dst_ip": target, "dst_port": port,
                    "payload": pkt.decode(errors="replace"),
                })
            except OSError as e:
                log("WARNING", "UDP", str(e))
            timer.sleep()
            if i % 100 == 0:
                log("DEBUG", "UDP", f"  {i+1}/{count} → {target}:{port}")
    finally:
        sock.close()


# ── TCP (non-blocking, fire-and-forget SYN) ───────────────────────────────────

def _tcp(target, port, count):
    """
    Non-blocking connect_ex() — fires a SYN for every iteration and
    moves on immediately. No waiting for handshake or refusal reply.
    Each SYN counts as a generated packet.
    """
    ok = fail = 0
    warned = False

    for i in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        ret = s.connect_ex((target, port))

        # Build the TCP SYN representation for the inspector
        pkt_bytes = f"TCP-SYN|seq={i}|dst={target}:{port}".encode()
        fields = {
            "dst_ip": target, "dst_port": port,
            "flags": "SYN", "seq_num": i,
            "connect_result": ret,
        }

        if ret == 0:
            # Immediate connect (very rare — server accepted synchronously)
            try:
                s.sendall(f"AT-Gen|seq={i}|proto=TCP\r\n".encode())
            except OSError:
                pass
            ok += 1
            fields["status"] = "CONNECTED"
        elif ret in (errno.EINPROGRESS, 10035):  # EINPROGRESS / WSAEWOULDBLOCK
            # SYN sent, waiting for server — count as sent
            ok += 1
            fields["status"] = "SYN_SENT"
        else:
            # ECONNREFUSED / WSAECONNREFUSED etc — SYN was sent, RST received
            fail += 1
            fields["status"] = "REFUSED"
            if not warned:
                log("WARNING", "TCP",
                    f"Port {port} not open on {target} — SYN sent, RST received. "
                    f"Packets still counted (traffic was generated).")
                warned = True

        s.close()
        increment_packets()
        capture("TCP", target, port, pkt_bytes, fields)

        if i % 100 == 0:
            log("DEBUG", "TCP", f"  {i+1}/{count}  syn_sent={ok}  refused={fail}")

    log("INFO", "TCP",
        f"Done — {count} TCP SYNs generated  (syn_sent={ok}, refused={fail})")


# ── Outbound IP helper ────────────────────────────────────────────────────────

def _local_ip_for(target: str) -> str:
    """
    Discover the real outbound IP toward `target` by connecting a UDP socket
    (no packets sent) and reading the local address the OS chose.
    Falls back to gethostname if the route lookup fails.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


# ── SIP ───────────────────────────────────────────────────────────────────────

def _sip(target, count, timer=None):
    from engines.protocols.sip_builder import register, invite, options, bye as sip_bye
    from engines.timing import InterPacketTimer, TimingConfig
    if timer is None:
        timer = InterPacketTimer(TimingConfig())

    # Use real outbound IP so remote server can route responses back
    local = _local_ip_for(target)
    log("INFO", "SIP", f"Local outbound IP detected: {local}")

    # Bind to an available port so we can receive responses
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local, 0))
    sock.settimeout(2.0)
    local_port = sock.getsockname()[1]
    builders = [
        ("REGISTER", lambda i: register(target, f"ue{i}@{target}", local_ip=local, local_port=local_port)),
        ("INVITE",   lambda i: invite(f"sip:ue{i}@{target}", f"sip:ue{i}@{target}",
                                      f"sip:caller{i}@{local}", target, local_ip=local,
                                      local_port=local_port, cseq=i+1)),
        ("OPTIONS",  lambda i: options(target, local_ip=local, local_port=local_port)),
        ("BYE",      lambda i: sip_bye(f"sip:ue{i}@{target}", f"sip:ue{i}@{target}",
                                       f"to-tag-{i}", f"sip:caller{i}@{local}", f"from-tag-{i}",
                                       f"call-{i}@{local}", local_ip=local,
                                       local_port=local_port, cseq=2)),
    ]
    try:
        for i in range(count):
            name, builder = builders[i % len(builders)]
            msg = builder(i)
            try:
                sock.sendto(msg, (target, 5060))
                increment_packets()
                capture("SIP", target, 5060, msg, {
                    "direction":  "TX",
                    "method":     name,
                    "local_ip":   local,
                    "local_port": local_port,
                    "compliance": "RFC-3261",
                    "sdp":        "yes" if name == "INVITE" else "no",
                    "seq":        i,
                })
            except OSError as e:
                log("WARNING", "SIP", str(e))

            # ── Try to receive response (best-effort, non-blocking) ───────────
            try:
                rsp, addr = sock.recvfrom(4096)
                rsp_text = rsp.decode("utf-8", errors="replace")
                # Extract status line
                status_line = rsp_text.split("\r\n")[0] if rsp_text else "?"
                log("INFO", "SIP", f"  ← {addr[0]}:{addr[1]}  {status_line}")
                capture("SIP", addr[0], addr[1], rsp, {
                    "direction": "RX",
                    "response":  status_line,
                    "from":      f"{addr[0]}:{addr[1]}",
                    "seq":       i,
                })
                increment_packets()
            except socket.timeout:
                pass   # no response in 2s — server silent or firewalled
            except OSError:
                pass

            timer.sleep()
            if i % 20 == 0:
                log("DEBUG", "SIP", f"  {name} {i+1}/{count} → {target}:5060  local={local}:{local_port}")
    finally:
        sock.close()


# ── GTP-C ─────────────────────────────────────────────────────────────────────

def _gtp(target, count, timer=None):
    from engines.protocols.gtpv2 import create_session_request, delete_session_request
    from engines.protocols.bcd import encode_imsi, encode_apn
    from engines.timing import InterPacketTimer, TimingConfig
    if timer is None:
        timer = InterPacketTimer(TimingConfig())
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(count):
            imsi = f"00101000000{i:04d}"
            pkt  = create_session_request(
                imsi      = imsi,
                msisdn    = f"44700000{i:04d}",
                imeisv    = f"35699000{i:08d}",
                mcc       = "001", mnc="01",
                apn       = "internet.mnc001.mcc001.gprs",
                sender_ip = "127.0.0.1",
                enb_ip    = target,
                seq       = i + 1,
            )
            try:
                sock.sendto(pkt, (target, 2123))
                increment_packets()
                capture("GTP-C", target, 2123, pkt, {
                    "msg_type":   "Create Session Request (32)",
                    "version":    "GTPv2",
                    "imsi":       imsi,
                    "apn":        "internet.mnc001.mcc001.gprs",
                    "rat_type":   "E-UTRAN (6)",
                    "pdn_type":   "IPv4 (1)",
                    "qci":        "9 (default bearer)",
                    "ambr_ul":    "50000 kbps",
                    "ambr_dl":    "100000 kbps",
                    "compliance": "3GPP TS 29.274",
                })
            except OSError as e:
                log("WARNING", "GTP", str(e))
            timer.sleep()
            if i % 20 == 0:
                log("DEBUG", "GTP",
                    f"  CSR {i+1}/{count}  IMSI={imsi}  ({len(pkt)}B)")
    finally:
        sock.close()


# ── RTP ───────────────────────────────────────────────────────────────────────

def _rtp(target, port, count, codec="AMR-NB", condition="good"):
    """
    Delegate to the full rtp_engine which supports AMR-NB/WB, jitter, and loss.
    Falls back to raw G.711 PCMU if rtp_engine is unavailable.
    """
    try:
        from engines.rtp_engine import start_rtp
        start_rtp(target_ip=target, port=port, packets=count,
                  codec=codec, condition=condition)
        return
    except ImportError:
        pass

    # ── Fallback: raw G.711 PCMU ──────────────────────────────────────────────
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seq  = random.randint(0, 0xFFFF)
    ts   = random.randint(0, 0xFFFFFFFF)
    ssrc = random.randint(0, 0xFFFFFFFF)
    try:
        for i in range(count):
            hdr     = struct.pack(">BBHII", 0x80, 0x00, seq & 0xFFFF,
                                  ts & 0xFFFFFFFF, ssrc)
            payload = bytes(random.randint(0, 255) for _ in range(160))
            pkt     = hdr + payload
            try:
                sock.sendto(pkt, (target, port))
                increment_packets()
                capture("RTP", target, port, pkt, {
                    "version": 2, "payload_type": "G.711 PCMU (0)",
                    "seq": seq & 0xFFFF, "timestamp": ts & 0xFFFFFFFF,
                    "ssrc": f"0x{ssrc:08X}", "payload_size": 160,
                })
            except OSError as e:
                log("WARNING", "RTP", str(e))
            seq += 1
            ts  += 160
            time.sleep(0.02)
            if i % 50 == 0:
                log("DEBUG", "RTP", f"  {i+1}/{count} RTP pkts  seq={seq & 0xFFFF}")
    finally:
        sock.close()
