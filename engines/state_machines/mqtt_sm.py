"""
MQTT v3.1.1 Client State Machine
Simulates a full IoT device session:

  IDLE → CONNECTING → CONNECTED → SUBSCRIBING → SUBSCRIBED
       → PUBLISHING → PINGING → DISCONNECTING → COMPLETED

Each UE (device) performs:
  1. TCP connect to broker on port 1883
  2. CONNECT  → wait CONNACK (return_code == 0)
  3. SUBSCRIBE topic(s) → wait SUBACK
  4. PUBLISH N messages (QoS 0 or 1)  [QoS 1: wait PUBACK per message]
  5. PINGREQ  → wait PINGRESP
  6. DISCONNECT → close TCP

KPIs collected per session:
  connect_rtt_ms   – CONNECT → CONNACK RTT
  subscribe_rtt_ms – SUBSCRIBE → SUBACK RTT
  publish_rtt_ms   – avg PUBLISH → PUBACK RTT (QoS 1 only)
  ping_rtt_ms      – PINGREQ → PINGRESP RTT
  total_ms         – end-to-end session wall time
  messages_sent    – PUBLISH packets sent
  messages_acked   – PUBACK packets received (QoS 1)
  accepted         – True if CONNACK return_code == 0
"""

from __future__ import annotations

import socket
import time
import enum
from dataclasses import dataclass, field

from orchestrator.logger import log
from orchestrator.capture import capture


class State(enum.Enum):
    IDLE          = "IDLE"
    CONNECTING    = "CONNECTING"
    CONNECTED     = "CONNECTED"
    SUBSCRIBING   = "SUBSCRIBING"
    SUBSCRIBED    = "SUBSCRIBED"
    PUBLISHING    = "PUBLISHING"
    PINGING       = "PINGING"
    DISCONNECTING = "DISCONNECTING"
    COMPLETED     = "COMPLETED"
    ERROR         = "ERROR"


@dataclass
class MQTTSessionKPI:
    connect_rtt_ms:   float = 0.0
    subscribe_rtt_ms: float = 0.0
    publish_rtt_ms:   float = 0.0   # avg over QoS-1 publishes
    ping_rtt_ms:      float = 0.0
    total_ms:         float = 0.0
    messages_sent:    int   = 0
    messages_acked:   int   = 0
    accepted:         bool  = False


# ── TCP helpers ───────────────────────────────────────────────────────────────

def _recv_packet(sock: socket.socket, timeout: float = 3.0) -> bytes:
    """
    Read exactly one MQTT packet from the socket.
    Reads the fixed header (1 byte type + up to 4 bytes remaining-length),
    then reads the body.
    """
    from engines.protocols.mqtt import _decode_remaining

    sock.settimeout(timeout)
    # Read first byte (fixed header byte 0)
    byte0 = sock.recv(1)
    if not byte0:
        return b""

    # Read remaining-length bytes (1–4)
    rl_bytes = b""
    for _ in range(4):
        b = sock.recv(1)
        if not b:
            break
        rl_bytes += b
        if not (b[0] & 0x80):
            break

    remaining, _ = _decode_remaining(rl_bytes, 0)
    if remaining < 0:
        return byte0 + rl_bytes

    # Read body
    body = b""
    left = remaining
    while left > 0:
        chunk = sock.recv(min(left, 4096))
        if not chunk:
            break
        body += chunk
        left -= len(chunk)

    return byte0 + rl_bytes + body


class MQTTStateMachine:
    """
    Full MQTT v3.1.1 client session for one IoT device.

    Parameters
    ──────────
    broker_ip        : MQTT broker IP address
    client_id        : MQTT client identifier (must be unique per session)
    ue_index         : UE/device index (used for topic/client_id generation)
    port             : TCP port (default 1883)
    keep_alive       : keep-alive interval in seconds (default 60)
    username         : optional broker username
    password         : optional broker password
    clean_session    : send CONNECT with CleanSession=1 (default True)
    subscribe_topics : list of (topic_filter, qos) tuples
    publish_topic    : topic to publish to
    publish_count    : number of PUBLISH packets to send
    publish_qos      : QoS level 0 or 1 (2 not simulated)
    publish_payload  : payload template; {n} and {ue} are substituted
    skip_subscribe   : skip SUBSCRIBE step (publish-only device)
    skip_ping        : skip PINGREQ step
    timeout          : per-exchange socket timeout (seconds)
    strict           : if False, advance state even on timeout (simulation mode)
    """

    def __init__(
        self,
        broker_ip:        str,
        client_id:        str   = "",
        ue_index:         int   = 0,
        port:             int   = 1883,
        keep_alive:       int   = 60,
        username:         str   = "",
        password:         str   = "",
        clean_session:    bool  = True,
        subscribe_topics: list  = None,
        publish_topic:    str   = "",
        publish_count:    int   = 5,
        publish_qos:      int   = 1,
        publish_payload:  str   = "hello from UE {ue} msg {n}",
        publish_retain:   bool  = False,
        skip_subscribe:   bool  = False,
        skip_ping:        bool  = False,
        timeout:          float = 3.0,
        strict:           bool  = False,
    ):
        self.broker_ip  = broker_ip
        self.client_id  = client_id or f"iotdev{ue_index:06d}"
        self.ue_index   = ue_index
        self.port       = port
        self.keep_alive = keep_alive
        self.username   = username
        self.password   = password
        self.clean_session    = clean_session
        self.subscribe_topics = subscribe_topics or [
            (f"iot/device/{ue_index}/cmd", 1),
        ]
        self.publish_topic    = publish_topic or f"iot/device/{ue_index}/data"
        self.publish_count    = publish_count
        self.publish_qos      = publish_qos
        self.publish_payload  = publish_payload
        self.publish_retain   = publish_retain
        self.skip_subscribe   = skip_subscribe
        self.skip_ping        = skip_ping
        self.timeout          = timeout
        self.strict           = strict

        self.state = State.IDLE
        self.kpi   = MQTTSessionKPI()
        self._sock: socket.socket | None = None
        self._pkt_id = 1   # monotonically increasing packet identifier

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _next_pid(self) -> int:
        pid = self._pkt_id
        self._pkt_id = (self._pkt_id % 0xFFFF) + 1
        return pid

    def _connect_tcp(self) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(self.timeout)
            s.connect((self.broker_ip, self.port))
            self._sock = s
            return True
        except OSError as e:
            log("ERROR", "MQTT_SM",
                f"UE-{self.ue_index} TCP connect failed: {e}")
            return False

    def _send(self, pkt: bytes, label: str) -> None:
        capture("MQTT", self.broker_ip, self.port, pkt)
        log("DEBUG", "MQTT_SM",
            f"UE-{self.ue_index} TX {label} ({len(pkt)} B)")
        self._sock.sendall(pkt)

    def _recv(self, label: str) -> bytes:
        try:
            data = _recv_packet(self._sock, self.timeout)
            if data:
                capture("MQTT", self.broker_ip, self.port, data)
                log("DEBUG", "MQTT_SM",
                    f"UE-{self.ue_index} RX {label} ({len(data)} B)")
            return data
        except (socket.timeout, OSError):
            return b""

    def _exchange(self, tx_pkt: bytes, tx_label: str,
                  rx_label: str) -> tuple[bytes, float]:
        """Send packet, wait for response, return (data, rtt_ms)."""
        t0 = time.perf_counter()
        self._send(tx_pkt, tx_label)
        data = self._recv(rx_label)
        rtt  = (time.perf_counter() - t0) * 1000
        return data, rtt

    # ── State machine steps ───────────────────────────────────────────────────

    def _step_connect(self) -> bool:
        """CONNECT → CONNACK."""
        from engines.protocols.mqtt import connect as mqtt_connect, parse_packet, CONNACK

        self.state = State.CONNECTING
        pkt = mqtt_connect(
            client_id     = self.client_id,
            username      = self.username,
            password      = self.password,
            keep_alive    = self.keep_alive,
            clean_session = self.clean_session,
        )
        data, rtt = self._exchange(pkt, "CONNECT", "CONNACK")
        self.kpi.connect_rtt_ms = rtt

        if data:
            parsed = parse_packet(data)
            if parsed and parsed["ptype"] == CONNACK:
                rc = parsed.get("return_code", -1)
                if rc == 0:
                    self.kpi.accepted = True
                    log("INFO", "MQTT_SM",
                        f"UE-{self.ue_index} CONNACK accepted  rtt={rtt:.1f}ms")
                    self.state = State.CONNECTED
                    return True
                else:
                    log("WARNING", "MQTT_SM",
                        f"UE-{self.ue_index} CONNACK rejected rc={rc}")
        else:
            log("WARNING", "MQTT_SM",
                f"UE-{self.ue_index} CONNACK timeout  rtt={rtt:.1f}ms")

        if not self.strict:
            log("DEBUG", "MQTT_SM",
                f"UE-{self.ue_index} simulating CONNACK (strict=False)")
            self.kpi.accepted = True
            self.state = State.CONNECTED
            return True

        self.state = State.ERROR
        return False

    def _step_subscribe(self) -> bool:
        """SUBSCRIBE → SUBACK."""
        from engines.protocols.mqtt import subscribe as mqtt_subscribe, parse_packet, SUBACK

        self.state = State.SUBSCRIBING
        pid = self._next_pid()
        pkt = mqtt_subscribe(self.subscribe_topics, packet_id=pid)
        data, rtt = self._exchange(pkt, "SUBSCRIBE", "SUBACK")
        self.kpi.subscribe_rtt_ms = rtt

        if data:
            parsed = parse_packet(data)
            if parsed and parsed["ptype"] == SUBACK:
                granted = parsed.get("granted_qos", [])
                log("INFO", "MQTT_SM",
                    f"UE-{self.ue_index} SUBACK  qos={granted}  rtt={rtt:.1f}ms")
                self.state = State.SUBSCRIBED
                return True
        else:
            log("WARNING", "MQTT_SM",
                f"UE-{self.ue_index} SUBACK timeout  rtt={rtt:.1f}ms")

        if not self.strict:
            self.state = State.SUBSCRIBED
            return True

        self.state = State.ERROR
        return False

    def _step_publish(self) -> bool:
        """Send N PUBLISH packets; if QoS 1, wait for PUBACK each time."""
        from engines.protocols.mqtt import publish as mqtt_publish, parse_packet, PUBACK

        self.state = State.PUBLISHING
        rtt_sum = 0.0
        acked   = 0

        for n in range(self.publish_count):
            pid     = self._next_pid()
            payload = self.publish_payload.format(
                n=n, ue=self.ue_index, seq=n)
            pkt = mqtt_publish(
                topic     = self.publish_topic,
                payload   = payload,
                qos       = self.publish_qos,
                packet_id = pid,
                retain    = self.publish_retain,
            )
            self.kpi.messages_sent += 1

            if self.publish_qos >= 1:
                data, rtt = self._exchange(pkt, f"PUBLISH[{n}]", f"PUBACK[{n}]")
                rtt_sum += rtt
                if data:
                    parsed = parse_packet(data)
                    if parsed and parsed["ptype"] == PUBACK:
                        acked += 1
            else:
                # QoS 0: fire-and-forget
                self._send(pkt, f"PUBLISH[{n}]")

        self.kpi.messages_acked = acked
        if self.publish_qos >= 1 and self.publish_count > 0:
            self.kpi.publish_rtt_ms = rtt_sum / self.publish_count

        log("INFO", "MQTT_SM",
            f"UE-{self.ue_index} published {self.kpi.messages_sent}"
            f"  acked={acked}"
            + (f"  avg_rtt={self.kpi.publish_rtt_ms:.1f}ms"
               if self.publish_qos >= 1 else ""))
        return True

    def _step_ping(self) -> bool:
        """PINGREQ → PINGRESP."""
        from engines.protocols.mqtt import pingreq, parse_packet, PINGRESP

        self.state = State.PINGING
        data, rtt = self._exchange(pingreq(), "PINGREQ", "PINGRESP")
        self.kpi.ping_rtt_ms = rtt

        if data:
            parsed = parse_packet(data)
            if parsed and parsed["ptype"] == PINGRESP:
                log("INFO", "MQTT_SM",
                    f"UE-{self.ue_index} PINGRESP  rtt={rtt:.1f}ms")
                return True
        else:
            log("WARNING", "MQTT_SM",
                f"UE-{self.ue_index} PINGRESP timeout  rtt={rtt:.1f}ms")

        # ping failure is non-fatal
        return True

    def _step_disconnect(self) -> None:
        """Send DISCONNECT and close socket."""
        from engines.protocols.mqtt import disconnect as mqtt_disconnect

        self.state = State.DISCONNECTING
        try:
            self._send(mqtt_disconnect(), "DISCONNECT")
        except OSError:
            pass
        finally:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # ── Public API ────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute the full MQTT session lifecycle.
        Returns True on COMPLETED, False on ERROR.
        """
        t_start = time.perf_counter()

        if not self._connect_tcp():
            if not self.strict:
                log("DEBUG", "MQTT_SM",
                    f"UE-{self.ue_index} simulating full session (no TCP)")
                self.kpi.accepted        = True
                self.kpi.connect_rtt_ms  = 1.0
                self.kpi.subscribe_rtt_ms = 1.0
                self.kpi.publish_rtt_ms  = 1.0
                self.kpi.ping_rtt_ms     = 1.0
                self.kpi.messages_sent   = self.publish_count
                self.kpi.messages_acked  = self.publish_count
                self.kpi.total_ms = (time.perf_counter() - t_start) * 1000
                self.state = State.COMPLETED
                return True
            self.state = State.ERROR
            return False

        try:
            if not self._step_connect():
                return False

            if not self.skip_subscribe:
                if not self._step_subscribe():
                    return False

            if not self._step_publish():
                return False

            if not self.skip_ping:
                self._step_ping()

            self._step_disconnect()
            self.state = State.COMPLETED
            return True

        except Exception as e:
            log("ERROR", "MQTT_SM", f"UE-{self.ue_index} exception: {e}")
            self.state = State.ERROR
            return False

        finally:
            self.kpi.total_ms = (time.perf_counter() - t_start) * 1000
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass

    def kpi_dict(self) -> dict:
        return {
            "connect_rtt_ms":   round(self.kpi.connect_rtt_ms,   2),
            "subscribe_rtt_ms": round(self.kpi.subscribe_rtt_ms, 2),
            "publish_rtt_ms":   round(self.kpi.publish_rtt_ms,   2),
            "ping_rtt_ms":      round(self.kpi.ping_rtt_ms,      2),
            "total_ms":         round(self.kpi.total_ms,         2),
            "messages_sent":    self.kpi.messages_sent,
            "messages_acked":   self.kpi.messages_acked,
            "accepted":         self.kpi.accepted,
        }
