from __future__ import annotations

import time
import uuid
import random
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


def _now_iso() -> str:
    return datetime.utcnow().isoformat(timespec="milliseconds") + "Z"


def _teid() -> int:
    return uuid.uuid4().int & 0xFFFFFFFF


def _ssrc() -> int:
    return random.randint(1, 0xFFFFFFFF)


def _imsi(index: int, mcc: str, mnc: str) -> str:
    return f"{mcc}{mnc}{index:010d}"[:15]


@dataclass
class SessionContext:
    """
    Canonical end-to-end UE/session context.

    Engines should use this as the shared truth for identifiers that must
    correlate across NAS, NGAP/PFCP/GTP, DNS/TLS/TCP, SIP, RTP, and reports.
    """

    session_id: str
    ue_id: str
    state: str = "CREATED"

    # Subscriber / device identity
    imsi: str = ""
    msisdn: str = ""
    imei: str = ""
    imeisv: str = ""
    supi: str = ""
    suci: str = ""
    mcc: str = "001"
    mnc: str = "01"

    # Data network / policy
    apn: str = "internet.mnc001.mcc001.gprs"
    dnn: str = "internet"
    slice_sst: int = 1
    slice_sd: str = ""
    qos_profile: dict[str, Any] = field(default_factory=dict)
    qci: int = 9
    fiveqi: int = 9

    # Network addressing
    target_ip: str = "127.0.0.1"
    local_ip: str = ""
    assigned_ip: str = ""
    pdn_ip: str = ""
    gnb_ip: str = ""
    amf_ip: str = ""
    upf_ip: str = ""

    # Control/user plane identifiers
    local_teid_c: int = 0
    remote_teid_c: int = 0
    local_teid_u: int = 0
    remote_teid_u: int = 0
    gnb_teid: int = 0
    upf_teid: int = 0
    pdu_session_id: int = 1
    bearer_id: int = 5
    amf_ue_id: int = 0
    ran_ue_id: int = 0
    pfcp_seid: int = 0

    # Application/session correlation
    sip_call_id: str = ""
    sip_from_tag: str = ""
    sip_to_tag: str = ""
    rtp_ssrc: int = 0
    rtp_local_port: int = 0
    rtp_remote_ip: str = ""
    rtp_remote_port: int = 0
    codec: str = ""
    dns_cache: dict[str, dict[str, Any]] = field(default_factory=dict)
    tls_sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    tcp_connections: dict[str, dict[str, Any]] = field(default_factory=dict)

    # Timing and quality
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = ""
    closed_at: str = ""
    start_monotonic: float = 0.0
    timestamps: dict[str, float] = field(default_factory=dict)
    kpis: dict[str, Any] = field(default_factory=dict)
    layers: dict[str, dict[str, Any]] = field(default_factory=dict)

    # Extensibility for protocol-specific details.
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        ue_id: str,
        index: int = 0,
        protocol: str = "",
        target_ip: str = "127.0.0.1",
        config: dict[str, Any] | None = None,
    ) -> "SessionContext":
        cfg = config or {}
        mcc = str(cfg.get("mcc", "001"))
        mnc = str(cfg.get("mnc", "01"))
        imsi = str(cfg.get("imsi") or _imsi(index, mcc, mnc))
        msisdn = str(cfg.get("msisdn") or f"447{index:09d}")
        session_id = str(cfg.get("session_id") or uuid.uuid4().hex[:12])
        local_teid_c = int(cfg.get("local_teid_c") or cfg.get("teid") or _teid())
        local_teid_u = int(cfg.get("local_teid_u") or _teid())

        return cls(
            session_id=session_id,
            ue_id=ue_id,
            imsi=imsi,
            msisdn=msisdn,
            imei=str(cfg.get("imei", "")),
            imeisv=str(cfg.get("imeisv") or f"35699{index:011d}"[:16]),
            supi=str(cfg.get("supi") or f"imsi-{imsi}"),
            suci=str(cfg.get("suci") or f"suci-0-{mcc}-{mnc}-{imsi[-10:]}"),
            mcc=mcc,
            mnc=mnc,
            apn=str(cfg.get("apn", "internet.mnc001.mcc001.gprs")),
            dnn=str(cfg.get("dnn", cfg.get("apn", "internet"))),
            slice_sst=int(cfg.get("slice_sst", 1)),
            slice_sd=str(cfg.get("slice_sd", "")),
            qos_profile=dict(cfg.get("qos_profile", {})),
            qci=int(cfg.get("qci", 9)),
            fiveqi=int(cfg.get("fiveqi", 9)),
            target_ip=target_ip,
            assigned_ip=str(cfg.get("assigned_ip", "")),
            pdn_ip=str(cfg.get("pdn_ip", "")),
            gnb_ip=str(cfg.get("gnb_ip", "")),
            amf_ip=str(cfg.get("amf_ip", target_ip)),
            upf_ip=str(cfg.get("upf_ip", "")),
            local_teid_c=local_teid_c,
            local_teid_u=local_teid_u,
            gnb_teid=int(cfg.get("gnb_teid", 0)),
            upf_teid=int(cfg.get("upf_teid", 0)),
            pdu_session_id=int(cfg.get("pdu_session_id", 1)),
            bearer_id=int(cfg.get("bearer_id", 5)),
            sip_call_id=str(cfg.get("sip_call_id") or cfg.get("call_id") or f"{uuid.uuid4().hex[:12]}@trafficgen"),
            rtp_ssrc=int(cfg.get("rtp_ssrc") or _ssrc()),
            rtp_local_port=int(cfg.get("rtp_local_port") or (20000 + index * 2)),
            codec=str(cfg.get("codec", "")),
            metadata={"protocol": protocol} if protocol else {},
        )

    @property
    def call_id(self) -> str:
        return self.sip_call_id

    @property
    def teid(self) -> int:
        return self.local_teid_c

    def mark(self, name: str) -> None:
        if not self.start_monotonic:
            self.start_monotonic = time.monotonic()
        self.timestamps[name] = time.monotonic()
        self.updated_at = _now_iso()

    def update(self, **fields: Any) -> None:
        for key, value in fields.items():
            if key == "metadata" and isinstance(value, dict):
                self.metadata.update(value)
            elif key in ("dns_cache", "tls_sessions", "tcp_connections") and isinstance(value, dict):
                getattr(self, key).update(value)
            elif key.startswith("metadata_"):
                self.metadata[key[len("metadata_"):]] = value
            elif hasattr(self, key):
                setattr(self, key, value)
            else:
                self.metadata[key] = value
        self.updated_at = _now_iso()

    def set_state(self, state: str) -> None:
        self.state = state
        self.updated_at = _now_iso()

    def set_layer(self, layer: str, **values: Any) -> None:
        current = self.layers.setdefault(layer, {})
        current.update(values)
        self.updated_at = _now_iso()

    def set_kpi(self, name: str, value: Any) -> None:
        self.kpis[name] = value
        self.updated_at = _now_iso()

    def close(self, state: str = "CLOSED") -> None:
        self.state = state
        self.closed_at = _now_iso()
        self.updated_at = self.closed_at

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Backward-compatible aliases expected by older code/UI.
        data["call_id"] = self.sip_call_id
        data["teid"] = self.local_teid_c
        return data
