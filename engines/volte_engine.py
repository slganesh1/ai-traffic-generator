"""
VoLTE Engine — tightly integrated NAS → GTP → SIP → RTP call flow

Previously: 4 independent sequential steps with no data passing between them.
Now: UEContext carries state across all layers — each phase uses the previous
phase's output (PDN IP in SDP, negotiated RTP port, SGW TEID, etc.)

See engines/integrated_ue.py for the full architecture.
"""

from orchestrator.logger import log
from engines.integrated_ue import run_integrated


def run_volte(data: dict, session_mgr):
    ue_count = int(data.get("ue_count", 1))
    target   = data.get("target", "127.0.0.1")

    log("INFO", "VoLTE",
        f"Starting integrated VoLTE — {ue_count} UE(s) → {target}"
        f"  (NAS → GTP-C → SIP/IMS → RTP)")

    # Create session manager entries upfront
    for i in range(ue_count):
        session_mgr.create_session(f"volte_ue_{i:04d}")

    result = run_integrated({
        **data,
        "ue_count":    ue_count,
        "rtp_packets": int(data.get("count", 100)),
        "max_workers": min(ue_count, int(data.get("max_workers", 50))),
    })

    # Update session states
    for i in range(ue_count):
        session_mgr.update_state(f"volte_ue_{i:04d}", "ACTIVE")
        session_mgr.close_session(f"volte_ue_{i:04d}")

    log("INFO", "VoLTE",
        f"VoLTE complete — ok={result['ok']}  err={result['err']}"
        f"  elapsed={result['elapsed_s']}s")
