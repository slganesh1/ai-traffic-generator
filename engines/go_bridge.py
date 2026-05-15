import subprocess
import os
from orchestrator.logger import log

GTP_DIR = os.path.join(os.path.dirname(__file__), "go_engine", "gtp")
SIP_DIR = os.path.join(os.path.dirname(__file__), "go_engine", "sip")

def run_go_engine(data: dict, session_mgr):
    protocol = data.get("protocol", "").upper()
    target = data.get("target", "127.0.0.1")
    ue_count = data.get("ue_count", 1)

    if protocol == "GTP":
        log("INFO", "Go/GTP", f"Creating {ue_count} GTP session(s) → {target}")
        for i in range(ue_count):
            imsi = f"00101000000{i:04d}"
            session = session_mgr.create_session(f"ue_{i}")
            teid = hex(session["teid"])
            log("DEBUG", "Go/GTP", f"UE {i}: IMSI={imsi} TEID={teid}")
            result = subprocess.run(
                ["go", "run", "main.go", target, imsi, str(session["teid"])],
                capture_output=True, text=True, cwd=GTP_DIR
            )
            if result.returncode != 0:
                log("ERROR", "Go/GTP", result.stderr)
                raise RuntimeError(f"GTP engine failed: {result.stderr}")
            log("INFO", "Go/GTP", result.stdout.strip())
            session_mgr.update_state(f"ue_{i}", "GTP_ACTIVE")

    elif protocol == "SIP":
        log("INFO", "Go/SIP", f"Starting SIP flow → {target}")
        flow = data.get("flow", [{"step": "REGISTER"}, {"step": "INVITE"}])
        steps = ",".join(s["step"] for s in flow)
        result = subprocess.run(
            ["go", "run", "main.go", target, steps],
            capture_output=True, text=True, cwd=SIP_DIR
        )
        if result.returncode != 0:
            log("ERROR", "Go/SIP", result.stderr)
            raise RuntimeError(f"SIP engine failed: {result.stderr}")
        log("INFO", "Go/SIP", result.stdout.strip())
    else:
        log("ERROR", "Go", f"Unsupported protocol: {protocol}")
        raise ValueError(f"Go engine does not support protocol: {protocol}")
