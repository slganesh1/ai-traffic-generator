import time as _time
from orchestrator.logger import log
from orchestrator.metrics import increment_scenarios, increment_errors

# Execution mode → engine mapping
# "threaded"    → BoundedWorkerPool (default, all protocols)
# "async"       → asyncio gather + to_thread (low-overhead high-concurrency)
# "distributed" → multiprocessing workers (true parallelism, bypass GIL)
_STATEFUL_PROTOS = frozenset({"GTP", "SIP", "5G", "VOLTE", "HTTP", "HTTPS",
                              "GTPSESSION", "SCENARIO",
                              "DIAMETER", "S6A", "GX", "PFCP", "N4",
                              "NGAP", "N2", "RADIUS", "LDAP", "SMPP", "MQTT",
                              "TCPSTACK",
                              "HTTP2", "H2", "HTTP3", "H3", "QUIC",
                              "WEBSOCKET", "WS", "GRPC",
                              "HLS", "DASH", "MEDIA",
                              "TLS", "SSL",
                              "DNS",
                              "LEARNED",
                              "VALIDATE",
                              "FLOW",
                              "POPULATION", "SIMULATE",
                              "ANALYZE",
                              "SCENARIO_PLAN"})


def route(data: dict, session_mgr):
    mode     = data.get("mode", "scenario")
    protocol = data.get("protocol", "UDP").upper()
    name     = data.get("name", protocol)
    ue_count = int(data.get("ue_count", 1))
    exec_mode = data.get("exec_mode", "threaded").lower()
    # Strip accidental whitespace from target IP (common copy-paste issue)
    if "target" in data:
        data = {**data, "target": str(data["target"]).strip()}   # threaded|async|distributed

    log("INFO", "Router",
        f"mode={mode}  protocol={protocol}  ue_count={ue_count}"
        f"  exec={exec_mode}"
        + (f"  stateful" if data.get("stateful") else ""))
    increment_scenarios()

    # Persist run to SQLite
    _run_id   = None
    _t_start  = _time.time()
    try:
        from db.database import start_run
        _run_id = start_run(
            name     = data.get("name", f"{protocol} run"),
            protocol = protocol,
            target   = data.get("target", "?"),
            mode     = mode,
            config   = {k: v for k, v in data.items()
                        if k not in ("pcap",) and isinstance(v, (str, int, float, bool))},
        )
    except Exception:
        pass

    # Create sessions upfront (visible in Sessions tab)
    session_ids = []
    session_contexts = []
    if mode != "attack":
        for i in range(ue_count):
            ue_id = f"{name}_ue{i}"
            ctx = session_mgr.create_session(
                ue_id,
                index=i,
                protocol=protocol,
                target_ip=data.get("target", "127.0.0.1"),
                config=data,
            )
            session_ids.append(ue_id)
            session_contexts.append(ctx)

    # Private runtime-only handles for engines that can use canonical context.
    # They are not persisted because router DB config persistence only stores
    # primitive values.
    runtime_data = {
        **data,
        "_session_contexts": session_contexts,
        "_session_manager": session_mgr,
    }

    try:
        if mode == "attack":
            from engines.attack_engine import run_attack
            run_attack(data)

        # ── Integrated engine (NAS→GTP→SIP→RTP, data flows between layers) ─
        elif exec_mode == "integrated" or (
                exec_mode == "threaded" and protocol == "VOLTE" and
                data.get("integrated")):
            from engines.integrated_ue import run_integrated
            run_integrated({**runtime_data,
                            "ue_count": ue_count,
                            "rtp_packets": int(data.get("count", 100))})

        # ── Scale engine (native async, shared socket, coroutine-per-UE) ────
        elif exec_mode == "scale":
            from engines.scale_engine import run_scale
            run_scale({**runtime_data,
                       "protocol": protocol.lower(),
                       "ue_count": ue_count,
                       "concurrency": int(data.get("concurrency", min(ue_count, 500)))})

        # ── Go native engine ──────────────────────────────────────────────────
        elif exec_mode == "go":
            from engines.go_engine.runner import run_go_gtp, run_go_sip, go_available
            if not go_available():
                log("WARNING", "Router", "Go engine not available — falling back to socket")
                from engines.socket_engine import run_socket
                run_socket(data)
            elif protocol in ("GTP",):
                run_go_gtp(
                    target = data.get("target", "127.0.0.1"),
                    imsi   = data.get("imsi", "001010000000001"),
                    count  = ue_count,
                )
            elif protocol in ("SIP", "VOLTE"):
                run_go_sip(
                    target = data.get("target", "127.0.0.1"),
                    steps  = data.get("sip_steps", "REGISTER,INVITE,ACK,BYE"),
                    count  = ue_count,
                )
            else:
                from engines.socket_engine import run_socket
                run_socket(data)

        # ── HTTP full session ─────────────────────────────────────────────────
        elif protocol == "HTTP":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "http"})

        # ── GTP full session (GTPv2-C control + GTP-U user plane) ────────────
        elif protocol == "GTPSESSION":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "gtpsession"})

        # ── Diameter S6a / Gx ─────────────────────────────────────────────────
        elif protocol in ("DIAMETER", "S6A", "GX"):
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": protocol.lower()})

        # ── PFCP N4 (SMF ↔ UPF) ───────────────────────────────────────────────
        elif protocol in ("PFCP", "N4"):
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "pfcp"})

        # ── NGAP N2 (gNB ↔ AMF) ───────────────────────────────────────────────
        elif protocol in ("NGAP", "N2"):
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "ngap"})

        # ── RADIUS AAA ────────────────────────────────────────────────────────
        elif protocol == "RADIUS":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "radius"})

        # ── LDAP directory ────────────────────────────────────────────────────
        elif protocol == "LDAP":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "ldap"})

        # ── SMPP SMS gateway ──────────────────────────────────────────────────
        elif protocol == "SMPP":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "smpp"})

        # ── MQTT IoT messaging ────────────────────────────────────────────────
        elif protocol == "MQTT":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "mqtt"})

        # ── TCP Stack Emulation ───────────────────────────────────────────────
        elif protocol == "TCPSTACK":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "tcpstack"})

        # ── Distributed execution (any stateful protocol) ──────────────────────
        elif exec_mode == "distributed" and protocol in _STATEFUL_PROTOS:
            from engines.distributed_engine import run_distributed
            proto_key = {"GTP": "gtpv2", "SIP": "sip", "5G": "nas5g",
                         "VOLTE": "sip", "S6A": "s6a", "GX": "gx",
                         "N4": "pfcp", "N2": "ngap",
                         "HTTPS": "http", "DNS": "dns"}.get(protocol, protocol.lower())
            run_distributed({**data,
                             "_session_contexts": session_contexts,
                             "protocol": proto_key})

        # ── Async execution (any stateful protocol or UDP blast) ───────────────
        elif exec_mode == "async" and protocol in _STATEFUL_PROTOS:
            from engines.async_engine import run_async
            proto_key = {"GTP": "gtpv2", "SIP": "sip", "5G": "nas5g",
                         "VOLTE": "sip", "HTTP": "http", "HTTPS": "http",
                         "S6A": "s6a", "GX": "gx",
                         "N4": "pfcp", "N2": "ngap",
                         "DNS": "dns"}.get(
                             protocol, protocol.lower())
            run_async({**runtime_data, "protocol": proto_key})

        elif exec_mode == "async":
            # UDP/TCP blast via asyncio
            from engines.async_engine import run_async
            run_async(runtime_data)

        # ── Stateful threaded (default) ────────────────────────────────────────
        elif protocol == "VOLTE":
            from engines.volte_engine import run_volte
            run_volte(runtime_data, session_mgr)

        elif protocol == "5G" and data.get("stateful"):
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "nas5g"})

        elif protocol == "5G":
            from engines.ueransim_engine.runner import run_ueransim
            run_ueransim(runtime_data)

        # ── SIP full dialog (always stateful: REGISTER→INVITE→100/180/200→BYE) ──
        elif protocol == "SIP":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "sip"})

        # ── GTP full session (GTPv2-C: CSR→MBR→DSR) ───────────────────────────
        elif protocol == "GTP":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "gtpv2"})

        # ── DNS resolver session (A/AAAA/MX/TXT/SRV + NXDOMAIN simulation) ────
        elif protocol == "DNS":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "dns"})

        # ── HTTPS (HTTP/1.1 + TLS) ─────────────────────────────────────────────
        elif protocol == "HTTPS":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "http",
                          "tls": True,
                          "port": int(data.get("port", 443))})

        # ── Modern HTTP protocols ──────────────────────────────────────────────
        elif protocol in ("HTTP2", "H2", "HTTP3", "H3", "QUIC",
                          "WEBSOCKET", "WS", "GRPC"):
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": protocol.lower()})

        # ── TLS handshake simulation / JA3 fingerprint mimicry ────────────────
        elif protocol in ("TLS", "SSL"):
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": protocol.lower()})

        # ── AI-Driven Behavior Learning session generation ─────────────────────
        elif protocol == "LEARNED":
            from engines.stateful_engine import run_stateful
            run_stateful({**runtime_data, "protocol": "learned"})

        # ── User Behavior Scenario (cross-protocol chained session) ───────────
        elif protocol == "SCENARIO":
            from engines.user_behavior import run_user_scenario
            run_user_scenario(
                scenario    = data.get("scenario", "web_browse"),
                target_ip   = data.get("target", "127.0.0.1"),
                ue_count    = ue_count,
                config      = {k: v for k, v in data.items()
                               if k not in ("protocol", "target", "ue_count",
                                            "mode", "exec_mode", "scenario")},
                max_workers = int(data.get("max_workers", min(ue_count, 50))),
                seed        = data.get("seed"),
            )

        # ── AI Flow Planner ────────────────────────────────────────────────────
        elif protocol == "FLOW":
            from engines.ml.ai import generate as ai_generate
            query      = data.get("query", data.get("name", "web browse"))
            model_path = data.get("model_path", None)
            dry_run    = bool(data.get("dry_run", False))
            overrides  = {k: v for k, v in data.items()
                          if k not in ("protocol", "query", "target",
                                       "model_path", "dry_run", "name",
                                       "ue_count", "exec_mode", "mode")}
            result = ai_generate(
                query,
                target_ip  = data.get("target", "127.0.0.1"),
                model_path = model_path,
                dry_run    = dry_run,
                verbose    = True,
                session_contexts = session_contexts,
                session_manager  = session_mgr,
                **overrides,
            )
            if not result.get("overall_pass") and not dry_run:
                raise RuntimeError(
                    "Flow '%s' failed: %d/%d steps passed" % (
                        query,
                        sum(1 for s in result.get("steps", []) if s.get("ok")),
                        len(result.get("steps", [])),
                    )
                )

        # ── Population Simulator (Spirent/Ixia-style subscriber mix) ─────────
        elif protocol in ("POPULATION", "SIMULATE"):
            from engines.traffic_mix import ScenarioConfig, get_preset
            from engines.population_simulator import simulate

            preset_name = data.get("preset")
            if preset_name:
                cfg = get_preset(preset_name)
                # Allow per-run overrides on top of preset
                if "ue_count" in data:
                    cfg.ue_count = int(data["ue_count"])
                if "duration_s" in data:
                    cfg.duration_s = float(data["duration_s"])
                cfg.target_ip = data.get("target", cfg.target_ip)
            else:
                cfg = ScenarioConfig.from_dict({
                    "name":        data.get("name", "router_run"),
                    "network":     data.get("network", "5g_sa"),
                    "ue_count":    ue_count,
                    "duration_s":  float(data.get("duration_s", 300)),
                    "target_ip":   data.get("target", "127.0.0.1"),
                    "traffic_mix": data.get("traffic_mix", []),
                    "impairments": data.get("impairments", {}),
                    "subscriber_mix": data.get("subscriber_mix", {}),
                    "mobility":    data.get("mobility", "urban_macro"),
                    "seed":        data.get("seed"),
                })

            dry_run = bool(data.get("dry_run", False))
            max_workers = int(data.get("max_workers", min(ue_count, 200)))
            result = simulate(cfg, max_workers=max_workers, dry_run=dry_run)
            log("INFO", "Router", result.summary())

        # ── PCAP deep analysis (burst/IAT/RTP-jitter/TLS fingerprints) ────────
        elif protocol == "ANALYZE":
            from engines.ml.pcap_analyzer import analyze_pcap

            pcap_path = data.get("pcap") or data.get("pcap_path", "")
            if not pcap_path:
                raise ValueError("ANALYZE requires 'pcap' key with path to PCAP file")
            profile = analyze_pcap(
                pcap_path,
                flow_timeout_ms = int(data.get("flow_timeout_ms", 60_000)),
                use_scapy       = bool(data.get("use_scapy", False)),
                verbose         = True,
            )
            log("INFO", "Router", profile.summary())

        # ── AI Scenario Planner (NL → ScenarioConfig + optional validation) ───
        elif protocol == "SCENARIO_PLAN":
            from ai_engine.scenario_planner import ScenarioPlanner

            description = data.get("description") or data.get("query", "")
            if not description:
                raise ValueError("SCENARIO_PLAN requires 'description' key")
            provider = data.get("provider", "claude")
            validate = bool(data.get("validate", False))

            planner = ScenarioPlanner(provider=provider)
            if validate:
                cfg, logs = planner.plan_and_validate(
                    description,
                    max_iterations = int(data.get("max_iterations", 3)),
                )
                log("INFO", "Router",
                    "ScenarioPlanner: %d iteration(s), %d issues remaining" % (
                        len(logs),
                        len(logs[-1].get("issues", [])) if logs else 0))
            else:
                cfg = planner.plan(description)

            log("INFO", "Router", "Generated scenario:\n" + cfg.to_json())

        # ── PCAP Validation Pipeline ───────────────────────────────────────────
        elif protocol == "VALIDATE":
            from engines.validation.pipeline import ValidationPipeline
            inner_proto  = data.get("validate_protocol", "http")
            output_dir   = data.get("output_dir", "validation_runs")
            report_path  = data.get("report_path", "")
            inner_config = {k: v for k, v in data.items()
                            if k not in ("protocol", "validate_protocol",
                                         "output_dir", "report_path")}
            inner_config["protocol"] = inner_proto
            pipeline = ValidationPipeline(
                output_dir   = output_dir,
                run_suricata = data.get("run_suricata", True),
                run_tshark   = data.get("run_tshark", True),
            )
            report = pipeline.run(inner_config)
            print(report.ascii_table())
            if report_path:
                report.save_json(report_path)

        # ── Adaptive bitrate streaming ─────────────────────────────────────────
        elif protocol in ("HLS", "DASH"):
            from engines.media_engine import run_media
            run_media({**runtime_data, "media_type": protocol.lower()})

        # ── Media / RTP (all codecs including Opus, H.264) ─────────────────────
        elif protocol in ("RTP", "MEDIA"):
            from engines.media_engine import run_media
            run_media({**runtime_data,
                       "media_type": "rtp",
                       "target":     data.get("target", "127.0.0.1"),
                       "port":       int(data.get("port", 5004)),
                       "codec":      data.get("codec", "opus"),
                       "packets":    int(data.get("count", 200)),
                       "condition":  data.get("condition", "good"),
                       })

        # ── Fire-and-forget (socket engine) ───────────────────────────────────
        elif protocol in ("UDP", "TCP", "ICMP"):
            from engines.socket_engine import run_socket
            run_socket(data)

        elif protocol == "REPLAY":
            from engines.replay_engine import run_replay
            run_replay(data)

        else:
            from engines.socket_engine import run_socket
            run_socket(data)

    except Exception as e:
        increment_errors()
        log("ERROR", "Router", str(e))
        for sid in session_ids:
            session_mgr.update_state(sid, "ERROR")
        # Persist failure to DB
        try:
            from db.database import end_run
            from orchestrator.metrics import get_metrics
            if _run_id:
                m = get_metrics()
                end_run(_run_id, m["packets_sent"], m["scenarios_run"],
                        m["errors"] + 1, m["peak_pps"],
                        _time.time() - _t_start, status="failed")
        except Exception:
            pass
        # Record failed run in report store
        try:
            from orchestrator.report import record_run
            record_run(protocol, data.get("target", "?"), ue_count,
                       [{"ok": False, "ue": sid} for sid in session_ids],
                       exec_mode)
        except Exception:
            pass
        raise
    else:
        for sid in session_ids:
            session_mgr.update_state(sid, "ACTIVE")
            session_mgr.close_session(sid)
        # Persist success to DB
        try:
            from db.database import end_run
            from orchestrator.metrics import get_metrics
            if _run_id:
                m = get_metrics()
                end_run(_run_id, m["packets_sent"], m["scenarios_run"],
                        m["errors"], m["peak_pps"],
                        _time.time() - _t_start, status="passed")
        except Exception:
            pass
        # Record successful run in report store (non-stateful only;
        # stateful_engine records its own runs with full KPIs)
        if protocol not in _STATEFUL_PROTOS:
            try:
                from orchestrator.metrics import get_metrics
                from orchestrator.report import record_run
                m = get_metrics()
                results = [{"ok": True, "ue": sid,
                            "packets_sent": m.get("packets_sent", 0)}
                           for sid in session_ids]
                record_run(protocol, data.get("target", "?"), ue_count,
                           results, exec_mode)
            except Exception:
                pass
