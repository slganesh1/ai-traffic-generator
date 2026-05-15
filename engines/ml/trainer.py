"""
Behavior Model Trainer

Orchestrates the full pipeline:
  1. Ingest PCAP files and/or KPI log directories
  2. Extract SessionObservations
  3. Fit a BehaviorModel
  4. Save the model to disk

Usage
-----
    # CLI
    python -m engines.ml.trainer \\
        --pcap data/*.pcap \\
        --kpi-dir logs/ \\
        --output model.json \\
        --components 4

    # API
    from engines.ml.trainer import train_from_pcap, train_from_kpi_logs, train_combined

    model = train_combined(
        pcap_paths = ["trace1.pcap", "trace2.pcap"],
        kpi_log_dir = "logs/",
        output_path = "model.json",
    )
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import List, Optional

from orchestrator.logger import log


def _banner(msg: str) -> None:
    log("INFO", "Trainer", msg)
    print(f"[Trainer] {msg}")


# ── Public training functions ─────────────────────────────────────────────────

def train_from_pcap(
    pcap_paths:     List[str],
    output_path:    str           = "model.json",
    n_components:   int           = 4,
    flow_timeout_ms:float         = 60_000.0,
    use_scapy:      bool          = False,
    verbose:        bool          = True,
) -> "BehaviorModel":
    """
    Train a BehaviorModel from one or more PCAP files.

    Parameters
    ----------
    pcap_paths      : list of .pcap / .pcapng file paths
    output_path     : where to save the trained model (JSON)
    n_components    : GMM components for packet size distribution
    flow_timeout_ms : idle gap to split flows (ms)
    use_scapy       : use scapy for dissection (richer but slower)
    verbose         : print progress

    Returns
    -------
    Trained BehaviorModel
    """
    from engines.ml.pcap_parser      import parse_pcap_to_flows
    from engines.ml.feature_extractor import observations_from_flows, SessionDataset
    from engines.ml.behavior_model    import BehaviorModel

    dataset = SessionDataset()
    t0_total = time.monotonic()

    for path in pcap_paths:
        if not os.path.isfile(path):
            _banner(f"SKIP (not found): {path}")
            continue
        _banner(f"Parsing PCAP: {path}")
        t0 = time.monotonic()
        try:
            flows = parse_pcap_to_flows(path,
                                        use_scapy=use_scapy,
                                        timeout_ms=flow_timeout_ms)
        except Exception as exc:
            _banner(f"  ERROR parsing {path}: {exc}")
            continue
        sub = observations_from_flows(flows)
        for obs in sub.all():
            dataset.add(obs)
        elapsed = time.monotonic() - t0
        _banner(f"  {len(flows)} flows → {sub.count()} observations ({elapsed:.1f}s)")

    if dataset.count() == 0:
        _banner("WARNING: No observations extracted from PCAP files.")
        _banner("  Check that the files are valid PCAP/PCAPng with TCP/UDP traffic.")

    if verbose:
        print(dataset.summary())

    model = BehaviorModel()
    _banner("Fitting BehaviorModel...")
    model.fit(dataset, n_gmm_components=n_components, verbose=verbose)

    model.save(output_path)
    elapsed = time.monotonic() - t0_total
    _banner(f"Model saved to {output_path}  ({elapsed:.1f}s total)")
    return model


def train_from_kpi_logs(
    kpi_log_dir:  str,
    output_path:  str = "model.json",
    n_components: int = 4,
    verbose:      bool = True,
) -> "BehaviorModel":
    """
    Train a BehaviorModel from KPI log files in a directory.

    Each file must be JSON-lines where each line is a session result dict
    (the format naturally produced by stateful_engine state machines).

    Parameters
    ----------
    kpi_log_dir  : directory containing .jsonl / .log / .json files
    output_path  : where to save the trained model
    n_components : GMM components for packet size distribution
    verbose      : print progress
    """
    from engines.ml.feature_extractor import observations_from_kpi_dir, SessionDataset
    from engines.ml.behavior_model    import BehaviorModel

    if not os.path.isdir(kpi_log_dir):
        raise FileNotFoundError(f"KPI log directory not found: {kpi_log_dir}")

    t0_total = time.monotonic()
    _banner(f"Loading KPI logs from: {kpi_log_dir}")
    dataset = observations_from_kpi_dir(kpi_log_dir)

    if dataset.count() == 0:
        _banner("WARNING: No KPI observations found. "
                "Ensure logs are in JSON-lines format with session KPI keys.")

    if verbose:
        print(dataset.summary())

    model = BehaviorModel()
    _banner("Fitting BehaviorModel...")
    model.fit(dataset, n_gmm_components=n_components, verbose=verbose)

    model.save(output_path)
    elapsed = time.monotonic() - t0_total
    _banner(f"Model saved to {output_path}  ({elapsed:.1f}s total)")
    return model


def train_combined(
    pcap_paths:     List[str]    = None,
    kpi_log_dir:    str          = "",
    output_path:    str          = "model.json",
    n_components:   int          = 4,
    flow_timeout_ms:float        = 60_000.0,
    use_scapy:      bool         = False,
    verbose:        bool         = True,
) -> "BehaviorModel":
    """
    Train from both PCAP files and KPI logs, merging all observations.

    PCAP captures the wire-level distribution (packet sizes, IATs).
    KPI logs capture session-level semantics (call duration, MOS, status codes).
    Combined training gives richer models.

    Returns the trained BehaviorModel.
    """
    from engines.ml.pcap_parser       import parse_pcap_to_flows
    from engines.ml.feature_extractor import (
        observations_from_flows, observations_from_kpi_dir,
        merge_datasets, SessionDataset,
    )
    from engines.ml.behavior_model    import BehaviorModel

    datasets_to_merge = []

    # ── PCAP ──────────────────────────────────────────────────────────────────
    if pcap_paths:
        pcap_ds = SessionDataset()
        for path in pcap_paths:
            if not os.path.isfile(path):
                _banner(f"SKIP (not found): {path}")
                continue
            _banner(f"Parsing PCAP: {path}")
            try:
                flows = parse_pcap_to_flows(path, use_scapy=use_scapy,
                                            timeout_ms=flow_timeout_ms)
            except Exception as exc:
                _banner(f"  ERROR: {exc}")
                continue
            sub = observations_from_flows(flows)
            for obs in sub.all():
                pcap_ds.add(obs)
            _banner(f"  {len(flows)} flows → {sub.count()} observations")
        datasets_to_merge.append(pcap_ds)

    # ── KPI logs ──────────────────────────────────────────────────────────────
    if kpi_log_dir and os.path.isdir(kpi_log_dir):
        _banner(f"Loading KPI logs: {kpi_log_dir}")
        kpi_ds = observations_from_kpi_dir(kpi_log_dir)
        _banner(f"  {kpi_ds.count()} KPI observations loaded")
        datasets_to_merge.append(kpi_ds)

    if not datasets_to_merge:
        raise ValueError("No valid data sources provided. "
                         "Specify pcap_paths and/or kpi_log_dir.")

    dataset = merge_datasets(*datasets_to_merge)

    if verbose:
        print(dataset.summary())

    model = BehaviorModel()
    _banner("Fitting BehaviorModel...")
    model.fit(dataset, n_gmm_components=n_components, verbose=verbose)

    model.save(output_path)
    _banner(f"Model saved: {output_path}")
    if verbose:
        print(model.summary())
    return model


def load_model(path: str) -> "BehaviorModel":
    """Load a previously trained BehaviorModel from disk."""
    from engines.ml.behavior_model import BehaviorModel
    return BehaviorModel.load(path)


# ── Synthetic dataset generator (for testing without real data) ───────────────

def build_synthetic_dataset(seed: int = 42) -> "SessionDataset":
    """
    Build a synthetic SessionDataset for unit-testing the full pipeline.

    Creates statistically realistic observations for:
      voip_rtp, web_browse, video_stream, voip_sip, iot_sensor
    """
    from engines.ml.feature_extractor import SessionObservation, SessionDataset
    import random as _rnd
    _rnd.seed(seed)

    ds = SessionDataset()

    # VoIP RTP — 20 ms packetization, G.711 ~160 B or AMR ~30-40 B
    for _ in range(200):
        n = _rnd.randint(150, 3000)         # packet count
        sizes = [_rnd.choice([40, 160, 172, 214]) + _rnd.randint(-4, 4)
                 for _ in range(n)]
        iats  = [20.0 + _rnd.gauss(0, 2.5) for _ in range(n - 1)]
        obs = SessionObservation(
            session_type  = "voip_rtp",
            packet_sizes  = sizes,
            iats_ms       = iats,
            payload_sizes = [max(0, s - 12) for s in sizes],
            duration_ms   = sum(iats) + 20,
            packet_count  = n,
            byte_count    = sum(sizes),
            protocol      = "UDP",
            src_port      = 5004,
            dst_port      = 5004,
            kpi           = {
                "mos":       round(_rnd.uniform(3.5, 4.4), 2),
                "r_factor":  round(_rnd.uniform(75, 93), 1),
                "jitter_ms": round(abs(_rnd.gauss(8, 4)), 1),
                "loss_pct":  round(abs(_rnd.gauss(0.5, 0.4)), 2),
            },
            state_sequence = ["INVITE", "100", "180", "200_OK",
                              "ACK", "RTP_START", "BYE", "200_BYE"],
            source         = "synthetic",
        )
        ds.add(obs)

    # Web browse — bimodal: small HTML + large JS/images
    for _ in range(300):
        n   = _rnd.randint(20, 200)
        # Multi-modal packet sizes: ACK(64-100), TLS record(500-1450), image(800-1500)
        sizes = []
        for _ in range(n):
            r = _rnd.random()
            if r < 0.25:
                sizes.append(_rnd.randint(64, 120))
            elif r < 0.60:
                sizes.append(_rnd.randint(500, 1400))
            else:
                sizes.append(_rnd.randint(900, 1514))
        iats  = [max(0.1, _rnd.expovariate(1 / 15.0)) for _ in range(n - 1)]
        dur   = _rnd.uniform(500, 8000)
        obs = SessionObservation(
            session_type  = "web_browse",
            packet_sizes  = sizes,
            iats_ms       = iats,
            duration_ms   = dur,
            packet_count  = n,
            byte_count    = sum(sizes),
            protocol      = "TCP",
            src_port      = _rnd.randint(49152, 65535),
            dst_port      = 443,
            kpi           = {
                "ttfb_ms":    round(_rnd.uniform(40, 400), 1),
                "http_status": 200,
                "total_ms":   round(dur, 1),
            },
            state_sequence = ["GET", "200"],
            source         = "synthetic",
        )
        ds.add(obs)

    # Video stream — large frames every 33ms (30fps), burst-y
    for _ in range(150):
        n   = _rnd.randint(500, 3000)
        sizes = []
        for _ in range(n):
            r = _rnd.random()
            if r < 0.05:   # IDR frame — large burst
                sizes.append(_rnd.randint(10000, 60000))
            elif r < 0.30:  # P-frame
                sizes.append(_rnd.randint(800, 4000))
            else:            # Small packets / ACKs
                sizes.append(_rnd.randint(64, 1400))
        iats  = [max(0.1, 33.3 + _rnd.gauss(0, 5)) for _ in range(n - 1)]
        obs = SessionObservation(
            session_type  = "video_stream",
            packet_sizes  = sizes,
            iats_ms       = iats,
            duration_ms   = sum(iats) + 33,
            packet_count  = n,
            byte_count    = sum(sizes),
            protocol      = "UDP",
            src_port      = _rnd.choice([5004, 5006]),
            dst_port      = _rnd.choice([5004, 5006]),
            kpi           = {
                "segments_downloaded": _rnd.randint(10, 60),
                "rebuffer_count":      _rnd.randint(0, 3),
                "avg_bitrate_kbps":    round(_rnd.uniform(500, 8000), 0),
            },
            state_sequence = ["MANIFEST", "SEGMENT", "SEGMENT", "SEGMENT",
                              "ADAPT", "SEGMENT"],
            source         = "synthetic",
        )
        ds.add(obs)

    # IoT sensor — tiny periodic UDP
    for _ in range(100):
        n    = _rnd.randint(50, 500)
        sizes = [_rnd.randint(64, 256) for _ in range(n)]
        iats  = [1000.0 + _rnd.gauss(0, 20) for _ in range(n - 1)]
        obs = SessionObservation(
            session_type  = "iot_sensor",
            packet_sizes  = sizes,
            iats_ms       = iats,
            duration_ms   = sum(iats),
            packet_count  = n,
            byte_count    = sum(sizes),
            protocol      = "UDP",
            src_port      = 1883,
            dst_port      = 1883,
            kpi           = {
                "publishes_sent": n,
                "total_ms":       sum(iats),
            },
            state_sequence = ["CONNECT", "CONNACK", "PUBLISH", "PUBACK",
                              "PINGREQ", "PINGRESP", "DISCONNECT"],
            source         = "synthetic",
        )
        ds.add(obs)

    return ds


# ── CLI entry point ───────────────────────────────────────────────────────────

def _main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "AI Traffic Generator — Behavior Learning Model\n\n"
            "Train on PCAP / KPI logs, then generate realistic session configs.\n\n"
            "Examples:\n"
            "  Train from PCAP:   python -m engines.ml.trainer --pcap trace.pcap --output model.json\n"
            "  Train from logs:   python -m engines.ml.trainer --kpi-dir logs/ --output model.json\n"
            "  Quick synthetic:   python -m engines.ml.trainer --synthetic\n"
            "  Inspect model:     python -m engines.ml.trainer --describe model.json\n"
            '  Generate session:  python -m engines.ml.trainer --generate "VoIP call" --model model.json\n'
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # Training args
    parser.add_argument("--pcap",       nargs="*", default=[],
                        help="PCAP or PCAPng file paths")
    parser.add_argument("--kpi-dir",    default="",
                        help="Directory containing JSON-lines KPI log files")
    parser.add_argument("--output",     default="model.json",
                        help="Output model JSON path (default: model.json)")
    parser.add_argument("--components", type=int, default=4,
                        help="GMM components for packet size model (default: 4)")
    parser.add_argument("--synthetic",  action="store_true",
                        help="Train on built-in synthetic data (for testing)")
    parser.add_argument("--scapy",      action="store_true",
                        help="Use scapy for PCAP dissection")
    # Inspection / generation args
    parser.add_argument("--describe",   metavar="MODEL",
                        help="Print learned profiles from a saved model JSON")
    parser.add_argument("--generate",   metavar="QUERY",
                        help='Generate a session config, e.g. "VoIP call"')
    parser.add_argument("--model",      default="model.json",
                        help="Model path for --generate / --describe (default: model.json)")
    parser.add_argument("--target-ip",  default="127.0.0.1",
                        help="Target IP for --generate (default: 127.0.0.1)")
    parser.add_argument("--count",      type=int, default=1,
                        help="Number of sessions to generate (default: 1)")
    args = parser.parse_args()

    # ── Describe (inspect saved model) ────────────────────────────────────────
    if args.describe:
        model_path = args.describe
        _banner("Loading model: %s" % model_path)
        from engines.ml.behavior_model import BehaviorModel
        model = BehaviorModel.load(model_path)
        print(model.summary())
        print()
        from engines.ml.session_generator import SessionGenerator
        gen = SessionGenerator(model)
        print(gen.describe_all())
        return

    # ── Generate (produce session config from query) ───────────────────────────
    if args.generate:
        import json as _json
        _banner("Loading model: %s" % args.model)
        from engines.ml.session_generator import SessionGenerator
        gen = SessionGenerator(args.model)
        for i in range(args.count):
            cfg = gen.generate(args.generate, target_ip=args.target_ip)
            print("\n--- Session %d ---" % (i + 1))
            # Pretty-print without internal metadata keys
            public = {k: v for k, v in cfg.items() if not k.startswith("_model_")}
            print(_json.dumps(public, indent=2))
        return

    # ── Synthetic training ─────────────────────────────────────────────────────
    if args.synthetic:
        _banner("Building synthetic training dataset...")
        from engines.ml.feature_extractor import SessionDataset
        from engines.ml.behavior_model import BehaviorModel
        ds = build_synthetic_dataset()
        print(ds.summary())
        model = BehaviorModel()
        model.fit(ds, n_gmm_components=args.components, verbose=True)
        model.save(args.output)
        print()
        print(model.summary())
        _banner("Synthetic model saved: %s" % args.output)
        return

    if not args.pcap and not args.kpi_dir:
        parser.print_help()
        sys.exit(1)

    train_combined(
        pcap_paths     = args.pcap or [],
        kpi_log_dir    = args.kpi_dir,
        output_path    = args.output,
        n_components   = args.components,
        use_scapy      = args.scapy,
        verbose        = True,
    )


if __name__ == "__main__":
    _main()
