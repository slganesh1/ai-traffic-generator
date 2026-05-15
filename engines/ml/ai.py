"""
AI Traffic Generation API
=========================

Single entry-point for AI-driven packet generation.  The model decides
WHAT steps to run AND tunes the per-step parameters to match real traffic
distributions learned from PCAP datasets.

Usage
-----
    from engines.ml.ai import generate

    # Plan + execute
    result = generate("simulate WhatsApp call", target_ip="10.0.0.1")

    # Plan only (no network traffic)
    result = generate("Zoom meeting", target_ip="10.0.0.1", dry_run=True)

    # With a trained BehaviorModel for distribution-tuned parameters
    result = generate("VoIP call", target_ip="10.0.0.1",
                      model_path="model.json")

The call always prints the step plan BEFORE executing, e.g.:

    Flow plan: WhatsApp Voice Call
      [1] DNS query
      [2] TLS handshake
      [3] QUIC stream
      [4] media packets

Then executes each step with realistic, AI-tuned packet parameters.
"""

from __future__ import annotations

from typing import Optional

from engines.ml.flow_planner import FlowPlanner, FlowPlan


def generate(
    query:      str,
    target_ip:  str            = "127.0.0.1",
    model_path: Optional[str]  = None,
    dry_run:    bool           = False,
    verbose:    bool           = True,
    session_contexts: list | None = None,
    session_manager=None,
    **overrides,
) -> dict:
    """
    Generate and execute a realistic multi-step traffic flow.

    Parameters
    ----------
    query      : Natural language description of the traffic to simulate.
                 Examples:
                   "simulate WhatsApp call"
                   "YouTube 1080p stream"
                   "Zoom meeting 30 minutes"
                   "FPS game session"
                   "IoT sensor telemetry"
    target_ip  : Destination IP address for all steps in the flow.
    model_path : Path to a trained BehaviorModel JSON (optional).
                 When given, packet counts, durations, and IATs are tuned
                 to match the learned distributions from real PCAP data.
    dry_run    : If True, plan only — print the steps but do not send any
                 traffic.
    verbose    : Print step-by-step progress (default True).
    **overrides: Extra keyword arguments forwarded to the flow builder:
                   duration_s   — override call/stream duration
                   quality      — override video quality ("720p", "1080p")
                   codec        — override voice codec ("opus", "g711")

    Returns
    -------
    dict with keys:
      query        : the original query string
      app_type     : resolved application type key
      app_label    : human-readable label ("WhatsApp Voice Call")
      step_names   : list of step name strings (the "flow" list)
      steps        : per-step results [{name, protocol, ok, elapsed_s}]
      overall_pass : True if all required steps succeeded
      total_s      : total wall time in seconds
      plan         : the FlowPlan object (for introspection)

    Example
    -------
        from engines.ml.ai import generate

        result = generate("simulate WhatsApp call", target_ip="10.0.0.1")
        # Prints:
        #   Flow plan: WhatsApp Voice Call
        #     [1] DNS query
        #     [2] TLS handshake
        #     [3] QUIC stream
        #     [4] media packets
        #
        # Then executes each step and reports PASS/FAIL

        print(result["step_names"])
        # ["DNS query", "TLS handshake", "QUIC stream", "media packets"]
    """
    planner = FlowPlanner(model_path=model_path)
    plan    = planner.plan(query, target_ip=target_ip, **overrides)

    if dry_run:
        # Print the plan but skip execution
        print(str(plan))
        if verbose:
            print("  (dry_run=True - no packets sent)\n")
        return {
            "query":        query,
            "app_type":     plan.app_type,
            "app_label":    plan.app_label,
            "step_names":   plan.step_names(),
            "steps":        [],
            "overall_pass": None,
            "total_s":      0.0,
            "plan":         plan,
        }

    results = planner.execute(
        plan,
        verbose=verbose,
        session_contexts=session_contexts,
        session_manager=session_manager,
    )
    results["step_names"] = plan.step_names()
    results["plan"]       = plan
    return results


def plan(
    query:     str,
    target_ip: str = "127.0.0.1",
    **overrides,
) -> FlowPlan:
    """
    Return the FlowPlan for a query without executing it.

    Parameters
    ----------
    query      : Natural language description, e.g. "WhatsApp call"
    target_ip  : Target IP used in step configs
    **overrides: Builder overrides (duration_s, quality, ...)

    Returns
    -------
    FlowPlan — iterable list of FlowStep objects, with .step_names()

    Example
    -------
        from engines.ml.ai import plan

        p = plan("Netflix 4K stream")
        print(p.step_names())
        # ["DNS query", "TLS handshake", "HTTP/2 request", "HLS/DASH segments"]

        for step in p.steps:
            print(step.name, "->", step.protocol, step.config)
    """
    return FlowPlanner().plan(query, target_ip=target_ip, **overrides)


def list_apps() -> str:
    """Return a formatted list of all supported application types."""
    return FlowPlanner().list_apps()
