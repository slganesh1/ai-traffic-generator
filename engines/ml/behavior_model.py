"""
Behavior Model — probabilistic model trained on traffic observations.

Components
----------
  EmpiricalDistribution
    Stores the raw CDF and uses inverse-transform sampling.
    No assumptions about shape — works with any distribution.
    Optional Gaussian KDE smoothing (numpy required).

  GaussianMixture1D
    k-component 1-D GMM fitted with the EM algorithm (numpy only).
    Used for packet size distributions which are typically multi-modal
    (ACK ≈ 64 B, DNS ≈ 400 B, streaming ≈ 1400 B).

  MarkovChain
    First-order (default) or higher-order Markov chain over discrete tokens.
    Used for protocol state sequences (SIP INVITE → 100 → 180 → 200_OK …).

  SessionProfile
    One trained profile per session_type, containing:
      - packet_size_model  (GaussianMixture1D)
      - iat_model          (EmpiricalDistribution)
      - payload_size_model (EmpiricalDistribution)
      - duration_model     (EmpiricalDistribution)
      - sequence_model     (MarkovChain)
      - scalar statistics (mean, percentiles, etc.)

  BehaviorModel
    Registry of SessionProfile objects.
    fit() / update() / save() / load().
    generate_session(session_type) → SessionObservation
"""

from __future__ import annotations

import json
import math
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# ── numpy soft-dep ─────────────────────────────────────────────────────────────
try:
    import numpy as np
    _NP = True
except ImportError:
    _NP = False

# ── EmpiricalDistribution ──────────────────────────────────────────────────────

class EmpiricalDistribution:
    """
    Non-parametric distribution fitted from raw samples.

    Sampling uses inverse-transform: sort samples, compute uniform quantile,
    interpolate.  O(1) per sample after fitting.
    """

    def __init__(self) -> None:
        self._sorted: List[float] = []
        self._n:      int         = 0
        # numpy array cached for fast bulk sampling (set in fit if numpy available)
        self._arr = None

    def fit(self, data: List[float]) -> None:
        if not data:
            return
        if _NP:
            arr = np.sort(np.asarray(data, dtype=np.float64))
            self._arr    = arr
            self._sorted = arr.tolist()
        else:
            self._sorted = sorted(data)
        self._n = len(self._sorted)

    def sample(self, n: int = 1) -> List[float]:
        if self._n == 0:
            return [0.0] * n
        if _NP and self._arr is not None and n > 1:
            # Vectorised inverse-CDF sampling — much faster for large n
            u    = np.random.random(n)
            pos  = u * (self._n - 1)
            lo   = pos.astype(np.int64)
            hi   = np.minimum(lo + 1, self._n - 1)
            frac = pos - lo
            vals = self._arr[lo] * (1.0 - frac) + self._arr[hi] * frac
            return vals.tolist()
        out = []
        arr = self._sorted
        for _ in range(n):
            u    = random.random()
            pos  = u * (self._n - 1)
            lo   = int(pos)
            hi   = min(lo + 1, self._n - 1)
            frac = pos - lo
            out.append(arr[lo] * (1.0 - frac) + arr[hi] * frac)
        return out

    def sample_one(self) -> float:
        return self.sample(1)[0]

    def percentile(self, p: float) -> float:
        """p in [0, 100]."""
        if self._n == 0:
            return 0.0
        if _NP and self._arr is not None:
            return float(np.percentile(self._arr, p))
        pos = (p / 100.0) * (self._n - 1)
        lo  = int(pos)
        hi  = min(lo + 1, self._n - 1)
        return self._sorted[lo] + (pos - lo) * (self._sorted[hi] - self._sorted[lo])

    def mean(self) -> float:
        if self._n == 0:
            return 0.0
        if _NP and self._arr is not None:
            return float(self._arr.mean())
        return sum(self._sorted) / self._n

    def std(self) -> float:
        if self._n < 2:
            return 0.0
        if _NP and self._arr is not None:
            return float(self._arr.std())
        m = self.mean()
        return math.sqrt(sum((x - m) ** 2 for x in self._sorted) / self._n)

    def to_dict(self, max_quantiles: int = 200) -> dict:
        """
        Compact serialisation: store up to max_quantiles quantile values
        rather than all raw samples.
        """
        if self._n == 0:
            return {"quantiles": [], "n": 0}
        if _NP and self._arr is not None:
            # Evenly-spaced quantiles — accurate and compact
            qs = np.linspace(0, 100, min(max_quantiles, self._n))
            quants = np.percentile(self._arr, qs).tolist()
        else:
            step   = max(1, self._n // max_quantiles)
            quants = self._sorted[::step]
            if self._sorted[-1] not in quants:
                quants.append(self._sorted[-1])
        return {"quantiles": quants, "n": self._n}

    @classmethod
    def from_dict(cls, d: dict) -> "EmpiricalDistribution":
        obj = cls()
        raw = [float(x) for x in d.get("quantiles", [])]
        obj._n = len(raw)
        if _NP and raw:
            obj._arr    = np.asarray(raw, dtype=np.float64)
            obj._sorted = raw
        else:
            obj._sorted = raw
        return obj


# ── GaussianMixture1D ──────────────────────────────────────────────────────────

class GaussianMixture1D:
    """
    1-D k-component Gaussian Mixture Model via EM.

    Works without numpy (pure-Python fallback), but is significantly faster
    and more numerically stable with numpy.
    """

    def __init__(self, n_components: int = 3, max_iter: int = 150,
                 tol: float = 1e-5, min_std: float = 1.0) -> None:
        self.k          = n_components
        self.max_iter   = max_iter
        self.tol        = tol
        self.min_std    = min_std
        # Fitted parameters
        self.means:   List[float] = []
        self.stds:    List[float] = []
        self.weights: List[float] = []
        self._fitted  = False

    # ── Fit ──────────────────────────────────────────────────────────────────

    def fit(self, data: List[float]) -> "GaussianMixture1D":
        if len(data) < self.k:
            # Degenerate: just one component
            self.k       = 1
            m = sum(data) / len(data) if data else 0.0
            s = max(self.min_std,
                    math.sqrt(sum((x - m) ** 2 for x in data) / len(data)) if data else 1.0)
            self.means   = [m]
            self.stds    = [s]
            self.weights = [1.0]
            self._fitted = True
            return self

        if _NP:
            self._fit_np(data)
        else:
            self._fit_py(data)
        self._fitted = True
        return self

    def _fit_np(self, data: List[float]) -> None:
        X = np.array(data, dtype=np.float64)
        n = len(X)
        k = self.k

        # K-means++ initialisation
        rng     = np.random.default_rng(42)
        means   = _kmeanspp_init(X, k, rng)
        stds    = np.full(k, X.std() / k + self.min_std)
        weights = np.full(k, 1.0 / k)

        log_lik_prev = -1e18
        for _ in range(self.max_iter):
            # E step
            resp = _e_step_np(X, means, stds, weights)

            # M step
            r_sum = resp.sum(axis=0) + 1e-12
            means   = (resp * X[:, None]).sum(axis=0) / r_sum
            diff    = X[:, None] - means
            stds    = np.sqrt((resp * diff ** 2).sum(axis=0) / r_sum)
            stds    = np.maximum(stds, self.min_std)
            weights = r_sum / n

            # Check convergence
            log_lik = _log_likelihood_np(X, means, stds, weights)
            if abs(log_lik - log_lik_prev) < self.tol:
                break
            log_lik_prev = log_lik

        self.means   = means.tolist()
        self.stds    = stds.tolist()
        self.weights = weights.tolist()

    def _fit_py(self, data: List[float]) -> None:
        """Pure-Python EM (no numpy). Slower but dependency-free."""
        n = len(data)
        k = self.k
        # Simple initialisation: spread means across data range
        mn, mx = min(data), max(data)
        means   = [mn + (mx - mn) * (i + 1) / (k + 1) for i in range(k)]
        std_all = max(self.min_std,
                      math.sqrt(sum((x - (mn + mx) / 2) ** 2 for x in data) / n))
        stds    = [std_all / k] * k
        weights = [1.0 / k] * k

        def _gauss(x, m, s):
            return math.exp(-0.5 * ((x - m) / s) ** 2) / (s * math.sqrt(2 * math.pi) + 1e-12)

        for _ in range(self.max_iter):
            # E step
            resp = []
            for x in data:
                row = [weights[j] * _gauss(x, means[j], stds[j]) for j in range(k)]
                total = sum(row) + 1e-300
                resp.append([r / total for r in row])

            # M step
            new_means   = []
            new_stds    = []
            new_weights = []
            for j in range(k):
                rj  = [resp[i][j] for i in range(n)]
                rj_sum = sum(rj) + 1e-12
                m_j = sum(rj[i] * data[i] for i in range(n)) / rj_sum
                s_j = math.sqrt(sum(rj[i] * (data[i] - m_j) ** 2
                                    for i in range(n)) / rj_sum)
                s_j = max(s_j, self.min_std)
                new_means.append(m_j)
                new_stds.append(s_j)
                new_weights.append(rj_sum / n)

            means, stds, weights = new_means, new_stds, new_weights

        self.means   = means
        self.stds    = stds
        self.weights = [max(0.0, w) for w in weights]
        w_sum = sum(self.weights)
        if w_sum > 0:
            self.weights = [w / w_sum for w in self.weights]

    # ── Sample ────────────────────────────────────────────────────────────────

    def sample(self, n: int = 1) -> List[float]:
        if not self._fitted:
            raise RuntimeError("Model not fitted yet — call fit() first")
        out = []
        for _ in range(n):
            # Pick component by weight
            r = random.random()
            cum = 0.0
            comp = self.k - 1
            for j, w in enumerate(self.weights):
                cum += w
                if r <= cum:
                    comp = j
                    break
            # Sample from Gaussian component
            val = random.gauss(self.means[comp], self.stds[comp])
            out.append(val)
        return out

    def sample_one(self) -> float:
        return self.sample(1)[0]

    def to_dict(self) -> dict:
        return {
            "k":       self.k,
            "means":   self.means,
            "stds":    self.stds,
            "weights": self.weights,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "GaussianMixture1D":
        obj = cls(n_components=d.get("k", 3))
        obj.means   = d.get("means",   [])
        obj.stds    = d.get("stds",    [])
        obj.weights = d.get("weights", [])
        obj.k       = len(obj.means)
        obj._fitted = bool(obj.means)
        return obj


# ── numpy helpers ──────────────────────────────────────────────────────────────

def _kmeanspp_init(X: "np.ndarray", k: int, rng) -> "np.ndarray":
    """K-means++ seeding for GMM means."""
    n = len(X)
    centers = [X[rng.integers(n)]]
    for _ in range(1, k):
        dists = np.array([min((x - c) ** 2 for c in centers) for x in X])
        probs = dists / dists.sum()
        idx   = rng.choice(n, p=probs)
        centers.append(X[idx])
    return np.array(centers)


def _e_step_np(X, means, stds, weights):
    n = len(X)
    k = len(means)
    log_resp = np.zeros((n, k))
    for j in range(k):
        log_resp[:, j] = (
            math.log(weights[j] + 1e-300)
            - 0.5 * np.log(2 * math.pi * stds[j] ** 2 + 1e-12)
            - 0.5 * ((X - means[j]) / (stds[j] + 1e-12)) ** 2
        )
    # Numerically stable softmax across components
    log_resp -= log_resp.max(axis=1, keepdims=True)
    resp = np.exp(log_resp)
    resp /= resp.sum(axis=1, keepdims=True) + 1e-12
    return resp


def _log_likelihood_np(X, means, stds, weights):
    n  = len(X)
    k  = len(means)
    ll = 0.0
    for i in range(n):
        p = sum(
            weights[j] * math.exp(
                -0.5 * ((X[i] - means[j]) / (stds[j] + 1e-12)) ** 2
            ) / (stds[j] * math.sqrt(2 * math.pi) + 1e-12)
            for j in range(k)
        )
        ll += math.log(p + 1e-300)
    return ll


# ── MarkovChain ────────────────────────────────────────────────────────────────

class MarkovChain:
    """
    N-th order Markov chain over discrete tokens.

    Training: counts all (context → next_token) transitions.
    Sampling: weighted random walk from learned transition probabilities.
    """

    def __init__(self, order: int = 1) -> None:
        self.order = order
        # Dict[context_tuple, Dict[next_token, count]]
        self._counts: Dict[Tuple, Dict[str, int]] = {}
        self._n_sequences = 0

    def fit(self, sequences: List[List[str]]) -> None:
        for seq in sequences:
            if len(seq) < self.order + 1:
                continue
            for i in range(len(seq) - self.order):
                ctx  = tuple(seq[i:i + self.order])
                next_tok = seq[i + self.order]
                if ctx not in self._counts:
                    self._counts[ctx] = {}
                self._counts[ctx][next_tok] = (
                    self._counts[ctx].get(next_tok, 0) + 1
                )
        self._n_sequences += len(sequences)

    def sample(
        self,
        start: Optional[List[str]] = None,
        length: int = 10,
        end_tokens: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Sample a sequence of `length` tokens.

        Parameters
        ----------
        start       : seed context (length = self.order); random if None
        length      : desired total output length (including seed)
        end_tokens  : stop sampling when any of these tokens is emitted
        """
        if not self._counts:
            return []

        end_set = set(end_tokens) if end_tokens else set()

        # Seed the context
        if start and len(start) >= self.order:
            context = list(start[-self.order:])
            tokens  = list(start)
        else:
            # Pick a random starting context
            ctx_list = list(self._counts.keys())
            context  = list(random.choice(ctx_list))
            tokens   = context[:]

        for _ in range(length - len(tokens)):
            ctx = tuple(context[-self.order:])
            if ctx not in self._counts:
                # Back-off: try a shorter context
                found = False
                for order in range(self.order - 1, 0, -1):
                    short_ctx = tuple(context[-order:])
                    if short_ctx in self._counts:
                        ctx = short_ctx
                        found = True
                        break
                if not found:
                    break

            next_counts = self._counts[ctx]
            total       = sum(next_counts.values())
            r           = random.random() * total
            cum         = 0
            chosen      = next(iter(next_counts))
            for tok, cnt in next_counts.items():
                cum += cnt
                if r <= cum:
                    chosen = tok
                    break

            tokens.append(chosen)
            context.append(chosen)
            if chosen in end_set:
                break

        return tokens

    def top_sequences(self, n: int = 5) -> List[Tuple[float, List[str]]]:
        """Return the n most probable length-2 transitions as (prob, [from, to])."""
        results = []
        for ctx, nexts in self._counts.items():
            total = sum(nexts.values())
            for tok, cnt in nexts.items():
                results.append((cnt / total, list(ctx) + [tok]))
        results.sort(key=lambda x: -x[0])
        return results[:n]

    def to_dict(self) -> dict:
        return {
            "order": self.order,
            "counts": {
                json.dumps(list(k)): v
                for k, v in self._counts.items()
            },
            "n_sequences": self._n_sequences,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "MarkovChain":
        obj = cls(order=d.get("order", 1))
        for k_json, v in d.get("counts", {}).items():
            ctx = tuple(json.loads(k_json))
            obj._counts[ctx] = v
        obj._n_sequences = d.get("n_sequences", 0)
        return obj


# ── SessionProfile ─────────────────────────────────────────────────────────────

@dataclass
class SessionProfile:
    """Fitted models for a single session_type."""
    session_type:       str
    n_samples:          int   = 0
    fit_time_s:         float = 0.0

    packet_size_model:  Optional[GaussianMixture1D]   = None
    iat_model:          Optional[EmpiricalDistribution]= None
    payload_size_model: Optional[EmpiricalDistribution]= None
    duration_model:     Optional[EmpiricalDistribution]= None
    sequence_model:     Optional[MarkovChain]          = None

    # Descriptive stats
    mean_packet_size:  float = 0.0
    mean_iat_ms:       float = 0.0
    mean_duration_ms:  float = 0.0
    mean_packet_count: float = 0.0

    # KPI summary (median values from observed data)
    kpi_summary:       Dict[str, float] = field(default_factory=dict)

    # ── Deep-analysis features (learned from PCAP via pcap_analyzer) ─────────
    # Dominant packetisation interval (modal IAT) — the ptime for RTP flows
    ptime_ms:           float = 0.0
    # Packet size percentiles (for payload_size tuning in step configs)
    pkt_p50:            float = 0.0
    pkt_p90:            float = 0.0
    # IAT percentiles
    iat_p50_ms:         float = 0.0
    # Burst / idle ON-OFF model
    burst_mean_ms:      float = 0.0   # mean active-burst duration
    idle_mean_ms:       float = 0.0   # mean idle gap
    burst_mean_packets: float = 1.0   # mean packets per burst
    burst_fraction:     float = 0.0   # fraction of time in-burst
    # TCP retransmission rate
    retransmit_rate:    float = 0.0
    # RTP quality metrics
    rtp_jitter_ms:      float = 0.0
    rtp_loss_pct:       float = 0.0
    # Protocol mix in sessions of this type
    protocol_ratios:    Dict[str, float] = field(default_factory=dict)
    # DNS query rate (queries / second) in sessions of this type
    dns_query_rate:     float = 0.0

    def to_dict(self) -> dict:
        return {
            "session_type":       self.session_type,
            "n_samples":          self.n_samples,
            "fit_time_s":         round(self.fit_time_s, 3),
            "packet_size_model":  self.packet_size_model.to_dict() if self.packet_size_model else None,
            "iat_model":          self.iat_model.to_dict() if self.iat_model else None,
            "payload_size_model": self.payload_size_model.to_dict() if self.payload_size_model else None,
            "duration_model":     self.duration_model.to_dict() if self.duration_model else None,
            "sequence_model":     self.sequence_model.to_dict() if self.sequence_model else None,
            "mean_packet_size":   self.mean_packet_size,
            "mean_iat_ms":        self.mean_iat_ms,
            "mean_duration_ms":   self.mean_duration_ms,
            "mean_packet_count":  self.mean_packet_count,
            "kpi_summary":        self.kpi_summary,
            # Deep-analysis fields
            "ptime_ms":           self.ptime_ms,
            "pkt_p50":            self.pkt_p50,
            "pkt_p90":            self.pkt_p90,
            "iat_p50_ms":         self.iat_p50_ms,
            "burst_mean_ms":      self.burst_mean_ms,
            "idle_mean_ms":       self.idle_mean_ms,
            "burst_mean_packets": self.burst_mean_packets,
            "burst_fraction":     self.burst_fraction,
            "retransmit_rate":    self.retransmit_rate,
            "rtp_jitter_ms":      self.rtp_jitter_ms,
            "rtp_loss_pct":       self.rtp_loss_pct,
            "protocol_ratios":    self.protocol_ratios,
            "dns_query_rate":     self.dns_query_rate,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SessionProfile":
        obj = cls(session_type=d["session_type"])
        obj.n_samples         = d.get("n_samples", 0)
        obj.fit_time_s        = d.get("fit_time_s", 0.0)
        obj.mean_packet_size  = d.get("mean_packet_size", 0.0)
        obj.mean_iat_ms       = d.get("mean_iat_ms", 0.0)
        obj.mean_duration_ms  = d.get("mean_duration_ms", 0.0)
        obj.mean_packet_count = d.get("mean_packet_count", 0.0)
        obj.kpi_summary       = d.get("kpi_summary", {})
        # Deep-analysis fields (default to 0 for backward compat with old models)
        obj.ptime_ms          = d.get("ptime_ms",          0.0)
        obj.pkt_p50           = d.get("pkt_p50",           0.0)
        obj.pkt_p90           = d.get("pkt_p90",           0.0)
        obj.iat_p50_ms        = d.get("iat_p50_ms",        0.0)
        obj.burst_mean_ms     = d.get("burst_mean_ms",     0.0)
        obj.idle_mean_ms      = d.get("idle_mean_ms",      0.0)
        obj.burst_mean_packets= d.get("burst_mean_packets",1.0)
        obj.burst_fraction    = d.get("burst_fraction",    0.0)
        obj.retransmit_rate   = d.get("retransmit_rate",   0.0)
        obj.rtp_jitter_ms     = d.get("rtp_jitter_ms",     0.0)
        obj.rtp_loss_pct      = d.get("rtp_loss_pct",      0.0)
        obj.protocol_ratios   = d.get("protocol_ratios",   {})
        obj.dns_query_rate    = d.get("dns_query_rate",     0.0)

        ps = d.get("packet_size_model")
        if ps:
            obj.packet_size_model = GaussianMixture1D.from_dict(ps)

        iat = d.get("iat_model")
        if iat:
            obj.iat_model = EmpiricalDistribution.from_dict(iat)

        pay = d.get("payload_size_model")
        if pay:
            obj.payload_size_model = EmpiricalDistribution.from_dict(pay)

        dur = d.get("duration_model")
        if dur:
            obj.duration_model = EmpiricalDistribution.from_dict(dur)

        seq = d.get("sequence_model")
        if seq:
            obj.sequence_model = MarkovChain.from_dict(seq)

        return obj


# ── BehaviorModel ──────────────────────────────────────────────────────────────

class BehaviorModel:
    """
    Registry of fitted SessionProfiles.

    Usage
    -----
        model = BehaviorModel()
        model.fit(dataset)            # train on SessionDataset
        model.save("model.json")

        model2 = BehaviorModel.load("model.json")
        obs    = model2.generate_session("voip_rtp")
    """

    MODEL_VERSION = "1.0"

    def __init__(self) -> None:
        self._profiles: Dict[str, SessionProfile] = {}
        self._trained_at: str = ""

    # ── Training ──────────────────────────────────────────────────────────────

    def fit(self, dataset, n_gmm_components: int = 4,
            verbose: bool = True) -> None:
        """
        Train on a SessionDataset (engines.ml.feature_extractor.SessionDataset).

        Parameters
        ----------
        dataset          : SessionDataset
        n_gmm_components : number of GMM components for packet size
        verbose          : print progress
        """
        from engines.ml.feature_extractor import SessionDataset
        for stype in dataset.types():
            observations = dataset.get(stype)
            if not observations:
                continue
            if verbose:
                print("  Fitting %-20s (%d sessions)..." % (stype, len(observations)))
            t0 = time.monotonic()
            profile = self._fit_profile(stype, observations, n_gmm_components)
            profile.fit_time_s = time.monotonic() - t0
            self._profiles[stype] = profile
            if verbose:
                print("    done: pkt_size_mean=%.0fB iat_mean=%.1fms "
                      "dur_mean=%.1fs in %.2fs" % (
                          profile.mean_packet_size,
                          profile.mean_iat_ms,
                          profile.mean_duration_ms / 1000,
                          profile.fit_time_s,
                      ))
        self._trained_at = time.strftime("%Y-%m-%dT%H:%M:%S")

    # Maximum per-type sample counts fed into distribution fitting.
    # Capped to keep training fast even on large PCAP datasets.
    _MAX_SIZE_SAMPLES    = 50_000
    _MAX_IAT_SAMPLES     = 50_000
    _MAX_PAYLOAD_SAMPLES = 50_000

    def _fit_profile(self, stype: str, observations, k: int) -> SessionProfile:
        # Gather all raw samples
        all_sizes    = []
        all_iats     = []
        all_payloads = []
        all_durs     = []
        all_seqs     = []
        all_pkt_cnts = []
        kpi_accum: Dict[str, List[float]] = {}

        for obs in observations:
            # Cap sample accumulation to avoid O(n²) memory/time on large PCAPs
            if len(all_sizes) < self._MAX_SIZE_SAMPLES:
                all_sizes.extend(obs.packet_sizes)
            if len(all_iats) < self._MAX_IAT_SAMPLES:
                all_iats.extend(obs.iats_ms)
            if len(all_payloads) < self._MAX_PAYLOAD_SAMPLES:
                all_payloads.extend(obs.payload_sizes)
            if obs.duration_ms > 0:
                all_durs.append(obs.duration_ms)
            if obs.packet_count > 0:
                all_pkt_cnts.append(float(obs.packet_count))
            if obs.state_sequence:
                all_seqs.append(obs.state_sequence)
            for key, val in obs.kpi.items():
                try:
                    kpi_accum.setdefault(key, []).append(float(val))
                except (ValueError, TypeError):
                    pass

        profile = SessionProfile(session_type=stype, n_samples=len(observations))

        def _pos(lst):
            """Filter to positive values; optionally return numpy array."""
            if _NP:
                a = np.asarray(lst, dtype=np.float64)
                return a[a > 0]
            return [x for x in lst if x > 0]

        def _nonneg(lst):
            if _NP:
                a = np.asarray(lst, dtype=np.float64)
                return a[a >= 0]
            return [x for x in lst if x >= 0]

        def _mean(lst_or_arr):
            if _NP and isinstance(lst_or_arr, np.ndarray):
                return float(lst_or_arr.mean()) if len(lst_or_arr) else 0.0
            return sum(lst_or_arr) / len(lst_or_arr) if lst_or_arr else 0.0

        # Packet size — GMM (subsample to ≤ 10k points for EM speed)
        if all_sizes:
            sizes_pos = _pos(all_sizes)
            if _NP:
                if len(sizes_pos) > 10_000:
                    idx = np.random.choice(len(sizes_pos), 10_000, replace=False)
                    gmm_input = sizes_pos[idx].tolist()
                else:
                    gmm_input = sizes_pos.tolist()
            else:
                if len(sizes_pos) > 10_000:
                    step = len(sizes_pos) // 10_000
                    gmm_input = sizes_pos[::step]
                else:
                    gmm_input = sizes_pos
            n_k = min(k, max(1, len(set(gmm_input))))
            profile.packet_size_model = GaussianMixture1D(n_components=n_k)
            profile.packet_size_model.fit(gmm_input)
            profile.mean_packet_size = _mean(sizes_pos)

        # IAT — empirical
        if all_iats:
            iats_pos = _nonneg(all_iats)
            profile.iat_model = EmpiricalDistribution()
            profile.iat_model.fit(iats_pos.tolist() if _NP else iats_pos)
            profile.mean_iat_ms = _mean(iats_pos)

        # Payload size — empirical
        if all_payloads:
            pays_pos = _nonneg(all_payloads)
            profile.payload_size_model = EmpiricalDistribution()
            profile.payload_size_model.fit(pays_pos.tolist() if _NP else pays_pos)

        # Duration — empirical
        if all_durs:
            profile.duration_model = EmpiricalDistribution()
            profile.duration_model.fit(all_durs)
            profile.mean_duration_ms = _mean(np.asarray(all_durs) if _NP else all_durs)

        # Packet count
        if all_pkt_cnts:
            profile.mean_packet_count = _mean(np.asarray(all_pkt_cnts) if _NP else all_pkt_cnts)

        # Protocol state sequences — Markov chain
        if all_seqs:
            mc = MarkovChain(order=1)
            mc.fit(all_seqs)
            profile.sequence_model = mc

        # KPI summary (median per key)
        for key, vals in kpi_accum.items():
            sv = sorted(vals)
            profile.kpi_summary[key] = sv[len(sv) // 2]   # median

        # ── Deep-analysis aggregates (from pcap_analyzer-enriched observations)
        self._fit_deep_features(profile, observations)

        return profile

    @staticmethod
    def _fit_deep_features(profile: "SessionProfile", observations) -> None:
        """
        Aggregate the deep-analysis fields (ptime, burst, retransmit, RTP, DNS)
        from observations enriched by pcap_analyzer / feature_extractor.
        Uses median aggregation — robust to outliers.
        """
        def _med(lst: list) -> float:
            if not lst:
                return 0.0
            s = sorted(lst)
            return s[len(s) // 2]

        def _pct(lst: list, p: float) -> float:
            if not lst:
                return 0.0
            s = sorted(float(v) for v in lst)
            n = len(s)
            pos = p / 100.0 * (n - 1)
            lo  = int(pos)
            hi  = min(lo + 1, n - 1)
            return s[lo] + (pos - lo) * (s[hi] - s[lo])

        ptimes        = [o.ptime_ms        for o in observations if o.ptime_ms > 0]
        burst_ms      = [o.burst_mean_ms   for o in observations if o.burst_mean_ms > 0]
        idle_ms       = [o.idle_mean_ms    for o in observations if o.idle_mean_ms > 0]
        burst_pkts    = [o.burst_mean_pkts for o in observations if o.burst_mean_pkts > 0]
        burst_fracs   = [o.burst_fraction  for o in observations]
        retx          = [o.retransmit_rate for o in observations if o.retransmit_rate > 0]
        jitters       = [o.rtp_jitter_ms   for o in observations if o.rtp_jitter_ms > 0]
        losses        = [o.rtp_loss_pct    for o in observations if o.rtp_loss_pct > 0]
        dns_rates     = [o.dns_query_rate_per_s for o in observations
                         if o.dns_query_rate_per_s > 0]

        # All packet sizes for percentiles
        all_sizes = []
        all_iats  = []
        for o in observations:
            all_sizes.extend(o.packet_sizes)
            all_iats.extend(o.iats_ms)

        profile.ptime_ms          = round(_med(ptimes),     2)
        profile.pkt_p50           = round(_pct(all_sizes, 50), 1)
        profile.pkt_p90           = round(_pct(all_sizes, 90), 1)
        profile.iat_p50_ms        = round(_pct(all_iats, 50),  2)
        profile.burst_mean_ms     = round(_med(burst_ms),   2)
        profile.idle_mean_ms      = round(_med(idle_ms),    2)
        profile.burst_mean_packets= round(_med(burst_pkts), 2)
        profile.burst_fraction    = round(_med(burst_fracs), 4)
        profile.retransmit_rate   = round(_med(retx),       5) if retx else 0.0
        profile.rtp_jitter_ms     = round(_med(jitters),    3) if jitters else 0.0
        profile.rtp_loss_pct      = round(_med(losses),     4) if losses else 0.0
        profile.dns_query_rate    = round(_med(dns_rates),  4) if dns_rates else 0.0

        # If ptime is 0 but we have a meaningful iat_p50, use it
        if profile.ptime_ms == 0.0 and profile.iat_p50_ms > 0:
            profile.ptime_ms = profile.iat_p50_ms

    def update(self, dataset) -> None:
        """Incremental update: merge new observations into existing profiles."""
        self.fit(dataset, verbose=False)

    # ── Session generation ────────────────────────────────────────────────────

    def generate_session(self, session_type: str,
                          n_packets: Optional[int] = None) -> dict:
        """
        Generate one synthetic session from the learned model.

        Returns a dict with:
          session_type, duration_ms, packet_count,
          packet_sizes (list), iats_ms (list),
          state_sequence (list), kpi_summary (dict)
        """
        if session_type not in self._profiles:
            raise KeyError(
                f"No profile for '{session_type}'. "
                f"Available: {self.available_types()}"
            )
        p = self._profiles[session_type]

        # Sample duration
        dur_ms = (p.duration_model.sample_one()
                  if p.duration_model else p.mean_duration_ms or 5000.0)
        dur_ms = max(100.0, dur_ms)

        # Sample packet count
        pkt_cnt = n_packets
        if pkt_cnt is None:
            pkt_cnt = int(max(1, random.gauss(
                p.mean_packet_count or 50,
                max(1, (p.mean_packet_count or 50) * 0.3)
            )))

        # Sample packet sizes
        if p.packet_size_model:
            sizes = [max(1, int(abs(p.packet_size_model.sample_one())))
                     for _ in range(pkt_cnt)]
        else:
            mu = p.mean_packet_size or 512
            sizes = [max(1, int(abs(random.gauss(mu, mu * 0.3))))
                     for _ in range(pkt_cnt)]

        # Sample inter-arrival times
        if p.iat_model:
            iats = [max(0.0, p.iat_model.sample_one())
                    for _ in range(max(0, pkt_cnt - 1))]
        else:
            mu = p.mean_iat_ms or 20.0
            iats = [max(0.0, random.gauss(mu, mu * 0.3))
                    for _ in range(max(0, pkt_cnt - 1))]

        # Sample state sequence
        if p.sequence_model:
            seq = p.sequence_model.sample(length=max(3, pkt_cnt // 10))
        else:
            seq = []

        return {
            "session_type":    session_type,
            "duration_ms":     round(dur_ms, 1),
            "packet_count":    pkt_cnt,
            "byte_count":      sum(sizes),
            "packet_sizes":    sizes,
            "iats_ms":         iats,
            "state_sequence":  seq,
            "kpi_summary":     dict(p.kpi_summary),
        }

    def available_types(self) -> List[str]:
        return list(self._profiles.keys())

    def profile(self, session_type: str) -> Optional[SessionProfile]:
        return self._profiles.get(session_type)

    # ── Persistence ───────────────────────────────────────────────────────────

    def save(self, path: str) -> None:
        doc = {
            "version":    self.MODEL_VERSION,
            "trained_at": self._trained_at,
            "profiles":   {t: p.to_dict() for t, p in self._profiles.items()},
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)

    @classmethod
    def load(cls, path: str) -> "BehaviorModel":
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        obj = cls()
        obj._trained_at = doc.get("trained_at", "")
        for t, pd in doc.get("profiles", {}).items():
            obj._profiles[t] = SessionProfile.from_dict(pd)
        return obj

    def summary(self) -> str:
        lines = [
            "BehaviorModel (trained %s)" % self._trained_at,
            "  %-22s %8s %10s %10s %10s" % (
                "Session type", "Samples", "Pkt(B)", "IAT(ms)", "Dur(s)"
            ),
            "  " + "-" * 62,
        ]
        for t, p in sorted(self._profiles.items()):
            lines.append(
                f"  {t:<22} {p.n_samples:>8d} "
                f"{p.mean_packet_size:>10.0f} "
                f"{p.mean_iat_ms:>10.2f} "
                f"{p.mean_duration_ms/1000:>10.2f}"
            )
        return "\n".join(lines)
