"""
gNB Topology
=============

Defines the radio access network topology: multiple gNBs with positions,
frequencies, coverage radii, and their relationship to AMFs and slices.

RSRP model
----------
Uses a simplified distance-based RSRP estimate per 3GPP TR 38.901
UMa (Urban Macro) LOS path loss for planning purposes:

    RSRP_dBm = P_tx_dBm - PL_dB + G_antenna_dB - shadow_dB

where:
    PL_dB = 28 + 22*log10(d_3D_m) + 20*log10(fc_GHz)    (UMa LOS, d > 10m)

A log-normal shadowing term (sigma = 4 dB) is optionally added.

A3 handover trigger (3GPP TS 38.331 §5.5.4.4):
    RSRP_target > RSRP_source + hysteresis + a3_offset
    for TTT (Time-To-Trigger) duration

Usage
-----
    from engines.ueransim_engine.topology import GNBNode, GNBTopology

    topology = GNBTopology([
        GNBNode(gnb_id=1, ip="10.0.0.1", tac=1, nci=0x000001, position=(0.0, 0.0)),
        GNBNode(gnb_id=2, ip="10.0.0.2", tac=1, nci=0x000002, position=(0.5, 0.0)),
        GNBNode(gnb_id=3, ip="10.0.0.3", tac=1, nci=0x000003, position=(1.0, 0.0)),
    ])
    best = topology.find_best_gnb((0.3, 0.1))
    rsrp = topology.get_rsrp((0.3, 0.1), topology.gnbs[0])
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ── gNB Node ──────────────────────────────────────────────────────────────────

@dataclass
class GNBNode:
    """
    Represents a single 5G NR gNB (base station).

    Parameters
    ----------
    gnb_id         : unique gNB identifier (24-bit NCI prefix)
    ip             : gNB N2/NGAP IP address (toward AMF)
    port           : NGAP port (default 38412)
    mcc / mnc      : PLMN identity
    tac            : Tracking Area Code (1–16777215)
    nci            : NR Cell Identity (36-bit), unique per PLMN
    position       : (x_km, y_km) in a flat 2D Cartesian plane
    frequency_band : NR band number (default 78 = n78, 3.5 GHz)
    freq_ghz       : centre frequency in GHz (used for path loss)
    tx_power_dbm   : gNB transmit power (default 30 dBm for micro-cell)
    height_m       : gNB antenna height AGL (default 25m, UMa outdoor)
    coverage_radius_km : nominal cell radius (for visualisation; RSRP is physical)
    xn_peers       : list of gnb_ids reachable via Xn interface (for Xn-HO)
    amf_ip         : AMF N2 interface IP (can differ per gNB for multi-AMF)
    label          : human-readable name
    """
    gnb_id:             int
    ip:                 str
    port:               int             = 38412
    mcc:                str             = "001"
    mnc:                str             = "01"
    tac:                int             = 1
    nci:                int             = 0x000001
    position:           Tuple[float, float] = (0.0, 0.0)
    frequency_band:     int             = 78
    freq_ghz:           float           = 3.5
    tx_power_dbm:       float           = 30.0
    height_m:           float           = 25.0
    coverage_radius_km: float           = 0.5
    xn_peers:           List[int]       = field(default_factory=list)
    amf_ip:             str             = "127.0.0.1"
    label:              str             = ""

    def __post_init__(self):
        if not self.label:
            self.label = "gNB-%d" % self.gnb_id

    @property
    def cell_id_hex(self) -> str:
        return "0x%09X" % self.nci

    def distance_km(self, pos: Tuple[float, float]) -> float:
        """Euclidean distance from this gNB to a UE position."""
        dx = self.position[0] - pos[0]
        dy = self.position[1] - pos[1]
        return math.sqrt(dx * dx + dy * dy)


# ── RSRP model ────────────────────────────────────────────────────────────────

def compute_rsrp(gnb: GNBNode,
                 ue_pos: Tuple[float, float],
                 ue_height_m: float = 1.5,
                 shadowing_sigma_db: float = 4.0,
                 seed: Optional[int] = None) -> float:
    """
    Compute estimated RSRP (dBm) at ue_pos from gnb.

    Uses 3GPP TR 38.901 UMa-LOS path loss model.

    Parameters
    ----------
    gnb               : gNB node
    ue_pos            : (x_km, y_km) of the UE
    ue_height_m       : UE antenna height (default 1.5m)
    shadowing_sigma_db: log-normal shadowing std-dev (default 4 dB UMa LOS)
    seed              : RNG seed for reproducible shadowing
    """
    d_2d_m = gnb.distance_km(ue_pos) * 1000.0
    d_2d_m = max(d_2d_m, 10.0)   # model valid from 10m

    dh = gnb.height_m - ue_height_m   # effective antenna height
    d_3d_m = math.sqrt(d_2d_m ** 2 + dh ** 2)

    fc = gnb.freq_ghz
    # 3GPP TR 38.901 UMa LOS (simplified):
    #   PL = 28 + 22*log10(d_3D) + 20*log10(fc_GHz)
    pl_db = 28.0 + 22.0 * math.log10(d_3d_m) + 20.0 * math.log10(fc)

    # Optional log-normal shadowing
    shadow_db = 0.0
    if shadowing_sigma_db > 0.0:
        rng = random.Random(seed) if seed is not None else random
        shadow_db = rng.gauss(0.0, shadowing_sigma_db)

    rsrp = gnb.tx_power_dbm - pl_db + shadow_db
    return max(-140.0, rsrp)   # floor at -140 dBm (RSRP minimum per TS 38.215)


# ── gNB Topology ─────────────────────────────────────────────────────────────

class GNBTopology:
    """
    A collection of gNBs forming the radio access network.

    Provides helpers to:
    - Find the best (highest RSRP) gNB at a given UE position
    - List Xn-reachable neighbour gNBs
    - Compute all RSRPs at a position (measurement report simulation)
    - Build canonical neighbour-cell lists for handover

    Usage
    -----
        topo = GNBTopology.linear(n=3, spacing_km=0.5, ip_base="10.0.0")
        best = topo.find_best_gnb((0.3, 0.0))
        rsrps = topo.measure_all((0.3, 0.0))
    """

    def __init__(self, gnbs: List[GNBNode]) -> None:
        self._gnbs: Dict[int, GNBNode] = {g.gnb_id: g for g in gnbs}

    # ── Factory methods ───────────────────────────────────────────────────────

    @classmethod
    def linear(cls,
               n:          int   = 3,
               spacing_km: float = 0.5,
               ip_base:    str   = "10.0.0",
               amf_ip:     str   = "127.0.0.1",
               tac:        int   = 1,
               freq_ghz:   float = 3.5) -> "GNBTopology":
        """
        Create n gNBs in a straight line at equal spacing.
        Useful for highway / linear coverage scenarios.
        """
        gnbs = []
        for i in range(n):
            gnb = GNBNode(
                gnb_id   = i + 1,
                ip       = "%s.%d" % (ip_base, i + 1),
                tac      = tac,
                nci      = i + 1,
                position = (i * spacing_km, 0.0),
                freq_ghz = freq_ghz,
                amf_ip   = amf_ip,
                label    = "gNB-%d" % (i + 1),
                # Xn peers: adjacent cells only
                xn_peers = ([i] if i > 0 else []) + ([i + 2] if i < n - 1 else []),
            )
            gnbs.append(gnb)
        return cls(gnbs)

    @classmethod
    def grid(cls,
             rows:       int   = 2,
             cols:       int   = 3,
             spacing_km: float = 0.5,
             ip_base:    str   = "10.0.0",
             amf_ip:     str   = "127.0.0.1",
             tac:        int   = 1,
             freq_ghz:   float = 3.5) -> "GNBTopology":
        """Create a rows×cols grid of gNBs."""
        gnbs = []
        idx = 1
        for r in range(rows):
            for c in range(cols):
                gnbs.append(GNBNode(
                    gnb_id   = idx,
                    ip       = "%s.%d" % (ip_base, idx),
                    tac      = tac,
                    nci      = idx,
                    position = (c * spacing_km, r * spacing_km),
                    freq_ghz = freq_ghz,
                    amf_ip   = amf_ip,
                    label    = "gNB-R%dC%d" % (r + 1, c + 1),
                ))
                idx += 1
        # Wire up Xn peers: all gNBs within 1.5*spacing
        max_xn_dist = 1.5 * spacing_km
        for g in gnbs:
            g.xn_peers = [
                o.gnb_id for o in gnbs
                if o.gnb_id != g.gnb_id
                and g.distance_km(o.position) <= max_xn_dist
            ]
        return cls(gnbs)

    # ── Accessors ─────────────────────────────────────────────────────────────

    @property
    def gnbs(self) -> List[GNBNode]:
        return list(self._gnbs.values())

    def get(self, gnb_id: int) -> Optional[GNBNode]:
        return self._gnbs.get(gnb_id)

    def xn_neighbors(self, gnb_id: int) -> List[GNBNode]:
        """Return all gNBs reachable via Xn from the given gNB."""
        src = self._gnbs.get(gnb_id)
        if src is None:
            return []
        return [self._gnbs[peer_id] for peer_id in src.xn_peers
                if peer_id in self._gnbs]

    # ── RSRP helpers ──────────────────────────────────────────────────────────

    def get_rsrp(self,
                 ue_pos: Tuple[float, float],
                 gnb:    GNBNode,
                 **kwargs) -> float:
        """RSRP at ue_pos from one gNB."""
        return compute_rsrp(gnb, ue_pos, **kwargs)

    def measure_all(self,
                    ue_pos: Tuple[float, float],
                    **kwargs) -> Dict[int, float]:
        """
        Simulate a UE measurement report: RSRP from all gNBs.
        Returns {gnb_id: rsrp_dBm}.
        """
        return {
            gid: compute_rsrp(g, ue_pos, **kwargs)
            for gid, g in self._gnbs.items()
        }

    def find_best_gnb(self,
                      ue_pos: Tuple[float, float],
                      **kwargs) -> Optional[GNBNode]:
        """Return the gNB with highest RSRP at ue_pos."""
        if not self._gnbs:
            return None
        measurements = self.measure_all(ue_pos, **kwargs)
        best_id = max(measurements, key=measurements.__getitem__)
        return self._gnbs[best_id]

    def find_best_neighbor(self,
                            ue_pos:    Tuple[float, float],
                            serving_id: int,
                            **kwargs) -> Optional[GNBNode]:
        """
        Among the serving gNB's Xn neighbours, return the one with the
        highest RSRP.  Returns None if no Xn neighbours are configured.
        """
        neighbors = self.xn_neighbors(serving_id)
        if not neighbors:
            return None
        measurements = {g.gnb_id: compute_rsrp(g, ue_pos, **kwargs)
                        for g in neighbors}
        best_id = max(measurements, key=measurements.__getitem__)
        return self._gnbs[best_id]

    # ── Serialisation ─────────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "gnb_count": len(self._gnbs),
            "gnbs": [
                {
                    "gnb_id":   g.gnb_id,
                    "label":    g.label,
                    "ip":       g.ip,
                    "tac":      g.tac,
                    "nci":      g.cell_id_hex,
                    "position": list(g.position),
                    "freq_ghz": g.freq_ghz,
                    "xn_peers": g.xn_peers,
                }
                for g in self.gnbs
            ],
        }

    def __repr__(self) -> str:
        return "GNBTopology(%d gNBs)" % len(self._gnbs)
