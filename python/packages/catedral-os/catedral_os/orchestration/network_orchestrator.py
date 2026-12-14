"""Unified network orchestration for Catedral OS (v98 6G/LEO/Quantum Mesh and v145 simulated mesh)."""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, field

_BACKBONE = ("wired_fiber", 3.0, 12.0)
_EDGE = ("wired_fiber", 6.0, 8.0)
_ACCESS_6G = ("wireless_6g", 11.0, 4.0)
_ACCESS_LEO = ("wireless_leo", 25.0, 1.0)
_FALLBACK_VHF = ("wireless_vhf", 40.0, 0.1)

_NODES: list[dict] = [
    {
        "id": 0,
        "role": "backbone",
        "iface": _BACKBONE[0],
        "latency_ms": _BACKBONE[1],
        "bandwidth_gbps": _BACKBONE[2],
        "state": "active",
    },
    {
        "id": 1,
        "role": "edge",
        "iface": _EDGE[0],
        "latency_ms": _EDGE[1],
        "bandwidth_gbps": _EDGE[2],
        "state": "active",
    },
    {
        "id": 2,
        "role": "access",
        "iface": _ACCESS_6G[0],
        "latency_ms": _ACCESS_6G[1],
        "bandwidth_gbps": _ACCESS_6G[2],
        "state": "active",
    },
    {
        "id": 3,
        "role": "access",
        "iface": _ACCESS_LEO[0],
        "latency_ms": _ACCESS_LEO[1],
        "bandwidth_gbps": _ACCESS_LEO[2],
        "state": "active",
    },
    {
        "id": 4,
        "role": "fallback",
        "iface": _FALLBACK_VHF[0],
        "latency_ms": _FALLBACK_VHF[1],
        "bandwidth_gbps": _FALLBACK_VHF[2],
        "state": "standby",
    },
]

_QUANTUM_PAIRS: list[tuple] = [(0, 1, 0.99), (1, 2, 0.95), (2, 3, 0.92), (3, 4, 0.89)]

_QUALITY_MAP: dict[str, tuple] = {
    "6DoF": ("volumetric_h265", 4.0),
    "4K": ("hevc_4k", 0.6),
    "1080p": ("avc_1080p", 0.2),
    "720p": ("avc_720p", 0.1),
}


@dataclass
class NetworkConfig:
    veto_threshold: float = 0.85
    tick_interval: float = 2.0
    node_defs: list[dict] = field(default_factory=lambda: [dict(n) for n in _NODES])
    quantum_pairs: list[tuple] = field(default_factory=lambda: list(_QUANTUM_PAIRS))


@dataclass
class Stream:
    stream_id: str
    active_nodes: list[int]
    latency_ms: float
    bandwidth_gbps: float
    codec: str
    encrypted: bool = True


@dataclass
class NetworkMetrics:
    active_nodes: int = 0
    avg_latency_ms: float = 0.0
    uptime_s: float = 0.0
    bandwidth_gbps: float = 0.0


class NetworkOrchestrator:
    """Orchestrates the 6G/LEO/INC + Quantum Mesh connectivity substrate (v98 profile)."""

    def __init__(self, config: NetworkConfig | None = None):
        self.config = config or NetworkConfig()
        self._nodes: list[dict] = [dict(n) for n in self.config.node_defs]
        self._pairs: list[tuple] = [(a, b, f) for a, b, f in self.config.quantum_pairs]
        self.metrics = NetworkMetrics()
        self._started = False
        self._lock = threading.Lock()
        self._tick: threading.Thread | None = None
        self._stop = threading.Event()
        self._boot = time.time()

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
            self._stop.clear()
            self._recompute()
            self._tick = threading.Thread(target=self._monitor, daemon=True)
            self._tick.start()

    def shutdown(self) -> None:
        with self._lock:
            self._stop.set()
            self._started = False
        if self._tick is not None:
            self._tick.join(timeout=2.0)
            self._tick = None

    def _monitor(self) -> None:
        while not self._stop.is_set():
            time.sleep(self.config.tick_interval)
            with self._lock:
                self._recompute()

    def _alpha(self) -> float:
        active = [n for n in self._nodes if n["state"] == "active"]
        if not active:
            return 1.0
        avg_lat = sum(n["latency_ms"] for n in active) / len(active)
        return min(1.0, avg_lat / 100.0 * 0.4 + 0.3)

    def _recompute(self) -> None:
        active = [n for n in self._nodes if n["state"] == "active"]
        if active:
            avg_lat = sum(n["latency_ms"] for n in active) / len(active)
            bw = sum(n["bandwidth_gbps"] for n in active)
        else:
            avg_lat = 0.0
            bw = 0.0
        self.metrics.active_nodes = len(active)
        self.metrics.avg_latency_ms = avg_lat
        self.metrics.bandwidth_gbps = bw
        self.metrics.uptime_s = time.time() - self._boot

    def _quantum_health(self) -> dict:
        alpha = self._alpha()
        fidelities = [f for _, _, f in self._pairs]
        optimal = sum(fidelities) / len(fidelities)
        fidelity = optimal * (1.0 - 0.25 * alpha)
        status = "coherent" if fidelity >= 0.8 else "decoherent"
        return {
            "status": status,
            "fidelity": round(fidelity, 4),
            "pairs": [{"nodes": [a, b], "fidelity": f} for a, b, f in self._pairs],
            "alpha_network": round(alpha, 4),
        }

    def get_quantum_health(self) -> dict:
        with self._lock:
            return self._quantum_health()

    def get_health(self) -> dict:
        with self._lock:
            alpha = self._alpha()
            q = self._quantum_health()
            return {
                "status": "online" if self.metrics.active_nodes > 0 else "offline",
                "topology": "6G/LEO/INC + Quantum Mesh",
                "active_nodes": self.metrics.active_nodes,
                "avg_latency_ms": round(self.metrics.avg_latency_ms, 1),
                "bandwidth_gbps": round(self.metrics.bandwidth_gbps, 2),
                "alpha_network": round(alpha, 4),
                "veto_threshold": self.config.veto_threshold,
                "veto_armed": alpha >= self.config.veto_threshold,
                "quantum": q,
            }

    def route_holographic_stream(self, content: str = "", quality: str = "6DoF") -> Stream:
        codec, bandwidth = _QUALITY_MAP.get(quality, _QUALITY_MAP["6DoF"])
        with self._lock:
            active = sorted(
                [n for n in self._nodes if n["state"] == "active"],
                key=lambda n: n["latency_ms"],
            )
            if not active:
                return Stream(
                    stream_id="strm-none",
                    active_nodes=[],
                    latency_ms=0.0,
                    bandwidth_gbps=0.0,
                    codec=codec,
                )
            chosen: list[dict] = []
            acc_bw = 0.0
            for node in active:
                chosen.append(node)
                acc_bw += node["bandwidth_gbps"]
                if acc_bw >= bandwidth:
                    break
            latency = max(n["latency_ms"] for n in chosen) + 0.5
            digest = hashlib.sha256(f"{content}|{quality}".encode()).hexdigest()
            stream_id = f"strm-{digest[:8]}"
            return Stream(
                stream_id=stream_id,
                active_nodes=[n["id"] for n in chosen],
                latency_ms=round(latency, 1),
                bandwidth_gbps=round(min(acc_bw, bandwidth), 2),
                codec=codec,
            )


@dataclass
class SimulatedNetworkConfig:
    """Configuração da rede simulada (v145 profile)."""

    interface: str = "cathedral0"
    ip: str = "10.0.0.1"
    mode: str = "simulated"
    channel: str = "6G-1"
    max_queue: int = 1000


class SimulatedNetworkOrchestrator:
    """Orquestrador de rede com fila de mensagens thread-safe (v145 profile)."""

    def __init__(self, config: SimulatedNetworkConfig | None = None):
        self.config = config or SimulatedNetworkConfig()
        self._running = False
        self._lock = threading.Lock()
        self._queue: list[dict] = []
        self._sent: list[dict] = []

    def start(self) -> dict:
        with self._lock:
            self._running = True
            state = self._snapshot()
            self._sent.append({"kind": "ifup", **state, "ts": time.time()})
            return state

    def shutdown(self) -> dict:
        with self._lock:
            self._running = False
            state = self._snapshot()
            self._sent.append({"kind": "ifdown", **state, "ts": time.time()})
            return state

    def is_running(self) -> bool:
        return self._running

    def send(self, destination: str, payload: dict) -> dict:
        msg = {
            "destination": destination,
            "payload": payload,
            "timestamp": time.time(),
            "queued": self._running,
        }
        with self._lock:
            if self._running and len(self._queue) < self.config.max_queue:
                self._queue.append(msg)
                return {"status": "queued", "message": msg}
            return {"status": "rejected_or_offline", "message": msg}

    def drain(self) -> list[dict]:
        with self._lock:
            msgs = self._queue
            self._queue = []
            self._sent.extend(msgs)
            return msgs

    def _snapshot(self) -> dict:
        return {
            "interface": self.config.interface,
            "ip": self.config.ip,
            "mode": self.config.mode,
            "channel": self.config.channel,
            "running": self._running,
            "queue_len": len(self._queue),
            "sent": len(self._sent),
        }

    def status(self) -> dict:
        return self._snapshot()
