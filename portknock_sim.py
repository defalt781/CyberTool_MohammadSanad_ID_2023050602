#!/usr/bin/env python3
"""
PortKnockSim - محاكاة Port Knocking عبر قراءة أحداث من ملف محاكاة.
تشغيل:
    python portknock_sim.py
يفترض وجود:
    config/knock_sequence.json
    tests/sim_input_1.txt
"""
import json
import csv
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Tuple, Optional, Any

# ---------------- logging setup ----------------
logger = logging.getLogger("PortKnockSim")
logger.setLevel(logging.DEBUG)
ch = logging.StreamHandler()
ch.setLevel(logging.INFO)
fmt = logging.Formatter("[%(levelname)s] %(asctime)s - %(message)s", "%Y-%m-%d %H:%M:%S")
ch.setFormatter(fmt)
logger.addHandler(ch)

# إنشاء مجلد logs إن لم يوجد
os.makedirs("logs", exist_ok=True)


# ---------------- Data classes ----------------
@dataclass
class KnockSequence:
    name: str
    sequence: List[int]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnockSequence":
        if "name" not in data or "ports" not in data:
            raise ValueError("KnockSequence requires 'name' and 'ports'")
        ports = data["ports"]
        if not isinstance(ports, list) or not all(isinstance(p, int) for p in ports):
            raise ValueError("'ports' must be a list of integers")
        return cls(name=data["name"], sequence=ports)


@dataclass
class ClientState:
    ip: str
    # list of tuples: (port, timestamp)
    port_events: List[Tuple[int, datetime]] = field(default_factory=list)
    attempts: int = 0

    def reset(self):
        self.port_events.clear()
        self.attempts = 0

    def add_port(self, port: int, timestamp: datetime):
        self.port_events.append((port, timestamp))


# ---------------- Server class ----------------
class PortKnockServer:
    def __init__(self, config_path: str = "config/knock_sequence.json"):
        self.config_path = config_path
        self.config: Dict[str, Any] = {}
        self.sequences: List[KnockSequence] = []
        self.client_states: Dict[str, ClientState] = {}
        self.timeout_seconds: int = 10
        self.max_retries: int = 5
        self.action_config: Dict[str, Any] = {}
        self.results_csv = "logs/results.csv"
        self.load_config(self.config_path)

    def load_config(self, path: str):
        logger.info("Loading config from %s", path)
        try:
            with open(path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            logger.error("Failed to load config: %s", e)
            raise

        # load sequences
        seqs = cfg.get("sequences", [])
        self.sequences = []
        for s in seqs:
            try:
                self.sequences.append(KnockSequence.from_dict(s))
            except ValueError as ve:
                logger.warning("Skipping invalid sequence entry: %s", ve)

        self.timeout_seconds = int(cfg.get("timeout_seconds", self.timeout_seconds))
        self.max_retries = int(cfg.get("max_retries", self.max_retries))
        self.action_config = cfg.get("action", {"type": "log", "message": "ACCESS_GRANTED_FOR_{ip}"})
        self.config = cfg
        logger.info("Config loaded: %d sequences, timeout=%ds, max_retries=%d",
                    len(self.sequences), self.timeout_seconds, self.max_retries)

        # ensure results CSV exists with header
        if not os.path.exists(self.results_csv):
            with open(self.results_csv, "w", newline="", encoding="utf-8") as csvf:
                writer = csv.writer(csvf)
                writer.writerow(["timestamp_utc", "ip", "sequence", "result", "details"])

    def start_listening(self, simulate_events_file: Optional[str] = "tests/sim_input_1.txt"):
        logger.info("Starting (simulation mode=%s)", bool(simulate_events_file))
        if simulate_events_file:
            self._run_simulation(simulate_events_file)
        else:
            logger.error("Real network listening not implemented in this version.")
            raise NotImplementedError("Network mode not implemented. Use simulation file.")

    def _parse_timestamp(self, ts_str: str) -> datetime:
        # Accept ISO with Z or offset; treat Z as UTC
        try:
            if ts_str.endswith("Z"):
                return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).astimezone(timezone.utc)
            return datetime.fromisoformat(ts_str).astimezone(timezone.utc)
        except Exception:
            # Fallback: try naive parse
            return datetime.fromisoformat(ts_str)

    def _run_simulation(self, events_path: str):
        logger.info("Reading simulation events from %s", events_path)
        try:
            with open(events_path, "r", encoding="utf-8") as f:
                for lineno, line in enumerate(f, start=1):
                    raw = line.strip()
                    if not raw or raw.startswith("#"):
                        continue
                    parts = [p.strip() for p in raw.split(",")]
                    if len(parts) < 4:
                        logger.warning("Malformed line %d: %s", lineno, raw)
                        continue
                    ts_str, src_ip, port_str, protocol = parts[:4]
                    try:
                        timestamp = self._parse_timestamp(ts_str)
                        port = int(port_str)
                    except Exception as e:
                        logger.warning("Bad data at line %d: %s (%s)", lineno, raw, e)
                        continue

                    # handle event
                    self.handle_packet(src_ip, port, protocol, timestamp)
        except FileNotFoundError:
            logger.error("Simulation file not found: %s", events_path)
            raise
        logger.info("Simulation completed.")

    def handle_packet(self, src_ip: str, dst_port: int, protocol: str, timestamp: datetime):
        # validate port
        if not (1 <= dst_port <= 65535):
            logger.warning("Invalid port %s from %s; ignored", dst_port, src_ip)
            return

        # get or create client state
        state = self.client_states.get(src_ip)
        if state is None:
            state = ClientState(ip=src_ip)
            self.client_states[src_ip] = state

        # prune old events beyond a safe window (optional): keep recent events only
        # not strictly necessary but prevents unbounded growth
        # here we keep events within 5 * timeout_seconds as a simple policy
        threshold = timestamp.timestamp() - (5 * self.timeout_seconds)
        state.port_events = [(p, ts) for (p, ts) in state.port_events if ts.timestamp() >= threshold]

        # add this event
        state.add_port(dst_port, timestamp)
        logger.debug("Event: %s %s -> port %d at %s", src_ip, protocol, dst_port, timestamp.isoformat())

        # check sequences
        matched_seq = None
        for seq in self.sequences:
            if self.check_sequence(state, seq):
                matched_seq = seq
                break

        if matched_seq:
            logger.info("Sequence '%s' matched for %s", matched_seq.name, src_ip)
            try:
                self.trigger_action(src_ip, matched_seq.name)
            finally:
                state.reset()
        else:
            # if too many events stored or bad attempts, handle attempts
            max_expected = max((len(s.sequence) for s in self.sequences), default=0)
            if len(state.port_events) > max_expected:
                state.attempts += 1
                # keep only the last max_expected events (sliding window)
                state.port_events = state.port_events[-max_expected:]
                logger.debug("Trimmed events for %s, attempts=%d", src_ip, state.attempts)
                if state.attempts >= self.max_retries:
                    logger.warning("Max retries reached for %s - resetting state", src_ip)
                    state.reset()

    def check_sequence(self, client_state: ClientState, sequence: KnockSequence) -> bool:
        seq = sequence.sequence
        n = len(seq)
        if n == 0:
            return False
        if len(client_state.port_events) < n:
            return False

        # Compare the last n events' ports to sequence (exact order)
        tail = client_state.port_events[-n:]
        ports_tail = [p for (p, ts) in tail]
        if ports_tail != seq:
            return False

        # time check: from first matched event to last matched event must be <= timeout_seconds
        ts_start = tail[0][1]
        ts_end = tail[-1][1]
        elapsed = (ts_end - ts_start).total_seconds()
        if elapsed > self.timeout_seconds:
            logger.debug("Sequence matched by ports but time %s > timeout %ds for %s",
                         elapsed, self.timeout_seconds, client_state.ip)
            return False

        return True

    def trigger_action(self, client_ip: str, sequence_name: str):
        typ = self.action_config.get("type", "log")
        if typ == "log":
            tpl = self.action_config.get("message", "ACCESS_GRANTED_FOR_{ip}")
            msg = tpl.replace("{ip}", client_ip).replace("{sequence}", sequence_name)
            logger.info(msg)
            self.save_log(client_ip, sequence_name, "GRANTED", msg)
        elif typ == "script":
            script = self.action_config.get("script_path")
            logger.info("Would run script '%s' for %s (execution disabled in sim).", script, client_ip)
            self.save_log(client_ip, sequence_name, "GRANTED_SCRIPT", f"script={script}")
        else:
            logger.warning("Unknown action type '%s' in config", typ)
            self.save_log(client_ip, sequence_name, "UNKNOWN_ACTION", f"type={typ}")

    def save_log(self, client_ip: str, sequence_name: str, result: str, details: str = ""):
        row = [datetime.utcnow().replace(tzinfo=timezone.utc).isoformat(), client_ip, sequence_name, result, details]
        try:
            with open(self.results_csv, "a", newline="", encoding="utf-8") as csvf:
                writer = csv.writer(csvf)
                writer.writerow(row)
        except Exception as e:
            logger.error("Failed to write results CSV: %s", e)


# ---------------- main ----------------
if __name__ == "__main__":
    server = PortKnockServer(config_path="config/knock_sequence.json")
    # ملف المحاكاة الافتراضي:
    server.start_listening(simulate_events_file="tests/sim_input_2.txt")
