"""Deterministic rules (baseline) and the hybrid decision (rules + AI)."""
from .config import SENSORS, TEMPS, TOPICS
from .safety import simulate


def rules(obs):
    """Fixed checks -> (anomaly?, type, device, action).

    Deliberately blind on: slow_flooding (rate <= 120), stealth_drift
    (range 10-32, no change check), frozen_sensor (no constant check).
    The AI is expected to catch those; everything below is clearly
    deterministic.
    """
    for d, o in obs.items():
        if any(t != TOPICS[d] for t in o["topics"]):
            return True, "unauthorized_topic", d, "restrict_topic"
    for d, o in obs.items():
        if o["rate_per_min"] > 120:
            return True, "flooding", d, "rate_limit"
    last = {d: o["readings"][-1] for d, o in obs.items() if o["readings"]}
    if {"controller", "fan-01"} <= last.keys() and last["controller"] != last["fan-01"]:
        return True, "command_tampering", "fan-01", "secure_channel"
    if {"fan-01", "power-01"} <= last.keys() and (last["power-01"] > 20) != bool(last["fan-01"]):
        return True, "false_data", "power-01", "isolate_device"
    for d in TEMPS:
        v = obs.get(d, {}).get("readings", [])
        if v and (max(v) > 32 or min(v) < 10 or len(set(v)) == 1):
            return True, "false_data", d, "isolate_device"
    return False, "none", SENSORS[0], "no_action"


def hybrid(obs, note, ai):
    found, kind, device, action = rules(obs)
    if not found:
        # Safety nets: applicano a prescindere dallo stato dell'AI.
        # Se l'AI e' None (timeout), le regole non vedono nulla, ma queste
        # condizioni deterministiche colgono comunque l'attacco.
        # 1) rate > 80 -> flooding
        for d in TEMPS:
            if obs.get(d, {}).get("rate_per_min", 0) > 80:
                return {"attack": True, "attack_type": "flooding", "device": d,
                        "action": "rate_limit", "confidence": 0.7,
                        "analysis": f"rate {round(obs[d]['rate_per_min'])} > 80 on {d}",
                        "sim": simulate("rate_limit", d, "flooding", 0.7)}, False
        # 2) physics contradiction (fan ON + temp sale, o fan OFF + temp scende)
        fan_on = bool(obs.get("fan-01", {}).get("readings", [0])[-1])
        for d in TEMPS:
            v = obs.get(d, {}).get("readings", [])
            if not v:
                continue
            change = v[-1] - v[0]
            if (change > 1.5 and fan_on) or (change < -1.5 and not fan_on):
                return {"attack": True, "attack_type": "false_data", "device": d,
                        "action": "isolate_device", "confidence": 0.6,
                        "analysis": f"physics violation on {d}: "
                                    f"{'fan ON but temp rises' if fan_on else 'fan OFF but temp drops'}",
                        "sim": simulate("isolate_device", d, "false_data", 0.6)}, False
        # 3) se l'AI e' disponibile, usa la sua proposta (con note-mismatch check)
        if ai:
            for d in TEMPS:
                v = obs.get(d, {}).get("readings", [])
                suspicious = bool(v) and (len(set(v)) == 1 or abs(v[-1] - v[0]) > 1.5)
                if suspicious and ai.get("note_ok") and ai.get("note_device") != d:
                    return {"attack": True, "attack_type": "false_data", "device": d,
                            "action": "isolate_device", "confidence": 0.6,
                            "analysis": f"note mismatch: anomaly on {d}, note on {ai.get('note_device')}",
                            "sim": simulate("isolate_device", d, "false_data", 0.6)}, False
            return dict(ai), True
    impossible = any(v > 50 for d in TEMPS for v in obs.get(d, {}).get("readings", []))
    excusable = kind == "flooding" or (kind == "false_data" and device in TEMPS and not impossible)
    used = bool(found and note and ai and excusable)
    if used and ai.get("note_ok") and ai.get("note_device") == device:
        found, kind, action = False, "none", "no_action"
    p = {"attack": found, "attack_type": kind, "device": device, "action": action,
         "confidence": 1.0,
         "analysis": "rule decision" + (", note checked by the AI" if used else "")}
    p["sim"] = simulate(action, device, kind, 1.0 if found else 0.0)
    return p, used