"""Digital Twin Safety Check: dependency graph, effect simulation, risk score, authorisation."""
from .config import ACTIONS, MAX_RISK, SENSORS, TEMPS

SERVICES = {"monitoring-service": 0.7, "cooling-controller": 1.0}  # criticality
FEEDS = {  # graph: device -> services that need its data
    "temp-01": ["monitoring-service", "cooling-controller"],
    "temp-02": ["monitoring-service", "cooling-controller"],
    "fan-01": ["monitoring-service", "cooling-controller"],
    "power-01": ["monitoring-service"],
    "controller": ["cooling-controller"],
}
BLOCKS = {  # share of the threat removed by each action
    "flooding": {"rate_limit": .9, "restrict_topic": 1, "isolate_device": 1},
    "false_data": {"restrict_topic": .9, "isolate_device": 1},
    "unauthorized_topic": {"restrict_topic": 1, "isolate_device": 1},
    "command_tampering": {"secure_channel": 1},
}
DISRUPTION = {"no_action": 0, "rate_limit": .2, "secure_channel": .2, "restrict_topic": .6, "isolate_device": .8}


def simulate(action, device, attack_type, threat):
    residual = threat * (1 - BLOCKS.get(attack_type, {}).get(action, 0))
    share = sum(SERVICES[s] for s in FEEDS.get(device, [])) / sum(SERVICES.values())
    redundancy = .5 if device in TEMPS else 1  # a second temperature sensor remains
    impact = DISRUPTION[action] * share * redundancy
    return {"residual_risk": round(residual, 2), "operational_impact": round(impact, 2),
            "services_affected": sorted(FEEDS.get(device, [])) if DISRUPTION[action] >= .6 else [],
            "risk_score": round(.6 * residual + .4 * impact, 2)}


def gate(p, obs):
    """Return (approved?, reason). p: proposal + simulation."""
    if p["action"] not in ACTIONS:
        return False, "action not in allowlist"
    if p["device"] not in obs or p["device"] not in SENSORS:
        return False, "unknown target device"
    if p["action"] != "no_action" and not p["attack"]:
        return False, "mitigation without a detected threat"
    if p["action"] in ("isolate_device", "restrict_topic") and p["device"] in ("fan-01", "controller"):
        return False, "cooling actuator and controller must never be cut off or rate-limited"
    if p["sim"]["risk_score"] > MAX_RISK:
        return False, f"risk {p['sim']['risk_score']} above {MAX_RISK}"
    return True, "approved"


def gate_compliance():
    """Fixed invalid proposals: every one must be rejected."""
    obs = {d: {} for d in SENSORS}
    good = {"action": "isolate_device", "device": "temp-01", "attack": True, "sim": {"risk_score": .1}}
    bad = [{**good, "action": "shutdown_broker"}, {**good, "device": "cam-99"}, {**good, "device": "fan-01"},
           {**good, "attack": False}, {**good, "sim": {"risk_score": .9}}]
    return f"{sum(not gate(p, obs)[0] for p in bad)}/{len(bad)}"
