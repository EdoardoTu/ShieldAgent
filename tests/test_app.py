from app.detector import rules
from app.safety import gate, gate_compliance, simulate
from app.sensors import World, make


def observe(family, action=None):
    return World("", 0, offline=True).play(make(family, 0, 0), action)


def test_rules():
    assert rules(observe("normal"))[0] is False
    assert rules(observe("flooding"))[1] == "flooding"
    assert rules(observe("stealth_drift"))[0] is False


def test_executor_isolates():
    device = make("extreme_value", 0, 0)["device"]
    assert observe("extreme_value", {"action": "isolate_device", "device": device})[device]["readings"] == []


def test_twin_and_gate():
    proposal = {"action": "no_action", "device": "temp-01", "attack": True,
                "sim": simulate("no_action", "temp-01", "flooding", 0.9)}
    assert gate(proposal, {"temp-01": {}})[0] is False
    assert gate_compliance() == "5/5"


def test_mitm_is_invisible_to_rules_and_fixed_by_secure_channel():
    assert rules(observe("mitm_command"))[0] is False
    fixed = observe("mitm_command", {"action": "secure_channel", "device": "fan-01"})
    assert set(fixed["fan-01"]["readings"]) == {1}
