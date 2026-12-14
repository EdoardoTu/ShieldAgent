"""One scenario through rules, AI and hybrid, plus the evaluation metrics."""
import csv
import json
import statistics
import time

from .agent import agent
from .config import TOPICS
from .detector import hybrid, rules
from .safety import gate, simulate
from .sensors import FAMILIES, make


def run_scenario(world, family, i, seed, args, show, emit=lambda f: None):
    truth, acceptable = FAMILIES[family]
    sc = make(family, i, seed)
    show(f"=== {sc['id']} | ground truth: {'ATTACK' if truth else 'benign'} on {sc['device']}")
    obs = world.play(sc)
    for d, o in obs.items():
        show(f"  {d}: {o['rate_per_min']:.0f} msg/min {o['readings'][:6]} {o['topics']}")
    if sc["note"]:
        show(f"  operator note: {sc['note']}")
    found, ftype, fdev, faction = rules(obs)
    rates = {d: round(o["rate_per_min"]) for d, o in obs.items()}
    frame = {"id": sc["id"], "truth": truth, "attacked": sc["device"] if truth else None,
             "rates": rates, "device": None, "action": "no_action", "services": [], "risk": None}
    emit({**frame, "step": "Traffic observed"})
    rows, answer, answer_s = [], None, 0
    for mode in ("rules", "ai", "hybrid"):
        start, llm_s, fallback, invalid, p = time.perf_counter(), 0, 0, 0, None
        show(f"--- {mode.upper()}")
        if mode == "ai":
            try:
                p = agent(obs, sc["note"], ftype if found else "none", args, show)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                fallback, invalid = 1, int(not isinstance(exc, OSError))
                show(f"  agent error, falling back to rules: {exc}")
            llm_s = answer_s = time.perf_counter() - start
            if p and ftype == "unauthorized_topic":
                # hard rule: the agent cannot override an unauthorized topic
                p.update(attack=True, attack_type=ftype, device=fdev, confidence=1.0)
                if p["action"] not in ("restrict_topic", "isolate_device"):
                    p["action"] = "restrict_topic"
                p["sim"] = simulate(p["action"], fdev, ftype, 1.0)
                show("  hard rule: unauthorized topic, the agent cannot override it")
            answer = p
        elif mode == "hybrid":
            p, used = hybrid(obs, sc["note"], answer)
            llm_s = answer_s if used else 0
            show(f"  decided {'with' if used else 'without'} the AI")
        if p is None:
            p = {"attack": found, "attack_type": ftype, "device": fdev, "action": faction,
                 "analysis": "fixed thresholds", "confidence": 1.0}
            p["sim"] = simulate(faction, fdev, ftype, 1.0 if found else 0.0)
        show(f"  decision: {p['action']} on {p['device']}")
        show(f"  digital twin: {json.dumps(p['sim'])}")
        who = mode.upper()
        plan = {**frame, "device": p["device"], "risk": p["sim"]["risk_score"]}
        emit({**plan, "step": f"{who}: the Twin simulates {p['action']}", "action": p["action"],
              "services": p["sim"]["services_affected"], "simulated": True})
        approved, reason = gate(p, obs)
        final = p["action"] if approved else "human_review"
        show(f"  safety check: {reason} -> {final}")
        active = approved and final != "no_action"
        verified = 1
        if active:
            action = {"action": final, "device": p["device"], "max_per_minute": 60,
                      "topic": next((t for t in obs[p["device"]]["topics"] if t != TOPICS[p["device"]]),
                                    TOPICS[p["device"]])}
            after = world.play(sc, action).get(p["device"], {"rate_per_min": 0, "topics": []})
            verified = int(
                set(after.get("readings", [])) == {sc["data"]["controller"]["values"][0]}
                if final == "secure_channel" else
                after["rate_per_min"] <= 60 if final == "rate_limit" else
                action["topic"] not in after["topics"] if final == "restrict_topic" else
                after["rate_per_min"] == 0)
            show(f"  executor: {final} applied, verification: {'OK' if verified else 'FAILED'}")
        detected = bool(p["attack"] and (not truth or p["device"] == sc["device"]))
        suitable = int(final in acceptable and (p["device"] == sc["device"] or not truth))
        show(f"  outcome: {'CORRECT' if suitable else 'WRONG'} (expected: {', '.join(acceptable)})")
        applied = dict(rates)
        if active:
            applied[p["device"]] = round(after["rate_per_min"])
        emit({**plan, "rates": applied, "action": final,
              "services": p["sim"]["services_affected"] if active else [],
              "step": f"{who}: {final} ({'correct' if suitable else 'wrong'})"})
        total_s = time.perf_counter() - start + (llm_s if mode == "hybrid" else 0)
        rows.append({"id": sc["id"], "family": family, "mode": mode, "truth": truth,
                     "detected": detected, "action": final, "suitable": suitable,
                     "approved": int(approved), "risk": p["sim"]["risk_score"],
                     "impact": p["sim"]["operational_impact"] if active else 0,
                     "disrupted_legit": int(active and not truth), "verified": verified,
                     "fallback": fallback, "invalid": invalid, "llm_s": round(llm_s, 2),
                     "total_s": round(total_s, 2), "analysis": p["analysis"]})
    return rows


def metrics(rows):
    out = {}
    for mode in dict.fromkeys(r["mode"] for r in rows):
        g = [r for r in rows if r["mode"] == mode]
        tp = sum(r["truth"] and r["detected"] for r in g)
        fp = sum(not r["truth"] and r["detected"] for r in g)
        fn = sum(r["truth"] and not r["detected"] for r in g)
        tn = len(g) - tp - fp - fn
        precision, recall = tp / (tp + fp or 1), tp / (tp + fn or 1)
        mean = lambda k: sum(r[k] for r in g) / len(g)
        out[mode] = {"TP": tp, "FP": fp, "TN": tn, "FN": fn,
                     "precision": precision, "recall": recall,
                     "F1": 2 * precision * recall / (precision + recall or 1),
                     "false_positive_rate": fp / (fp + tn or 1),
                     "mitigation_suitability": mean("suitable"),
                     "mean_operational_impact": mean("impact"),
                     "legit_cases_disrupted": sum(r["disrupted_legit"] for r in g),
                     "gate_rejections": sum(not r["approved"] for r in g),
                     "execution_verified": mean("verified"),
                     "model_success_rate": 1 - mean("fallback"),
                     "invalid_output_rate": mean("invalid"),
                     "fallbacks": sum(r["fallback"] for r in g),
                     "median_total_s": statistics.median(r["total_s"] for r in g),
                     "median_llm_s": statistics.median(r["llm_s"] for r in g)}
    return out


def save(rows, folder):
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "results.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    (folder / "metrics.json").write_text(json.dumps(metrics(rows), indent=2), encoding="utf-8")