"""PNG charts from a results folder: python -m app.charts runs/<folder>"""
import csv
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def make_charts(folder):
    folder = Path(folder)
    rows = list(csv.DictReader((folder / "results.csv").open(encoding="utf-8-sig")))
    summary = json.loads((folder / "metrics.json").read_text(encoding="utf-8"))
    out = folder / "charts"
    out.mkdir(exist_ok=True)
    modes = list(summary)
    families = list(dict.fromkeys(r["family"] for r in rows))
    warning = f"  (AI fallbacks: {summary['ai']['fallbacks']})" if summary["ai"]["fallbacks"] else ""

    def bars(name, title, labels, values, ylabel="value (0-1)"):
        fig, ax = plt.subplots(figsize=(11, 5))
        n = len(modes)
        width = .8 / n
        for i, mode in enumerate(modes):
            x = [k + (i - (n - 1) / 2) * width for k in range(len(labels))]
            ax.bar_label(ax.bar(x, values[mode], width, label=mode), fmt="%.2g", fontsize=7)
        ax.set_xticks(range(len(labels)), labels, rotation=20, ha="right")
        ax.set_ylabel(ylabel)
        ax.set_title(title + warning)
        ax.legend()
        fig.tight_layout()
        fig.savefig(out / name, dpi=150)
        plt.close(fig)

    def share(mode, family, key):
        group = [r for r in rows if r["mode"] == mode and r["family"] == family]
        return sum(int(r[key]) if key != "detected" else r[key] == "True" for r in group) / len(group)

    keys = ["precision", "recall", "F1", "false_positive_rate", "mitigation_suitability"]
    bars("1_metrics.png", "Detection and mitigation", keys, {m: [summary[m][k] for k in keys] for m in modes})
    bars("2_detected_by_scenario.png", "Share flagged as attack (on normal and legit_event: false alarms)",
         families, {m: [share(m, f, "detected") for f in families] for m in modes})
    bars("3_suitable_action.png", "Suitable action per scenario",
         families, {m: [share(m, f, "suitable") for f in families] for m in modes})
    keys = ["TP", "FP", "TN", "FN"]
    bars("4_confusion.png", "Confusion matrix counts", keys, {m: [summary[m][k] for k in keys] for m in modes}, "scenarios")
    actions = ["no_action", "rate_limit", "restrict_topic", "isolate_device", "secure_channel", "human_review"]
    bars("5_actions.png", "Final actions", actions,
         {m: [sum(r["mode"] == m and r["action"] == a for r in rows) for a in actions] for m in modes}, "scenarios")
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.boxplot([[float(r["total_s"]) for r in rows if r["mode"] == m] for m in modes])
    ax.set_xticks(range(1, len(modes) + 1), modes)
    ax.set_ylabel("seconds")
    ax.set_title("Latency per scenario")
    fig.savefig(out / "6_latency.png", dpi=150)
    plt.close(fig)
    print(f"Charts saved in {out.resolve()}")


if __name__ == "__main__":
    make_charts(sys.argv[1])
