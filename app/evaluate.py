"""Batch evaluation: many scenarios, CSV + JSON + charts."""
import argparse
import time
from pathlib import Path

from .agent import ask
from .pipeline import metrics, run_scenario, save
from .charts import make_charts
from .sensors import FAMILIES, World


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=int, default=10, help="scenarios per family")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--ollama", default="http://localhost:11434")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    # Warm-up: la prima chiamata a Ollama carica il modello in memoria ed è
    # molto più lenta delle successive. La facciamo qui, fuori dal loop, così
    # non viene conteggiata come timeout sul primo scenario.
    try:
        ask([{"role": "user", "content": "ping"}], args)
        print("Ollama warm-up: ok")
    except Exception as exc:
        print(f"Ollama warm-up failed: {exc} (the run will use the rules fallback)")

    world = World(args.host, args.port, args.offline)
    folder = Path("runs") / f"{time.strftime('%Y%m%d-%H%M%S')}-{args.model.replace(':', '-')}"
    show = print if args.verbose else (lambda *_: None)
    rows = []
    for i in range(args.runs):
        for k, family in enumerate(FAMILIES):
            rows += run_scenario(world, family, i, args.seed, args, show)
            save(rows, folder)  # partial results survive an interruption
            print(f"{i * len(FAMILIES) + k + 1}/{args.runs * len(FAMILIES)} {family}")
    make_charts(folder)
    for mode, values in metrics(rows).items():
        print(f"\n{mode}")
        for key, value in values.items():
            print(f"  {key:26}{value:.2f}")
    print(f"\nResults and charts in {folder}")


if __name__ == "__main__":
    main()