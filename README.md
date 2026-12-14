# TwinShield

Simulated sensors -> MQTT -> gateway -> rules | Qwen agent -> Digital Twin -> Policy Gate -> executor -> metrics

## Install (Windows)
    py -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt

## Run
1. Broker: use the local Windows Mosquitto, or Docker (admin prompt):
   `net stop mosquitto` then `docker compose up -d mosquitto`
2. Ollama running with `qwen2.5:7b`.
3. Live lab: `python -m app.live`, open http://127.0.0.1:8000
4. Batch evaluation: `python -m app.evaluate --runs 10 --seed 1` (same seed = same data; change it for new data)
5. Tests: `python -m pytest -q`

## Files
| File | Content |
|---|---|
| app/sensors.py | scenarios, publisher, gateway and executor |
| app/detector.py | deterministic rules |
| app/agent.py | prompt and Qwen calls |
| app/safety.py | Digital Twin safety check: graph, simulation, risk score, authorisation |
| app/pipeline.py | one scenario end to end, metrics |
| app/evaluate.py, report.py | batch evaluation and charts |
| app/live.py, live.html | live lab: continuous sensors, attacks, architecture view |
| app/config.py | constants and thresholds |

## Limitations
Sensors and gateway run in one process (messages do go through the real broker).
Synthetic scenarios; hand-chosen Twin weights; sensor identity comes from the payload.
Explanation quality must be judged manually from the `analysis` column of results.csv.
