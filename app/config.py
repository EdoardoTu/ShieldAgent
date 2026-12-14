"""Shared constants."""
WINDOW = 12.0
TEMPS = ("temp-01", "temp-02")
# device -> the only topic it may publish on
TOPICS = {"temp-01": "sensors/temperature", "temp-02": "sensors/temperature", "fan-01": "sensors/fan",
          "power-01": "sensors/power", "controller": "commands/fan"}
SENSORS = tuple(TOPICS)
ACTIONS = ["no_action", "rate_limit", "restrict_topic", "isolate_device", "secure_channel"]
TYPES = ["none", "flooding", "false_data", "unauthorized_topic", "command_tampering"]
MAX_RISK = 0.40
