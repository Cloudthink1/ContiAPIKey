"""The software card uses length-checked APDUs carried as hex lines."""

import base64
import hashlib
import json
import time

BEGIN, POLL, STATUS, REVOKE, ADVANCE_CLOCK = range(0x10, 0x15)
START, APPEND, SEND, READ, CLOSE = range(0x20, 0x25)
CHUNK = 1024
MAX_FRAME = 8192
MAX_REQUEST = 1024 * 1024
DEVICE_TTL = 600
PROMPTS = (
    "Reply only with DEVICE_FLOW_POC_OK (round 1)",
    "Reply only with DEVICE_FLOW_POC_OK (round 2)",
)
MARKER = "DEVICE_FLOW_POC_OK"


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    return base64.b64decode(value, validate=True)


def event(trace_id, sender, receiver, operation, status, request_id, **data):
    return dict(time_ns=time.time_ns(), trace_id=trace_id, request_id=request_id,
                sender=sender, receiver=receiver, operation=operation, status=status, data=data)


def request_summary(body):
    payload = json.loads(body)
    inputs = payload.get("input", [])
    if isinstance(inputs, str):
        texts = [inputs]
    else:
        texts = [part.get("text") for message in inputs if message.get("role") == "user"
                 for part in message.get("content", []) if isinstance(part, dict)]
    return dict(bytes=len(body), sha256=hashlib.sha256(body).hexdigest(),
                model=payload.get("model"), test_message=next((t for t in texts if t in PROMPTS), None))


def frame(ins, payload):
    body = encode(payload)
    if len(body) > MAX_FRAME:
        raise ValueError("APDU payload exceeds limit")
    return bytes((0x80, ins, 0, 0, 0)) + len(body).to_bytes(2, "big") + body


def parse_frame(data):
    if (len(data) < 7 or data[0] != 0x80 or data[2:5] != bytes(3)
            or int.from_bytes(data[5:7], "big") != len(data) - 7
            or len(data) - 7 > MAX_FRAME):
        raise ValueError("Invalid APDU")
    return data[1], json.loads(data[7:])
