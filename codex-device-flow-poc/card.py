"""Software secure element. The pipe never exports upstream credentials."""

import argparse
import http.client
import json
import secrets
import ssl
import sys
import time
from urllib.parse import urlsplit

from wire import (ADVANCE_CLOCK, APPEND, BEGIN, CHUNK, CLOSE, MAX_REQUEST, POLL, READ,
                  REVOKE, SEND, START, STATUS, b64, encode, event, parse_frame,
                  request_summary, unb64)


class Card:
    def __init__(self, upstream, cert, trace_id):
        self.port = urlsplit(upstream).port
        self.tls = ssl.create_default_context(cafile=cert)
        self.trace_id = trace_id
        self.session = None
        self.offset = 0
        self.connection = self.response = None
        self.body = bytearray()

    def log(self, receiver, op, status, rid, **data):
        print(encode(event(self.trace_id, "SE", receiver, op, status, rid, **data)).decode(),
              file=sys.stderr, flush=True)

    def upstream(self, path, rid, payload=None, access=None, body=None):
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=8)
        try:
            connection.connect()
            self.log("模拟上游", "tls.request", "connected", rid, path=path,
                     tls=connection.sock.version(), peer_verified=True,
                     bearer_present=access is not None)
            headers = {"Content-Type": "application/json", "X-Request-Id": rid}
            if access:
                headers["Authorization"] = "Bearer " + access
            connection.request("POST", path, body if body is not None else encode(payload), headers)
            response = connection.getresponse()
            if body is not None and response.status == 200:
                self.connection, self.response = connection, response
                return response.status, {}
            return response.status, json.loads(response.read())
        finally:
            if self.connection is not connection:
                connection.close()

    def close_response(self):
        if self.connection:
            self.connection.close()
        self.connection = self.response = None
        self.body.clear()

    def install(self, payload, rid):
        session = self.session
        session.update(tokens=payload, expires=time.monotonic() + self.offset + payload["expires_in"],
                       state="authorized")
        session.pop("device_code", None)
        self.log("SE", "se.keep_credentials", "authorized", rid, session=session["id"],
                 token_generation=payload["generation"], access_present=True, refresh_present=True)

    def begin(self, rid):
        self.close_response()
        status, data = self.upstream("/device_authorization", rid, {})
        if status != 200:
            raise ValueError("Device authorization failed")
        session_id = "se-" + secrets.token_hex(6)
        self.session = dict(id=session_id, state="pending", device_code=data["device_code"],
                            interval=data["interval"], next_poll=0)
        self.log("SE", "se.keep_device_code", "pending", rid, session=session_id,
                 device_code_present=True)
        return dict(session=session_id, user_code=data["user_code"], state="pending")

    def poll(self, rid):
        session = self.session
        now = time.monotonic()
        if session["state"] == "pending" and now >= session["next_poll"]:
            session["next_poll"] = now + session["interval"]
            status, data = self.upstream("/device_token", rid, {"device_code": session["device_code"]})
            if status == 200:
                self.install(data, rid)
            else:
                session["state"] = {"authorization_pending": "pending", "access_denied": "denied",
                                    "expired_token": "expired"}.get(data["error"], "error")
                if session["state"] != "pending":
                    session.pop("device_code", None)
        return {"state": session["state"]}

    def dispatch(self, ins, args):
        rid = args["request_id"]
        if ins == BEGIN:
            if self.session and self.session.get("tokens"):
                raise ValueError("An authorized session is already active")
            return self.begin(rid)
        session = self.session
        if not session or args.get("session") != session["id"]:
            raise ValueError("Unknown SE session")
        if ins == POLL:
            return self.poll(rid)
        if ins == STATUS:
            return dict(state=session["state"], token_present="tokens" in session)
        if ins == REVOKE:
            if session.get("tokens"):
                status, _ = self.upstream("/revoke", rid,
                                          {"refresh_token": session["tokens"]["refresh_token"]})
                if status != 200:
                    raise ValueError("Upstream revocation failed")
            session.pop("tokens", None)
            session["state"] = "revoked"
            self.close_response()
            self.log("SE", "se.clear_session", "revoked", rid, session=session["id"])
            return {"state": "revoked", "token_present": False}
        if session["state"] != "authorized":
            raise ValueError("SE session is not authorized")
        if ins == ADVANCE_CLOCK:
            self.offset += 3601
            self.log("SE", "test.advance_card_clock", "expired", rid, seconds=3601)
            return {}
        if ins == START:
            self.close_response()
            return {}
        if ins == APPEND:
            chunk = unb64(args["chunk"])
            if len(chunk) > CHUNK or len(self.body) + len(chunk) > MAX_REQUEST:
                raise ValueError("APDU request exceeds limit")
            self.body.extend(chunk)
            return {}
        if ins == SEND:
            self.log("SE", "se.reassemble_json", "ok", rid, **request_summary(self.body))
            if time.monotonic() + self.offset >= session["expires"]:
                status, tokens = self.upstream("/refresh", rid,
                                               {"refresh_token": session["tokens"]["refresh_token"]})
                if status != 200:
                    raise ValueError("Refresh failed")
                self.install(tokens, rid)
            status, _ = self.upstream("/responses", rid, access=session["tokens"]["access_token"],
                                      body=bytes(self.body))
            if status != 200:
                raise ValueError("Model request rejected")
            return {}
        if ins == READ:
            return {"chunk": b64(self.response.read1(CHUNK))}
        if ins == CLOSE:
            self.close_response()
            return {}
        raise ValueError("Unsupported APDU instruction")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("upstream")
    parser.add_argument("cert")
    parser.add_argument("trace_id")
    args = parser.parse_args()
    card = Card(args.upstream, args.cert, args.trace_id)
    for line in sys.stdin.buffer:
        rid = "unknown"
        try:
            ins, payload = parse_frame(bytes.fromhex(line.decode("ascii")))
            rid = payload["request_id"]
            reply = encode(card.dispatch(ins, payload)) + bytes.fromhex("9000")
        except (OSError, ValueError, KeyError, AttributeError) as error:
            # Error text from transports or payload parsers can contain sensitive data.
            card.log("Host", "se.error", "error", rid, error_type=type(error).__name__)
            reply = encode({"error": "Software card rejected the operation"}) + bytes.fromhex("6985")
        print(reply.hex(), flush=True)
    card.close_response()


if __name__ == "__main__":
    main()
