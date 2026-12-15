#!/usr/bin/env python3
"""Translate a specified, completed BTC-USD one-minute candle to a local DHC event."""

import argparse
import json
import os
import re
import time
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlencode

MAX_BYTES = 1 << 20
BITS = 32
PERIOD = 60
MAX_AGE = 300
DOMAIN = b"dhc/regtest/coinbase-exchange/BTC-USD/60s/close/usd-cents/u32/v1\0"


def event_id(start):
    if type(start) is not int or not 0 < start < 1 << 63 or start % PERIOD:
        raise ValueError("expected a positive UTC minute boundary in Unix seconds")
    return sha256(DOMAIN + start.to_bytes(8, "big")).hexdigest()


def cents(data, start, now):
    """Accept one complete, recent bucket, never an adjacent observation."""
    event_id(start)
    if not 0 <= now - (start + PERIOD) <= MAX_AGE:
        raise ValueError("incomplete or stale minute")
    if len(data) > MAX_BYTES:
        raise ValueError("too much candle data")
    rows = json.loads(
        data, parse_float=Decimal, parse_int=Decimal, parse_constant=Decimal
    )
    if not isinstance(rows, list) or not 1 <= len(rows) <= 300:
        raise ValueError("expected one to 300 candles")
    found = None
    for row in rows:
        if (
            not isinstance(row, list)
            or len(row) != 6
            or any(not isinstance(v, Decimal) or not v.is_finite() for v in row)
        ):
            raise ValueError("malformed candle")
        at, low, high, opened, closed, volume = row
        if at != start:
            continue
        if found is not None:
            raise ValueError("ambiguous close for this minute")
        if not (0 < low <= opened <= high and low <= closed <= high and volume > 0):
            raise ValueError("inconsistent OHLC prices or volume")
        # Ratio arithmetic detects fractional cents without Decimal context rounding.
        if (
            not Decimal("0.01") <= closed <= Decimal("42949672.95")
            or len(closed.as_tuple().digits) > 48
        ):
            raise ValueError("price outside the 32-bit cents range or too precise")
        numerator, denominator = closed.as_integer_ratio()
        found, fraction = divmod(numerator * 100, denominator)
        if fraction:
            raise ValueError("fractional cent")
    if found is None:
        raise ValueError("missing requested minute")
    return found


def read_response(conn, method, path, data=None, headers=None):
    try:
        conn.request(method, path, data, headers or {})
        r = conn.getresponse()
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status} for {method} {path.split('?')[0]}")
        body = r.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("reply exceeds 1 MiB")
        return body
    finally:
        conn.close()


def download(start):
    def iso(ts):
        return datetime.fromtimestamp(ts, UTC).isoformat()

    query = urlencode(
        {"start": iso(start), "end": iso(start + PERIOD), "granularity": PERIOD}
    )
    return read_response(
        HTTPSConnection("api.exchange.coinbase.com", timeout=10),
        "GET",
        "/products/BTC-USD/candles?" + query,
        headers={"User-Agent": "dhc-regtest-example/1"},
    )


class LocalOracle:
    """Loopback only. The public key must come from a separately trusted record."""

    def __init__(self):
        self.port = int(os.environ["DHC_PORT"])
        self.key = os.environ["DHC_PUBLIC_KEY"]
        self.token = os.environ["DHC_ADMIN_TOKEN"]
        if not 1 <= self.port <= 65535 or not re.fullmatch("[a-f0-9]{96}", self.key):
            raise ValueError("invalid oracle configuration")
        if json.loads(self.request("/v1/key")) != self.key:
            raise ValueError("oracle key differs from local expectation")

    def request(self, path, value=None):
        method, data, headers = "GET", None, {}
        if value is not None:
            method, data = "POST", json.dumps(value)
            headers["Content-Type"] = "application/json"
            headers["Authorization"] = "Bearer " + self.token
        return read_response(
            HTTPConnection("127.0.0.1", self.port, timeout=10),
            method,
            path,
            data,
            headers,
        )

    def event(self, event, item, value=None):
        if not re.fullmatch("[a-f0-9]{64}", event) or item not in (
            "announcement",
            "receipt",
        ):
            raise ValueError("invalid event endpoint")
        return self.request(f"/v1/events/{event}/{item}", value)


def announce(oracle, start, now):
    if now >= start:
        raise ValueError("announce before this bucket starts")
    return json.loads(oracle.event(event_id(start), "announcement", {"bits": BITS}))


def publish(oracle, start, data, now):
    event = event_id(start)
    signed = json.loads(oracle.event(event, "announcement"))
    expected = {f"hdk-bit-v1/{BITS}/{i}/{b}" for i in range(BITS) for b in (0, 1)}
    if set(signed["commitments"]) != expected:
        raise ValueError("the oracle did not announce this measurement width")
    value = cents(data, start, now())
    return json.loads(oracle.event(event, "receipt", {"value": value}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["describe", "announce", "inspect", "publish"]
    )
    parser.add_argument("minute", type=int, help="Unix start of the agreed UTC minute")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--candles", type=Path, help="saved BTC-USD Exchange candle array"
    )
    source.add_argument(
        "--fetch", action="store_true", help="query Coinbase Exchange over HTTPS"
    )
    args = parser.parse_args()
    event = event_id(args.minute)
    if (args.action in ("publish", "inspect")) != bool(args.candles or args.fetch):
        parser.error("inspect and publish require exactly one of --candles or --fetch")
    result = {"eventId": event, "bits": BITS, "start": args.minute}
    if args.action == "announce":
        result["announcement"] = announce(LocalOracle(), args.minute, time.time())
    elif args.action in ("inspect", "publish"):
        if args.fetch:
            data = download(args.minute)
        else:
            with args.candles.open("rb") as f:
                data = f.read(MAX_BYTES + 1)
        value = cents(data, args.minute, time.time())
        result.update(value=value, sourceSha256=sha256(data).hexdigest())
        if args.action == "publish":
            result["receipt"] = publish(LocalOracle(), args.minute, data, time.time)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
