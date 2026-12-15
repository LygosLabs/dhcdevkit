# A BTC-USD observation for the local oracle

The reference adapter takes the closing trade of one completed UTC minute, converts it to integer USD cents and submits one 32-bit observation. It has no loan, threshold, default or maturity logic. Use disposable regtest events only.

Run `./scripts/check-service.sh` from the repository root after `./scripts/check.sh`. It uses a synthetic candle, no market connection and a temporary PostgreSQL database. A one-cent revision must fail with HTTP 409. A separate named event drives a real Offer, Accept and Sign exchange. The read-only DDK companion pins the announcement before the decision and checks the same decision after restart. The verifier compares both independent announcement files and direct service reads, including settlement bytes. No signing keys go into a verifier report.

## Input and timing

The feed uses the [Coinbase Exchange candle schema](https://docs.cdp.coinbase.com/api-reference/exchange-api/rest-api/products/get-product-candles) with product `BTC-USD` and 60-second granularity. Each row contains Unix start time, low, high, open, close and volume. Rows may be out of order. The requested minute must appear exactly once with consistent prices, positive volume and a close exactly representable in cents. A missing minute, fractional cent or stale observation stops publication. A JSON candle file alone cannot authenticate its source or even its product.

The [event ID](feed.py) hashes a versioned domain containing the venue, pair, interval, price field, unit and width followed by the unsigned eight-byte big-endian bucket start. Both parties must agree on these inputs and the oracle's public key before funding. The example uses a five-minute freshness window from the end of the bucket. There is no automatic catch-up, price substitution or network polling.

## Manual operator exercise

Use the [local oracle](../../dhc-oracle/README.md) with independently pinned `DHC_PUBLIC_KEY`, `DHC_PORT` and a disposable `DHC_ADMIN_TOKEN`. Run from this directory. The first two commands select and announce a future minute.

```sh
minute=$(( ($(date +%s) / 60 + 2) * 60 ))
python3 feed.py describe "$minute"
python3 feed.py announce "$minute"
```

After the minute ends, inspect a saved Exchange response. Only `publish` requests release of the irreversible opening.

```sh
python3 feed.py inspect "$minute" --candles candles.json
python3 feed.py publish "$minute" --candles candles.json
```

Replacing `--candles candles.json` with `--fetch` explicitly contacts the public HTTPS endpoint. Two live queries can yield different data. Prefer saving the response and using the same file for review and publication. The printed response hash identifies the supplied bytes and lives outside the oracle protocol. The service authorizes the operator to choose the value and does not verify the feed. Check receipts through HDK against independently authenticated announcements.
