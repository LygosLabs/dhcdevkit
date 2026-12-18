# Local DHC oracle

Experimental HTTP service for synthetic SHRINCSnet regtest events. An administrator
supplies the menu and final outcome. This service has no market feed, timelock
policy, pricing model or knowledge of a contract's parties or payouts. Use public
synthetic labels and fresh random event IDs only.

The service depends directly on the sibling `../hdk` crate. Responses use its
native JSON types. The file-based `hdk-oracle` CLI has separate state and remains
independent.

## Disposable lab

From this directory on Linux with Rust, Bash, curl, OpenSSL and a local Docker
engine with the `postgres:17` image already cached, run

```bash
./scripts/with-service.sh cargo test --locked
./scripts/with-service.sh bash -c 'curl -fsS "$DHC_URL/v1/key"'
```

The runner takes a command and its arguments, preserving the calling directory.
It builds the server and launches an unprivileged PostgreSQL container with
networking disabled. A private Unix socket and the data directory live under
`target/`. Use a short checkout path so the socket path fits the Linux limit.
The server binds a free loopback port. On exit, the runner stops both processes
and deletes that lab's data. Each invocation generates a fresh identity.

The command inherits `DHC_URL` (base URL without `/v1`), `DHC_PORT`,
`DHC_ADMIN_TOKEN`, `DHC_PUBLIC_KEY` (96 hex characters) and
`DHC_TEST_DATABASE_URL` for the test suite. The runner gets the fixture key
from the service on first contact. Use this bootstrap only for disposable labs.
Run trusted local commands only, since they have full access to the fixture.

## Manual startup

From this directory, use a current Rust toolchain and a dedicated local PostgreSQL
database. The first launch creates tables and generates a new signing seed and
opening key. For example, with PostgreSQL 17 server tools on PATH, run the
following as an ordinary user in Bash. Keep this shell open.

```bash
umask 077
lab=$(mktemp -d)
initdb -D "$lab/db" -U oracle --auth-local=trust --auth-host=reject
pg_ctl -D "$lab/db" -l "$lab/log" -o "-k $lab -h ''" -w start
export DHC_DATABASE_URL="postgresql://oracle@localhost/postgres?host=$lab"
export DHC_ADMIN_TOKEN="$(openssl rand -hex 32)"
cargo build --locked
target/debug/dhc-oracle &
server=$!
```

The service prints its loopback URL when ready. It binds only to 127.0.0.1.
Set `DHC_PORT` to change port 8787, or use 0 to allocate a free port. The token
must contain at least 32 visible ASCII characters. Use a fresh random token for
each experiment. The socket in this example relies on the private directory for
access control. The database URL can also use loopback TCP with local credentials.

```bash
base=http://127.0.0.1:8787/v1
event="$base/events/$(openssl rand -hex 32)"
curl -fsS "$base/key"
curl -fsS -H "Authorization: Bearer $DHC_ADMIN_TOKEN" \
  --json '{"bits":8}' "$event/announcement"
curl -fsS "$event/announcement"
curl -fsS -H "Authorization: Bearer $DHC_ADMIN_TOKEN" \
  --json '{"value":42}' "$event/receipt"
curl -fsS "$event/receipt"
```

To run the integration test, point `DHC_TEST_DATABASE_URL` at a disposable
database. The test starts real HTTP processes on ephemeral ports, races
conflicting submissions, restarts the service and settles signed HDK contracts.
It leaves synthetic records in that database. To reuse the disposable lab above
and then stop it, run

```bash
kill "$server"
wait "$server" || true
DHC_TEST_DATABASE_URL="$DHC_DATABASE_URL" cargo test --locked
pg_ctl -D "$lab/db" -w stop
```

Keep the private lab directory for restarts or discard it with the entire test
identity. Never reuse that identity with a different decision history.

## HTTP contract

Replace `{id}` with 64 hex digits encoding one 32-byte digest. Hex case does
not matter. GET is public. POST requires `Authorization: Bearer <DHC_ADMIN_TOKEN>`
and `Content-Type: application/json`. Successful requests return HTTP 200 and
the raw HDK value for that resource, including on retries.

| Path | Response | POST body |
| --- | --- | --- |
| `/v1/key` | `signing::Key` as a JSON hex string | GET only |
| `/v1/events/{id}/announcement` | `oracle::Announcement` | `{"labels":["left","right"]}` or `{"bits":8}` |
| `/v1/events/{id}/receipt` | `contract::events::Receipt` | `{"label":"left"}` or `{"value":42}` |
| `/v1/exclusive/{id}` | `{"events":[a,b]}` (sorted 64-hex digests) | `{"events":[a,b]}` |
| `/v1/exclusive/{id}/receipt` | `{"event":e,"receipt":Receipt}` | `{"event":e,"label":"left"}` or `{"event":e,"value":42}` |
| `/v1/stages/{id}/announcement` | `{"main":Announcement,"winner":Announcement}` | `{"main":m,"winner":w,"buyers":["buyer-a","buyer-b"]}` |
| `/v1/stages/{id}/receipt` | `{"main":Receipt}` or `{"main":Receipt,"winner":Receipt}` | `{"label":"repay"}` or `{"label":"sell","buyer":"buyer-a"}` |

Enumerated menus contain at least two distinct nonempty strings. Order does
not matter. A receipt opens exactly one label. Numeric menus allow 1 through
63 bits. Values are unsigned JSON integers strictly below 2 to the power of
the announced width. Use an exact integer codec for values beyond the safe
range of JavaScript numbers. The numeric receipt carries one complete HDK
observation at oracle index zero.

An exclusive group (`/v1/exclusive/{id}`) binds two distinct, already-announced
undecided events so PostgreSQL releases at most one opening across the pair
within each registered pair. For pairs A/B and B/C, deciding B closes both.
Deciding A excludes B and still allows C. Exclusion is pairwise. Register the
pair before funding or releasing any opening. Decisions submitted through
either `/v1/exclusive/{id}/receipt` or `/v1/events/{event}/receipt` enforce the
same mutual exclusion lock; deciding one event permanently blocks the partner.
Pre-decided events or events already closed by another decided group cannot be
added to a new exclusive group (`409`).

A decision stage (`/v1/stages/{id}`) pairs two distinct events. Supply a `main` event
with split labels `["repay","sell"]` and a `winner` event with at least two
distinct nonempty buyer labels. The stage announcement response matches
`hdk::ladder::Events` and both underlying announcements are also readable at
`/v1/events/{event}/announcement`. Stage events cannot be decided through
`/v1/events/{event}/receipt` (`409`), cannot be grouped into exclusive pairs
(`409`), and cannot adopt already-decided events (`409`). Deciding `repay`
commits only the `main` opening and leaves the `winner` event permanently
unopened (`404` on `/v1/events/{winner}/receipt`). Deciding `sell` with one
announced `buyer` commits both the `main` `"sell"` opening and that single
`winner` opening atomically in one transaction. Use the event IDs from
[`Policy::event_ids`](../hdk/LADDER.md#ceremony-and-recovery). The service
coordinates releases within a step. The caller must establish that this is
the active step and that the buyer actually won. A signed opening cannot
be withdrawn after a reorg.

- **400** covers invalid IDs, duplicate pair IDs, malformed or ambiguous input
  and choices outside an undecided event or stage's domain.
- **401** means missing or invalid administrative authorization.
- **404** means the announcement, group, stage or decision is absent. Announce
  before grouping or deciding.
- **409** means another menu, group, stage or decision is already pinned to
  that ID, a mutually exclusive partner was decided, an event is already
  decided before grouping, or a stage event was submitted to a single-event
  receipt route.
- **500** indicates an internal failure. After a failed or interrupted write,
  read the public resource or retry the identical request. A database commit
  may have succeeded even if the client received no response.

## Trust and persistence

All cooperating processes must use one trusted, writable PostgreSQL database
with normal durable storage. Startup serializes schema and identity creation.
Advisory transaction locks serialize new announcements, exclusive groups and
stages. Decisions and group/stage bindings lock event rows, exclusive groups
and stages in a fixed canonical order before reading or writing decisions.
Primary keys and check constraints enforce one receipt per event, at most one
decided event per exclusive group, and atomic stage state transitions (`repay`
without a winner or `sell` with one winner). All resources are append-only
through this API.
The service requires PostgreSQL fsync and requests synchronous commit. New
announcements, groups, stages and receipts reach HTTP clients only after commit
succeeds.

HDK signs announcements and verifies them before deriving a new receipt.
Its decision routines require a local directory, so the service gives each
attempt a temporary directory for HDK's file record. PostgreSQL holds the
durable decision across processes. A process crash can leave scratch files
behind. Use a private temporary directory on a local filesystem supporting
locks and fsync.

Anyone with database access can read the unencrypted seeds and derive every
opening. Restoring stale data, cloning the database, editing records or copying
keys can invalidate the single-decision guarantee. Keep this lab isolated.
HTTP is plaintext and the bearer token grants both administrative operations.
Pin the expected public key independently, verify announcements against that
key and the event ID, and validate receipts through HDK before using them.
