# Cloudflare AI Gateway on the Witness record

Put every AI request that goes through a [Cloudflare AI Gateway](https://developers.cloudflare.com/ai-gateway/)
on the Witness's signed, append-only log, and get an alert when something new or unusual shows up.

Once a request is on the Witness log, nobody can quietly edit or delete it afterwards: not an app, not
an admin, not even someone with full access to the Cloudflare account. A changed or shortened log fails
`witness verify-export`.

## Two ways in

| | **poll** (this page) | **serve** (Logpush) |
|---|---|---|
| Direction | The Witness host reads Cloudflare's API. Outbound only | Cloudflare pushes to you. Needs an HTTPS endpoint on the Internet |
| Fits | A home, small office or lab: nothing to expose | A company with a public endpoint |
| Gets | Each request's facts: time, provider, model, status, tokens, cost, the metadata a client attaches | The same, plus the encrypted request and response bodies (recorded as hashes) |
| Plan | AI Gateway is free; logs are stored by Cloudflare (free plan: 100,000 per account, per Cloudflare's limits page) | Logpush |

Both are modes of `harborlight-cf-adapter`. For serve see `docs/stage2/DEPLOYMENT-GUIDE.md`.

## What poll records and when it alerts

It reads the gateway's log every `--every` (default 2 min) and writes one line per AI request to a
Witness [event feed](event-feeds.md), oldest first. Lines use `kind` and `level` as event feeds expect.

| kind | level | when |
|---|---|---|
| `aigw_start` | INFO | first start: it takes in the latest 100 requests and learns the devices, providers and models already in use, without alerts |
| `aigw_request` | INFO | one AI request |
| `aigw_request` | **WARN** | a request from a **device, provider or model not seen before** (`why` names it) |
| `aigw_burst` | WARN | more than `--burst` (60) requests in 10 minutes, at most once an hour |
| `aigw_errors` | WARN | `--errors` (5) or more failed requests in 10 minutes, at most once an hour |
| `aigw_cost` | WARN | the day's cost (UTC) passes `--cost-per-day` (1.00 USD), once a day |
| `aigw_gap` | WARN | more new requests than one read covers (`--max-pages` × 50): the ones in between were **not** recorded |
| `aigw_cannot_read` | **CRITICAL** | Cloudflare refused the token, at most once an hour |
| `aigw_cannot_read` | WARN | the gateway has been unreadable for `--silent` (30 min); requests made meanwhile are recorded when it works again |

**Late logs:** Cloudflare can store a log after newer ones. Every read looks back `--late` (10 min) behind
the newest request already recorded, so a late log is still caught, and each request is recorded once.

**Which device:** the gateway knows only what the client sends. Have each device or app send
`cf-aig-metadata: {"device":"kitchen-tablet"}` with its requests; the feed's `device` comes from
`device` (or `app`, `user`) in that metadata. Without it, `device` is `-`.

**Not recorded:** the prompt and response text (the log-list API does not return it), and requests that
do not go through the gateway. Poll shows what the gateway saw; it is no proof of what a device sent
elsewhere.

## Setup

### 1. Cloudflare (dashboard)
1. **AI → AI Gateway → Create gateway**, e.g. `house`. Keep logging on.
2. **My Profile → API Tokens → Create Token → Custom token**, permission **Account · AI Gateway · Read**,
   limited to your account. Nothing else.
3. Note your **account ID** (Account home, or the URL `dash.cloudflare.com/<account-id>/...`).
4. Optional: turn on **Authenticated Gateway**, so only your own clients can use the gateway.

### 2. The Witness host
```bash
# the token, readable by the poller's user only (the poller refuses a file others can read)
install -m 600 /dev/null /etc/harborlight/aigw.token && nano /etc/harborlight/aigw.token

# create the feed EMPTY before the witness first sees it (a new feed is read from its end)
install -m 640 -o aigw -g witness /dev/null /var/log/harborlight/ai-gateway.jsonl
```
Add the feed to the Witness config and restart the witness:
```json
{ "event_feeds": [ {"path": "/var/log/harborlight/ai-gateway.jsonl", "source": "ai-gateway"} ] }
```
Test the token, then run it:
```bash
harborlight-cf-adapter poll --check --account ACCOUNT_ID --gateway house --token-file /etc/harborlight/aigw.token
# OK gateway "house": 1234 logs stored, newest 2026-12-15T09:04:30Z
```
Example service (run it as its own user, so only it can write as `ai-gateway`):
```ini
[Service]
User=aigw
ExecStart=/usr/local/bin/harborlight-cf-adapter poll --account ACCOUNT_ID --gateway house \
  --token-file /etc/harborlight/aigw.token \
  --feed /var/log/harborlight/ai-gateway.jsonl --state /var/lib/harborlight-aigw/state.json
Restart=on-failure
NoNewPrivileges=yes
```

### 3. Check it
```bash
witness export --source ai-gateway --pubkey HEX --out aigw.json
witness verify-export aigw.json --pubkey HEX
```

## Points to know
- **Retention is Cloudflare's, the record is yours.** If Cloudflare deletes old logs (free-plan limit),
  the Witness copy stays. If logs are deleted in Cloudflare before a read, they were never recorded:
  read often enough (the default 2 min reads up to 1,000 new requests).
- **Down time:** while the host or Cloudflare is down nothing is lost, as long as the gap is within the
  logs Cloudflare still holds and the backlog fits one read; otherwise `aigw_gap` says so.
- **The token** only reads gateway logs. It is never written to the feed or the state file.
- **State file:** the ids already recorded (the last 20,000) and the names learned. Deleting it starts over
  with a new first start (the latest 100 again, which can record some requests a second time).
- Built from Cloudflare's public documentation (List Gateway Logs API, AI Gateway pricing and limits,
  read 2026-12-15). Tested against a fake of that API (`internal/pilot/cfadapter/poll_test.go`), not yet
  against a production account in CI.
