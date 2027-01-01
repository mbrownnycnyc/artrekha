# The intel cycle between ARTREKHA, ANTEX and GTFO

The same text is in all three repositories (`docs/INTEL-CYCLE.md`). Only the last section differs.

Two things flow between the products:

- **Continuous operation.** ANTEX tells GTFO whom to contain and sends its event record; GTFO publishes the signed blocklist. This runs all
  the time and is described elsewhere.
- **The intel cycle**, described here. When one product puts something to use, the others get it as a **draft**: to test it, to
  deceive against it, or to detect it.

## Who tells whom

| Put to use in | The draft goes to | It contains | What makes it active there |
|---|---|---|---|
| ANTEX: a technique in a signed policy with mode `deceive` | ARTREKHA | constraints for a tester, and how a test shows that the technique works | an approver accepts it, then an operator switches the pack on in the steering profile |
| ARTREKHA: a steering pack or a tool profile | ANTEX | how the fleet behaves now, as signals to look for | nothing by itself: a person uses it in a policy, which a second person signs |
| ARTREKHA: a tool profile of a tool that names itself | GTFO | a Sigma rule with samples and framework mapping, in the pack `artrekha-tools` | the normal life of a rule: samples, backtest, verdicts, a second person |

GTFO receives in this cycle and sends nothing. What ARTREKHA took over from ANTEX is not sent back.

## Rules

1. **Nothing activates itself in another product.** Everything arrives as a draft, and the signing and approval of the receiving product stay as they are.
2. **No names.** A draft names a technique, pack or tool. It never holds a target, client, application, engagement, address or person.
3. **Once.** The id of a draft ends in a hash of its content. The same content is sent once, changed content is a new draft, and an accepted
   draft never changes afterwards.
4. **Text from outside is data.** The receiver accepts printable ASCII in known fields, drops the rest and makes the id itself.
5. **A token for this only.** ARTREKHA never holds the ingest token of ANTEX or GTFO: with it a test fleet could signal a fence. In ANTEX its token
   opens the inbox; in GTFO it imports into packs named `artrekha-*`.
6. **An outage loses nothing.** Each sender looks every minute for drafts that were not taken yet. A refused draft is kept with the reason and not repeated.

**Blind tests.** A draft tells the testers what the defenders use. For a test that should be blind, leave the drafts waiting in ARTREKHA until it is over,
or do not set `ANTEX_ARTREKHA_URL`.

## Format `aof-tradecraft-1`

```json
{
  "format": "aof-tradecraft-1",
  "id": "antex:artrekha:technique:tarpit@<12 hex digits>",
  "from": "antex", "to": "artrekha", "status": "draft",
  "ref": "technique:tarpit",
  "title": "...", "summary": "...",
  "constraints": ["for ARTREKHA"], "checks": ["for ARTREKHA"], "signals": ["for ANTEX"]
}
```

`POST /api/tradecraft/inbox` takes it in ANTEX and ARTREKHA. GTFO gets its own format at `POST /api/detections/import`, with the draft id as `origin`.

Packs that people write go the other way around: they start in a tradecraft starter repository, and a person brings them into a product.
The cycle carries what is already in use.

## In ARTREKHA

Code: `server/src/engine/tradecraft.ts`, `server/src/routes/tradecraft.ts`.

| Setting | Meaning |
|---|---|
| `ARTREKHA_ANTEX_URL`, `ARTREKHA_ANTEX_TRADECRAFT_TOKEN` | ANTEX and its `ANTEX_TRADECRAFT_TOKEN`. Both or neither |
| `ARTREKHA_GTFO_URL`, `ARTREKHA_GTFO_TRADECRAFT_TOKEN` | GTFO and its `GTFO_TRADECRAFT_TOKEN`. Both or neither |

- `GET /api/tradecraft` (viewer): what is in use and whether it was sent, and the inbox.
- `POST /api/tradecraft/inbox` (submitter, operator or approver): a draft from ANTEX.
- `POST /api/tradecraft/inbox/review` (approver): `{"id", "decision": "accepted" or "rejected", "note"}`.

Saving the steering profile sends new drafts. The packs that are on by default count as in use. An accepted draft appears under
Enforcement > Steering as "From ANTEX: ..." and is off until an operator switches it on.

- A tool without a default user agent of its own gives GTFO no rule, and neither does curl, which is too common.
- A run hides the tool names, because the tool profiles say so. So a quiet run does not prove that GTFO's rule works. Send the default name once to test it.
- In a contained cell the egress policy blocks the way to ANTEX and GTFO until they are in `CELL_INFRA_ENDPOINTS`. Until then drafts wait.

There is no console screen for the inbox yet: use the API.
