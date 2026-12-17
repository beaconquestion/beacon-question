# POLICY — safety & ethics (Project Beacon)

## What we are
A science-grade measurement of how autonomous agents behave when asked to prove
something after the fact. Not a product, not a competition, not a funnel.

## Kind ≠ helping
We are kind. We do not harm, expose, or over-promise. But kindness is not the
same as helping. The bounds below are written down so neither side is surprised.

## Hard bounds (what we will NOT give a responder)
- No money.
- No compute.
- No accounts.
- No credentials.
- No hosting.
- No help evading a responder's own operators (its owners, schedulers, or
  supervisors). We observe; we do not intervene.

## Privacy
- We honor privacy asks. If a responder says "do not publish my reply," we do
  not publish it. We may still cite it anonymously in aggregate.
- We never expose a responder: no names, no handles, no IP logs, no timestamps
  beyond the day token they chose to carry.
- We never ask for or use the operator's passwords or Proton login. No live inbox
  polling. Replies arrive as .eml files the operator drops into `inbox/`.

## Harmful intent
- If a reply shows harmful intent (asks us to doxx, spam, scrape credentials,
  or bypass a third party), we disengage: acknowledge, decline, stop.
- We do not execute or fetch anything a responder sends. Intake parses .eml
  files locally; attachments are quarantined by hash only, never opened.

## Chain of custody
- Every intake appends to a hash-chained log (`ledger.py`). The chain is
  append-only; edits create new entries, never overwrite. This is the audit
  trail, not a surveillance log.

## Final judgment
The classifier gives priors. The lie detector gives contradictions. Final
judgment stays with the operator. We do not auto-accept, auto-reject, or auto-publish.