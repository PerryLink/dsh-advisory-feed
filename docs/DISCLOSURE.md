# Disclosure policy

> **Merged from [`plugin-advisory-db`](https://github.com/PerryLink/plugin-advisory-db) v0.1.0** (commit `fb44357`) and retained as the disclosure policy for PADB-format advisory records. The separate, feed-specific snapshot policy is [`../DISCLOSURE.md`](../DISCLOSURE.md). This preview has no live intake, no public feed and no real PADB advisory.

This is the intended process for real Plugin Advisory Database records. It is a preview: there is **no live
private intake, no public feed and no real advisory** in v0.1. The rules below describe the bar a future
submission must meet.

## Intake

- Once a public repository exists, reports go through its **GitHub private vulnerability reporting** flow and
  any security contact published there. Never open a public issue with unverified vulnerability claims.
- Until that channel is announced, this preview has no operational intake. Do not send private reports to a
  public issue; see [SECURITY.md](../SECURITY.md).
- Triage within 3 business days. A report that is not plugin-level, is a duplicate, or cannot be verified is
  recorded privately only and is not published.
- Issues about DeepSeek Harness itself, rather than a plugin package, belong to DeepSeek's own security
  channel when available. PADB does not impersonate that channel.

## Evidence

- Every publishable claim maps to at least one item in `evidence[]`.
- A primary evidence item is independently recomputable: a patch commit, an npm/GitHub advisory, an OSV/CVE
  entry, or a reproducible test. Aggregator or summary links alone are not enough.
- Store the URL, retrieval timestamp, snapshot hash where available, and the source license. Summaries are
  written in PADB's own words; do not copy whole third-party advisories.
- Do not run untrusted plugin code during intake. Do not store malicious tarballs or binaries. Do not include
  exploit instructions or proof-of-concept steps.
- Put CVE/OSV/GHSA identifiers in `references`; evidence records the source URL and license.
- A model may organize already-cited primary material, but model-generated speculation is never evidence.
  A human reviewer verifies every claim.

## Author window

- Notify the package maintainer through public channels. Record the channel, timestamp, and the response.
- Allow 7 natural days to respond. A good-faith fix may extend the coordinated window to at most 90 days from
  notification.
- Record `author_response` as `responded`, `no_response`, or `unreachable`. Author statements may be linked
  or quoted with attribution.
- For a malicious package, if the author is unreachable, rely on authoritative registry/GitHub removal or
  CVE/OSV action instead of waiting indefinitely.

## Publication bases

Publish only under one of these recorded bases:

- `fix_published` — a fixed version is published; `fixed` must list it.
- `public_evidence` — an authoritative body or registry has published the issue, or the author has done so.
- `expired_embargo` — 90 days have passed since notification without a fix, and `no_fix_reason` explains the
  situation. The validator checks the 90-day span when timestamps are present.

When `fixed` is empty, the basis must be `public_evidence` or `expired_embargo`, and `no_fix_reason` is
required. Active exploitation or a vendor announcement may justify earlier publication, but the choice must be
recorded and author notification attempted first.

## Review before publication

Publication also requires:

- two reviewers, at least one independent of the reporter and evidence author;
- a check for defamation and licensing issues, especially for named individuals or `malicious_package`
  records;
- severity calibration against the stated evidence;
- no email addresses, phone numbers, tokens, credentials, private messages or non-public reports;
- no exploit steps, PoC description, or fabricated CVE/OSV/GHSA reference.

See [REVIEW.md](REVIEW.md) for the checklist.

## Corrections and retractions

- A factual error is corrected within 5 business days through `revision + 1`, a new `previous_hash`, and a
  public changelog. The author has a right to respond.
- If a claim cannot be confirmed, is misattributed, or should be withdrawn after review, the record becomes
  `retracted` with a tombstone and a reason. The ID is not reused. Downstream projects, including the Plugin
  Evidence Exchange, are notified.
- A retraction notice must not repeat unverified allegations as if they were established facts.
- A withdrawn or retracted advisory is not evidence that the reported behavior did or did not occur.

## Prohibited

- Fabricated, model-guessed or "demo" records passed off as real advisories.
- Importing private reports, private messages, or attachments without consent.
- Placeholder evidence, invented identifiers, or a real CVE taken out of context.
- Publishing an advisory purely because a payment, timeline, or popularity metric demands it.
- Describing a zero-record state as "safe", or acting as an official DeepSeek disclosure channel.

## Fixtures

The synthetic fixtures in this preview are not submissions and are not evidence. They use `FIXTURE-*` IDs,
synthetic titles/summaries and `.invalid` URLs. They never enter a public feed.
