# Governance

> **Merged from [`plugin-advisory-db`](https://github.com/PerryLink/plugin-advisory-db) v0.1.0** (commit `fb44357`) and retained as governance for PADB-format advisory records. The source repository is archived/read-only; this copy is the maintained reference.

Plugin Advisory Database (PADB) is an independent, unofficial project. It is not a DeepSeek channel, a
certification body, a scanner or a vulnerability database. This document describes the rules that would apply
to real advisory records. In v0.1 there are **zero real advisories**; only synthetic fixtures exist.

## Current v0.1 state

- Public namespace `advisories/` is empty. The package ships 0 real records and 3 synthetic fixtures.
- There is no public feed. `feeds/placeholder.json` is empty and `feeds/fixtures/feed.json` is marked
  `fixtures_only`. Neither is a vulnerability feed.
- The package is `private: true` at version `0.0.1`. `validate --strict` exits 1 until a real confirmed
  advisory exists, and `prepublishOnly` runs that check.
- Do not add real advisory data, a real feed, an npm release or a signed release tag until the publication
  gate below is met.

## Identifiers and status

- Real advisory IDs are `PADB-YYYY-NNNN`. The ID encodes the year of first allocation and a sequence number.
- IDs are permanent and never reused, including after retraction or withdrawal.
- Synthetic fixtures use `FIXTURE-NNNN`. A fixture ID can never become a `PADB-*` record, and a `FIXTURE-*`
  record can never have status `confirmed`.
- `draft` records live only in private branches/issues. They are never committed to the public advisory
  namespace, emitted in a feed, or returned by default queries.
- `confirmed` means PADB verified that the record is evidence-backed and publishable. It does **not** mean the
  package author admits the claim.
- `retracted` records stay in the database with a `status_reason` and a `tombstone`. Withdrawing a record does
  not delete history.
- `fixture` records are synthetic examples only.

## Hash, revision and tombstone

- `hash` is SHA-256 over the RFC 8785 (JCS) canonical record with the top-level `hash` field removed.
- Corrections create a new revision: `revision` increments by 1 and `previous_hash` references the prior
  record hash. The public record is never silently rewritten.
- Retraction keeps the record and adds `status_reason` plus a tombstone containing `retracted_at` and
  `reason`. IDs are not reused after retraction.
- `revision` 1 has `previous_hash: null`; later revisions require a valid prior hash.
- Feed generation sorts records by ID and computes a digest over the JCS-canonical advisory array.

## Publication gate

All of the following are required before a public advisory feed or an npm advisory package is released:

1. At least one real, non-fixture `confirmed` advisory.
2. At least one primary evidence reference that is independently recomputable, with its URL, retrieval time,
   snapshot hash where available and source license recorded.
3. A completed author notification window and a recorded publication basis:
   `fix_published`, `public_evidence` or `expired_embargo`.
4. Two distinct reviewers, at least one independent of the reporter and evidence author, with conflicts of
   interest reviewed. The reporter cannot review their own record.
5. Legal/defamation and license checks, especially for `malicious_package` records or records naming
   individuals.
6. Public validation of the final data set with `--strict`, deterministic feed generation, and a documented
   release commit/tag decision.

When the gate is unmet, the project may ship a clearly labelled tooling preview only. It must not ship a feed
that looks public, and it must not imply that the absence of records means plugins are safe.

## Review and conflicts of interest

- Two reviewers are required for `confirmed` records. At least one must be independent of the reporter and
  the evidence author.
- Reviewers disclose conflicts and recuse themselves. The reporter cannot review their own record.
- Reviewer handles are public handles only. No email addresses, private reports or personal data belong in
  public records.
- A reviewer who cannot verify a claim should withhold approval. Insufficient evidence means no publication,
  not a lower bar.

## Corrections and retractions

- Factual errors get a revision within 5 business days of discovery, with a public changelog and an
  opportunity for the author to respond.
- If a claim cannot be substantiated, is misattributed, or is withdrawn after review, it becomes `retracted`.
  The tombstone explains why without repeating unverified allegations.
- Downstream consumers, including the Plugin Evidence Exchange, are notified of retractions. IDs are never
  reused.
- Author rebuttals may be linked or quoted in a record; the author's statement is attributed and licensed
  according to the source.

## Prohibited conduct

- No paid removal, paid priority, or "pay to make an advisory disappear" arrangements.
- No accepting a claim merely because it is repeated, popular, or generated by a model. Model output may
  organize cited primary material only; a human reviewer remains responsible.
- No placeholders, demo records or synthetic fixtures presented as real advisories.
- No private messages, non-public reports, email addresses, phone numbers, tokens or credentials in records.
- No exploit steps, proof-of-concept instructions or malicious tarballs/binaries. No "0 records means safe".
- No claim of official status or endorsement by DeepSeek or Harness, Inc.

## Fixture policy

- Fixtures live only under `fixtures/` and use `FIXTURE-NNNN`.
- Fixture titles and summaries start with an explicit synthetic marker and use `.invalid` URLs.
- A fixture may use `status: "fixture"` or demonstrate a `retracted` fixture with a tombstone.
- Fixture validation requires `--fixtures`; public validation rejects fixture IDs and statuses. Fixture feeds
  are marked `fixtures_only: true` and are never published.
- Fixture evidence is not real evidence and references no real CVE, OSV or GHSA identifier.

## Change control

- Schema or CLI changes require tests and an explicit version decision. Breaking schema changes require a
  schema version bump.
- Contributors sign off commits under DCO and license code under Apache-2.0 and data/documentation under
  CC-BY-4.0. The archived contributing guide is in the
  [plugin-advisory-db repository](https://github.com/PerryLink/plugin-advisory-db/blob/main/CONTRIBUTING.md).
- Force-push to the default branch is not allowed once a public repository exists.
