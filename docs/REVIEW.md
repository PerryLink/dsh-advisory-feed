# Reviewer checklist

> **Merged from [`plugin-advisory-db`](https://github.com/PerryLink/plugin-advisory-db) v0.1.0** (commit `fb44357`) and retained as the reviewer checklist for PADB-format advisory records. The source repository is archived/read-only.

Two reviewers are required for a confirmed advisory. At least one must be independent of the reporter and the
evidence author; the reporter cannot review their own record. In v0.1 there are no confirmed advisories to
review; this checklist is for future real records.

## Record integrity

- [ ] ID format is correct (`PADB-YYYY-NNNN` for real records) and not reused.
- [ ] Status is appropriate. Drafts are never public; fixtures use `FIXTURE-*` and never enter public feeds.
- [ ] `hash` recomputes from the JCS-canonical record; `revision` and `previous_hash` form a valid chain.
- [ ] Retracted records have both `status_reason` and a `tombstone` with a reason and timestamp.
- [ ] `schema_version`, timestamps and required fields are present and internally consistent.

## Subject and scope

- [ ] `subject.name` is an npm plugin package, not the DeepSeek Harness core.
- [ ] Repository/npm URLs are public and belong to the package.
- [ ] `affected` uses valid npm semver ranges. `fixed` versions are exact, and none satisfy an affected range.
- [ ] No "latest is fixed" inference: every fixed version is recorded explicitly.
- [ ] Severity and category are supported by the evidence. CVSS, when present, includes vector, score and
  source.

## Evidence

- [ ] At least one primary evidence item is independently recomputable.
- [ ] URLs resolve, retrieval times are reasonable, and snapshot hashes/licensing are recorded.
- [ ] No whole-advisory copying; the summary is in PADB's own words.
- [ ] CVE/OSV/GHSA references are accurate and not fabricated. No identifier is invented.
- [ ] No private data, email addresses, phone numbers, credentials, tokens, tarballs or binary payloads.
- [ ] No exploit steps, proof-of-concept instructions or operational abuse details.
- [ ] Model-generated speculation is not the only evidence; a human verified the primary sources.

## Disclosure

- [ ] Author notification window (7 natural days, at most 90 days total) and response are recorded.
- [ ] Publication basis is one of `fix_published`, `public_evidence` or `expired_embargo`.
- [ ] A no-fix record states `no_fix_reason`; `expired_embargo` spans at least 90 days.
- [ ] Author statements are linked/attributed, not paraphrased as admissions.
- [ ] Credit entries have roles and consent; reviewers are distinct from the reporter.

## Legal, ethics and conflicts

- [ ] Reviewer conflicts of interest are disclosed and resolved; the reporter did not review.
- [ ] `malicious_package` records and records naming individuals receive a second independent/legal review.
- [ ] Defamation, privacy and source-license checks are complete.
- [ ] No paid removal or paid priority influenced the decision.
- [ ] The record does not claim official DeepSeek status or endorsement.
- [ ] No placeholder/demo content is being presented as real.

## Fixture-specific checks

- [ ] FIXTURE IDs, synthetic titles and `.invalid` URLs are used.
- [ ] Validation was run with `--fixtures`; fixture status is never `confirmed`.
- [ ] Test-only content stays out of `advisories/` and public feed output.

## Outcome

- **Approve** only when every applicable item is checked and the publication gate is met.
- **Request changes** or **reject** when evidence is insufficient; insufficient evidence means no publication.
- **Retract** when a published claim is shown to be unsupported, misattributed or withdrawn; keep the
  tombstone and notify downstream consumers.
