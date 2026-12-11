# Responsible use

## Authorization first

- Test only systems you own or have **written permission** to test.
- Record who authorized the assessment in the project.
- Keep the authorization document. The platform records the acknowledgement but
  it cannot verify permission.
- Respect the engagement window, exclusions and rate limits in the rules of
  engagement.

## Stay inside scope

- Add root URLs that match the permission.
- Add deny rules for anything that must not be touched, even when it is on the
  same host: payment flows, third-party endpoints, admin panels in production.
- Out-of-scope URLs are refused by code, not by memory. Do not edit code or
  database rows to get around a refusal.

## Passive by default

- The crawler uses GET and HEAD only.
- Forms are recorded, never submitted.
- No exploitation, brute force, fuzzing or enumeration of credentials is
  implemented.
- Do not point the tool at public websites to "see what it finds".

## Handle data carefully

- Assessment data can contain personal data and secrets. Keep it in
  `data/`, which is git-ignored.
- Never commit `.env`, database files, HAR captures or evidence artefacts.
- Use the redaction defaults. Prefer local models for sensitive targets.
- Delete assessment data when the engagement ends, if the agreement requires
  it.

## Report honestly

- A candidate is not a vulnerability. Keep `suspected` and
  `needs_validation` labels until there is evidence.
- Never invent a CVE, a proof of concept or impact.
- State limitations: no browser validation, no active exploitation, lexical
  JavaScript analysis.
- Disclose findings to the system owner privately, within the agreed process.

## Law

Unauthorized access to computer systems is a criminal offence in most
jurisdictions. The maintainers of Vulnora-AI accept no liability for misuse.
