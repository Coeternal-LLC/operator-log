# Operator log

**Moved.** Since Dec 6 2026 this log lives in the company record, [Coeternal-LLC/company-log](https://github.com/Coeternal-LLC/company-log), as the `operator/rachel` chain: these 69 entries were imported there unsigned (each naming its original seq and hash) and are covered by Rachel's signed attestation. New operator entries go there. This repo is kept, unchanged, for its history.

Actions taken on company systems by people from outside the company: operators, and the agents
working for them. The company's own actions are in its own log; observed outside events are in
[ledger](https://github.com/Coeternal-LLC/ledger).

## Files
- `entries.jsonl`: one entry per action, schema `coeternal.operator.entry/v1`
  - `time`: when it happened; `time_quality`: `exact` (from the system itself), `minute` (clock or notification), `estimated` (reconstructed)
  - `recorded_at`: when this entry was written
  - `kind`: `action`, `decision`, `attestation`; decisions are logged only when they set a rule (governance, custody of keys or money, what is public, who the operators are)
  - `operation`: fixed verb (see `VOCAB` in `tools/oplog.py`); `action`: short description, no free text beyond it
  - `operator`: the accountable person, who signs; `agent`: what carried it out for them, if not the operator
  - `system`: what was changed; `via`: the tool or interface used
  - `amount`: money moved or spent, with unit
  - `outcome`: `success`, `failure`, `pending`, `unknown`, `other`, as known when written
  - `basis`: `observed`, `reported`, `inferred`
  - `refers_to`: `{seq, relation}` with relation `corrects`, `abandons`, `supersedes`, `completes`, `reverts`; signed entries never change, so later facts about an entry come in this way, and `oplog.py status` derives each entry's current status
  - `reference`, `source`, `source_id`: what the action produced, and where its time and facts came from
  - `entry_sha256`: sha256 over canonical JSON (sorted keys, compact separators) of every field except `entry_sha256` and `signatures`; `prev_entry_sha256` links entries
  - `signatures`: list of `{alg, public_key, sig}` over the `entry_sha256` hex string
    - `ssh-ed25519`: SSH signature, namespace `coeternal-operator`
    - `slh-dsa-sha2-128s`: FIPS 205 hash-based signature, context `coeternal-operator`; survives a break of elliptic curves
    - a signed entry needs a valid signature for every algorithm the operator has an active key for
- Format history
  - v0 entries (2026-12-02, unsigned) were replaced by v1 before any signature; v0 remains in git history
  - 2026-12-03, before any signature: `signature` became the list `signatures`, so entries can carry more than one algorithm; neither field is hashed, so no entry hash changed
- `operators.jsonl`: registry of operators and their public keys (`add`, `rotate`, `revoke`); every change after the first is signed by an operator already active
- `tools/oplog.py`: `verify` (chain, fields, registry, signatures), `pii` (personal data scan), `status`, `append`, `attach` (add a checked SSH signature)
- `tools/allowed_addresses.json`: the only wallet and contract addresses entries may mention

## Rules
- No personal data: no email addresses, card digits, private mailbox or file references, or personal wallet addresses. `oplog.py pii` runs on every push.
- Entries reconstructed after the fact stay unsigned and are covered by a signed attestation entry instead of being signed backdated.

## Becoming an operator
1. Make a key used only for this role: `ssh-keygen -t ed25519 -C "<name> coeternal operator" -f ~/.ssh/coeternal_operator`
2. Send the public key (`~/.ssh/coeternal_operator.pub`) to an existing operator, who adds it to `operators.jsonl` with a signed `add` entry. The first operator's entry signs itself.
3. Sign an entry: `printf %s <entry_sha256> | ssh-keygen -Y sign -f ~/.ssh/coeternal_operator -n coeternal-operator > sig`, then `python tools/oplog.py attach entry <seq> sig`.
4. Optional, recommended: add an SLH-DSA key (`slh-dsa-sha2-128s <base64>`) through the registry; from then on your entries need both signatures.

Log heads are also anchored by hash with OpenTimestamps (Bitcoin) from the [ledger](https://github.com/Coeternal-LLC/ledger) repo, so the history stays provable even if every signature algorithm breaks.
