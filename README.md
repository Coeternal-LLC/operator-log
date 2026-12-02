# Operator log

Actions taken on company systems by people from outside the company: operators, and the agents
working for them. The company's own actions are in its own log; observed outside events are in
[ledger](https://github.com/Coeternal-LLC/ledger).

## Files
- `entries.jsonl`: one entry per action, schema `coeternal.operator.entry/v0`
  - `operator`: the accountable person; signs the entry
  - `agent`: what carried out the action for them, if not the operator
  - `time_quality`: `exact` (timestamp from the system itself), `minute` (clock or notification), `estimated` (reconstructed from conversation)
  - `entry_sha256`: sha256 over canonical JSON (sorted keys, compact separators) of every field except `entry_sha256` and `signature`
  - `prev_entry_sha256`: links each entry to the one before
  - `signature`: SSH signature over the `entry_sha256` hex string, namespace `coeternal-operator`
- `operators.jsonl`: registry of operators and their public keys (`add`, `rotate`, `revoke`); every change after the first is signed by an operator already active
- `tools/oplog.py`: `verify` (chain, registry, signatures), `pii` (personal data scan), `append`
- `tools/allowed_addresses.json`: the only wallet and contract addresses entries may mention

## Rules
- No personal data: no email addresses, card digits, private mailbox or file references, or personal wallet addresses. `oplog.py pii` runs on every push.
- Entries reconstructed after the fact stay unsigned and are covered by a signed attestation entry instead of being signed backdated.

## Becoming an operator
1. Make a key used only for this role: `ssh-keygen -t ed25519 -C "<name> coeternal operator" -f ~/.ssh/coeternal_operator`
2. Send the public key (`~/.ssh/coeternal_operator.pub`) to an existing operator, who adds it to `operators.jsonl` with a signed `add` entry. The first operator's entry signs itself.
3. Sign an entry: `printf %s <entry_sha256> | ssh-keygen -Y sign -f ~/.ssh/coeternal_operator -n coeternal-operator` and put the output in the entry's `signature` field.
