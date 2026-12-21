# Service-state contract (synthetic)

`service_state_contract.py` compares two in-memory snapshots for equality. It
validates no implementation and no native behavior.

## Scope

- A snapshot is a mapping of opaque, non-empty string labels to a simple
  state, `active` or `inactive`. Labels carry no meaning to the contract.
- `compare(before, after)` validates both snapshots and reports, sorted by
  label, the labels whose state differs (`changed`), the labels only in
  `before` (`missing`) and the labels only in `after` (`added`).
- `preserves(before, after)` is true when the two snapshots are equal: same
  labels, same states. Label order does not matter.
- `validate(snapshot)` returns a plain copy or raises `SnapshotError`.
- Inputs are never modified, and the result is immutable.

## Out of scope

The module is a detached, pure value check. It does not observe, start, stop
or change any service; it does not read or write files or paths; it has no
ordering, sequencing or lifecycle; and it is not wired into enclos. Nothing
here shows how any real system behaves, and a passing test says nothing about
one.

## Assumptions

- Both snapshots were obtained elsewhere and are given as plain values.
- Equality of labels and states is the whole contract; how a state was
  observed or what it means is outside it.

## Running the tests

Standard library only, deterministic, one focused module:

```sh
python3 -B -m unittest -v prototype/stage3/test_service_state_contract.py
```
