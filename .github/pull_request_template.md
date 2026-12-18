**What this changes and why**

**Specification**

- [ ] No protocol change
- [ ] Protocol change, with `docs/PROTOCOL.md` updated (and the test vectors, if an
      encoding or derivation changed)

**Tests**

- [ ] `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test --workspace`
- [ ] `python3 scripts/verify-vectors.py`
- [ ] Program tests (`anchor build && cargo test -p xmr-sol-escrow`), if the program changed
- [ ] End-to-end runs, if the driver or an adapter changed. Which ones:
