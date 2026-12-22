<!-- See CONTRIBUTING.md. -->

What and why:

Checked with:

- [ ] `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] the end-to-end scenarios the change touches, on `PROXY=ours` and `PROXY=sing-box`
- [ ] a test that fails without the change (for a fix)
- [ ] a line under "Unreleased" in `CHANGELOG.md` (for a user-visible change)
- [ ] the growth explained above (if `binary size` is red; it does not block the merge)
