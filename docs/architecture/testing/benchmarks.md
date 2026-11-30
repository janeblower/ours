English | [Русский](../../ru/architecture/testing/benchmarks.md)

# Benchmarks: benchlab

Measurements and the core compatibility matrix (**ours**, **sing-box**, **Xray-core**,
**tachyon-core**; `--mode perf` and `--mode compat`) live in the separate repository
[`janeblower/benchlab`](https://github.com/janeblower/benchlab). Clone it next to this checkout (`../benchlab`): it builds ours from
`../ours`, or from `OURS_REPO`. Its `README.md` describes the stand, cases and options; `local/`
holds focused measurements outside the matrix (startup and RSS, UDP CPU per GB, a tproxy gateway
between namespaces).

During measurements do not run builds, Docker or other loads.

## Conditions for a comparable measurement

Final release binaries with recorded SHAs, identical options and topology; a bench without
parallel load; an explicit warm-up; every payload checked; ≥3 alternating pairs,
medians and spread; the process's CPU separately from the host's softirq.
