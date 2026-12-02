# PQ-FS-AKA research artifact

Reference benchmarks, recorded performance data, and the symbolic security
model for a three-message post-quantum authenticated key agreement protocol.

## Benchmarks

Use Python 3.12 on Linux. The full-handshake script uses Linux CPU affinity
and reads processor information from /proc/cpuinfo.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python impl/bench_handshake.py impl/pqaka_bench.py handshake_timings_local.json
```

The published stage-level measurements are in `impl/handshake_timings.json`
(Table 9 and Figures 4–6). The published primitive measurements and modeled
totals are in `impl/pqaka_bench_result.json` (Tables 8 and 11). The original
primitive measurements used pqcrypto 1.0.0. The script in this release uses
the pqcrypto 0.4.0 API, shared with the handshake benchmark.

Run a fresh primitive benchmark in a temporary directory to preserve the
published results:

```sh
run_dir=$(mktemp -d)
cp impl/pqaka_bench.py "$run_dir/"
python "$run_dir/pqaka_bench.py"
```

The default is 2,000 correctness trials per ML-KEM parameter set. The new
results file is written beside the temporary copy of the script.

## Symbolic verification

Use Tamarin Prover 1.12.0 with Maude 3.5.1.

```sh
tamarin-prover --prove models/k1_fixed.spthy
```

The model contains seven checks for executability, session-key secrecy,
forward secrecy, injective agreement for both roles, key-compromise
impersonation resistance, and session-key uniqueness.
