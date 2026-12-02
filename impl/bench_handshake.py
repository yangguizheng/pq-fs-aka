"""Measure the reference handshake with provisioned long-term keys."""

import argparse
import hmac
import importlib.metadata
import json
import os
import platform
import random
import runpy
import statistics
from pathlib import Path
from time import perf_counter_ns


def setup(benchmark):
    module = runpy.run_path(str(benchmark))
    levels = module["LEVELS"]
    keys = {
        name: (kem.generate_keypair(), kem.generate_keypair())
        for name, kem in levels.items()
    }
    return levels, keys, module["derive"], module["mac"]


def measure(kem, keys, derive, mac):
    (pk_i, sk_i), (pk_r, sk_r) = keys

    start = perf_counter_ns()
    epk, esk = kem.generate_keypair()
    ct_a, ka_i = kem.encrypt(pk_r)
    m1 = perf_counter_ns()

    ka_r = kem.decrypt(sk_r, ct_a)
    ct_b, kb_r = kem.encrypt(pk_i)
    ct_e, ke_r = kem.encrypt(epk)
    transcript = b"I|R|" + epk + b"|" + ct_a + b"|" + ct_b + b"|" + ct_e
    sk_responder, mk_r = derive(ka_r, kb_r, ke_r, transcript)
    tag_r = mac(mk_r, b"R|" + transcript)
    m2 = perf_counter_ns()

    kb_i = kem.decrypt(sk_i, ct_b)
    ke_i = kem.decrypt(esk, ct_e)
    sk_initiator, mk_i = derive(ka_i, kb_i, ke_i, transcript)
    if not hmac.compare_digest(tag_r, mac(mk_i, b"R|" + transcript)):
        raise RuntimeError("Responder confirmation failed")
    tag_i = mac(mk_i, b"I|" + transcript)
    m3 = perf_counter_ns()

    if not hmac.compare_digest(tag_i, mac(mk_r, b"I|" + transcript)):
        raise RuntimeError("Initiator confirmation failed")
    end = perf_counter_ns()
    if not hmac.compare_digest(sk_initiator, sk_responder):
        raise RuntimeError("Session keys differ")
    return m1 - start, m2 - m1, m3 - m2, end - m3


def summarize(values):
    quantiles = statistics.quantiles(values, n=100, method="inclusive")
    return {
        "mean_us": statistics.mean(values) / 1000,
        "median_us": statistics.median(values) / 1000,
        **{f"p{p}_us": quantiles[p - 1] / 1000 for p in (5, 25, 75, 95, 99)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference_benchmark", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    levels, keys, derive, mac = setup(args.reference_benchmark)
    random_order = random.Random(20261130)
    warmup, blocks, block_size = 100, 20, 100
    samples = {name: [] for name in levels}

    def run(name):
        return measure(levels[name], keys[name], derive, mac)

    for name in levels:
        for _ in range(warmup):
            run(name)
    for _ in range(blocks):
        order = list(levels)
        random_order.shuffle(order)
        for name in order:
            for _ in range(block_size):
                samples[name].append(run(name))

    model_line = next(
        line for line in Path("/proc/cpuinfo").read_text().splitlines()
        if line.startswith("model name")
    )
    phases = ("initiator_m1", "responder_m2", "initiator_m3", "responder_confirm")
    report = {
        "environment": {
            "cpu": model_line.split(":", maxsplit=1)[1].strip(),
            "logical_cpu": cpu,
            "python": platform.python_version(),
            "kernel": platform.release(),
            "pqcrypto": importlib.metadata.version("pqcrypto"),
        },
        "warmup_per_level": warmup,
        "blocks_per_level": blocks,
        "trials_per_block": block_size,
        "levels": {},
    }
    for name, rows in samples.items():
        item = {phase: summarize(values) for phase, values in zip(phases, zip(*rows))}
        item["total"] = summarize([sum(row) for row in rows])
        item["initiator"] = summarize([a + c for a, _, c, _ in rows])
        item["responder"] = summarize([b + d for _, b, _, d in rows])
        item["trials"] = len(rows)
        item["samples_ns"] = rows
        report["levels"][name] = item
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, item in report["levels"].items():
        print(name, item["trials"], item["total"], "phase_medians", {
            phase: round(item[phase]["median_us"], 2) for phase in phases
        })
    print(report["environment"])


if __name__ == "__main__":
    main()
