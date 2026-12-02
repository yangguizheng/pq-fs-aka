#!/usr/bin/env python3
"""Benchmark the PQ-FS-AKA reference handshake and its primitives."""

import hashlib
import hmac
import json
import os
import statistics
import sys
import time

from pqcrypto.kem import ml_kem_512, ml_kem_768, ml_kem_1024

LEVELS = {
    "ML-KEM-512": ml_kem_512,
    "ML-KEM-768": ml_kem_768,
    "ML-KEM-1024": ml_kem_1024,
}

# X25519 scalar multiplication time on the reference platform, in microseconds.
T_M = 27.10

# Published Raspberry Pi 4 primitive costs, in milliseconds.
PI4 = {"keygen": 0.08, "encaps": 0.12, "decaps": 0.14, "pmul": 0.23}


def hkdf_sha256(ikm, info=b"PQ-FS-AKA", length=32):
    prk = hmac.new(b"\x00"*32, ikm, hashlib.sha256).digest()
    t, okm, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def mac(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def derive(ka, kb, keph, trans):
    """Derive separate 32-byte session and confirmation keys."""
    okm = hkdf_sha256(ka + kb + keph + trans, length=64)
    return okm[:32], okm[32:]


def one_session(KEM):
    pkI, skI = KEM.generate_keypair()
    pkR, skR = KEM.generate_keypair()
    epk, esk = KEM.generate_keypair()
    ctA, Ka_i = KEM.encrypt(pkR)
    Ka_r = KEM.decrypt(skR, ctA)
    ctB, Kb_r = KEM.encrypt(pkI)
    ctE, Keph_r = KEM.encrypt(epk)
    trans = b"I|R|" + epk + b"|" + ctA + b"|" + ctB + b"|" + ctE
    SK_r, MK_r = derive(Ka_r, Kb_r, Keph_r, trans)
    tagR = mac(MK_r, b"R|" + trans)
    Kb_i = KEM.decrypt(skI, ctB)
    Keph_i = KEM.decrypt(esk, ctE)
    SK_i, MK_i = derive(Ka_i, Kb_i, Keph_i, trans)
    assert hmac.compare_digest(tagR, mac(MK_i, b"R|" + trans)), "R MAC verify failed"
    tagI = mac(MK_i, b"I|" + trans)
    assert hmac.compare_digest(tagI, mac(MK_r, b"I|" + trans)), "I MAC verify failed"
    return SK_i, SK_r


def correctness(KEM, N):
    return sum(1 for _ in range(N) if hmac.compare_digest(*one_session(KEM)[:2]))


def timeit(fn, iters, warmup=50):
    for _ in range(warmup):
        fn()
    ts = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1e6)
    return statistics.mean(ts), statistics.median(ts), statistics.pstdev(ts)


def comm_ours(KEM, idlen=8, ts=8, tag=32):
    """Return total handshake bytes and bytes used by KEM fields."""
    pk, ct = KEM.PUBLIC_KEY_SIZE, KEM.CIPHERTEXT_SIZE
    m1 = 2*idlen + pk + ct + ts
    m2 = ct + ct + tag + ts
    m3 = tag
    total = m1 + m2 + m3
    pq = pk + 3*ct
    return total, pq


def comm_target(KEM, idlen=8, ts=8, gcmtag=16, ecpt=32, scal=32):
    pk, ct = KEM.PUBLIC_KEY_SIZE, KEM.CIPHERTEXT_SIZE
    # The comparison study counts two KEM public keys and two ciphertexts.
    pq = 2*pk + 2*ct
    ecc_sig = 2*ecpt + 2*scal
    misc = 2*idlen + 2*ts + 2*gcmtag
    total = pq + ecc_sig + misc
    return total, pq


def measure_x25519(iters=3000, warmup=50):
    """Optionally measure X25519 scalar multiplication on the local machine."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    sk = X25519PrivateKey.generate()
    pk = X25519PrivateKey.generate().public_key()
    return timeit(lambda: sk.exchange(pk), iters, warmup=warmup)[0]


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    measure_ec = "--measure-x25519" in sys.argv[1:]
    N = int(args[0]) if args else 2000
    iters = 3000
    t_m = measure_x25519(iters) if measure_ec else T_M
    out = {"N": N, "T_m_us": t_m, "pi4_cost_model_ms": PI4, "levels": {}}
    ours_pi4 = PI4["keygen"] + 3*PI4["encaps"] + 3*PI4["decaps"]
    tgt_pi4 = 2*PI4["encaps"] + 2*PI4["decaps"] + 6*PI4["pmul"]
    out["pi4_check"] = {"ours_ms": ours_pi4, "target_ms": tgt_pi4,
                        "ratio": ours_pi4/tgt_pi4}
    for name, KEM in LEVELS.items():
        ok = correctness(KEM, N)
        pkI, skI = KEM.generate_keypair()
        ctA, _ = KEM.encrypt(pkI)
        kg = timeit(lambda: KEM.generate_keypair(), iters)[0]
        enc = timeit(lambda: KEM.encrypt(pkI), iters)[0]
        dec = timeit(lambda: KEM.decrypt(skI, ctA), iters)[0]
        mc = timeit(lambda: mac(b"\x00"*32, os.urandom(200)), iters)[0]
        kdf = timeit(lambda: hkdf_sha256(os.urandom(96), length=64), iters)[0]
        ours_I = kg + enc + 2*dec + 2*mc + kdf
        ours_R = 2*enc + dec + 2*mc + kdf
        ours_total = ours_I + ours_R
        target_total = 2*enc + 2*dec + 6*t_m
        o_tot, o_pq = comm_ours(KEM)
        t_tot, t_pq = comm_target(KEM)
        rec = {
            "correct": ok,
            "T_keygen": kg,
            "T_encaps": enc,
            "T_decaps": dec,
            "T_mac": mc,
            "T_hkdf64": kdf,
            "pk": KEM.PUBLIC_KEY_SIZE,
            "ct": KEM.CIPHERTEXT_SIZE,
            "sk": KEM.SECRET_KEY_SIZE,
            "ours_I": ours_I,
            "ours_R": ours_R,
            "ours_total": ours_total,
            "target_total": target_total,
            "ratio": ours_total/target_total,
            "comm_ours": o_tot,
            "comm_ours_pq": o_pq,
            "comm_target": t_tot,
            "comm_target_pq": t_pq,
            "comm_ratio": o_tot/t_tot,
        }
        out["levels"][name] = rec
        print(f"== {name}: correct {ok}/{N}  kg {kg:.2f} enc {enc:.2f} dec {dec:.2f} | "
              f"ours {ours_total:.1f}us tgt {target_total:.1f}us ratio {rec['ratio']:.3f} | "
              f"comm ours {o_tot}B (pq {o_pq}) tgt {t_tot}B (pq {t_pq}) ratio {rec['comm_ratio']:.3f}")
    print(f"== Pi4 cross-check (baseline cost model): ours {ours_pi4:.2f}ms "
          f"tgt {tgt_pi4:.2f}ms ratio {out['pi4_check']['ratio']:.3f}")
    output_path = os.path.join(os.path.dirname(__file__), "pqaka_bench_result.json")
    with open(output_path, "w", encoding="utf-8") as output_file:
        json.dump(out, output_file, indent=1)
    print("wrote pqaka_bench_result.json")


if __name__ == "__main__":
    main()
