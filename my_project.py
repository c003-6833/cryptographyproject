#!/usr/bin/env python3
"""CryptoBench: time key establishment, signatures and authenticated
encryption with pyca/cryptography (version 50 or later).

Usage:
    python my_project.py results/run-1

Writes raw.csv (every timed run, warm-ups included) and environment.txt
(machine/software details for Part 1 of the report) into the given directory.
"""

import argparse
import csv
import gc
import os
import platform
import sys
import time

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    AESGCMSIV,
    ChaCha20Poly1305,
)

RUNS = 101  # run 0 is the warm-up, runs 1..100 are measured
RSA_KEYGEN_RUNS = 21  # run 0 is the warm-up, runs 1..20 are measured
SIGN_MESSAGE_BYTES = 1024
AEAD_LENGTHS = (64, 1024, 16384, 1048576)

HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]


# --------------------------------------------------------------------------
# Timing harness
# --------------------------------------------------------------------------
def measure(writer, part, algorithm, operation, message_bytes, func,
            runs=RUNS, prepare=None):
    """Time `func` `runs` times, each run on its own, and record every run.

    `prepare`, if given, is called before the clock starts on every run and
    returns a tuple of arguments for `func` (used for the AEAD nonce).
    Results are collected in memory and written after the loop so that file
    I/O never happens between the clock reads of a run.
    """
    timings = []
    gc.collect()
    gc.disable()  # keep garbage collection pauses out of the timings
    try:
        for _ in range(runs):
            args = prepare() if prepare is not None else ()
            start = time.perf_counter_ns()
            func(*args)
            end = time.perf_counter_ns()
            timings.append(end - start)
    finally:
        gc.enable()
    for run, ns in enumerate(timings):
        writer.writerow([part, algorithm, operation, message_bytes, run, ns])
    print(f"  {algorithm:<20} {operation:<12} {message_bytes:>8} B  "
          f"({runs} runs)", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Part 1: key establishment (KEMs)
# --------------------------------------------------------------------------
def kem_algorithms(include_rsa_7680=True):
    """Return a list of (name, keygen, encapsulate, decapsulate, keygen_runs).

    keygen()            -> private key
    encapsulate(pub)    -> ciphertext (the shared secret is discarded)
    decapsulate(priv, ct)
    """
    algs = []

    # RSA-OAEP: 32 random bytes encrypted with OAEP (SHA-256 hash and MGF1)
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    def make_rsa(bits):
        def keygen():
            return rsa.generate_private_key(public_exponent=65537, key_size=bits)

        def encapsulate(pub):
            secret = os.urandom(32)  # random secret is part of the timed work
            return pub.encrypt(secret, oaep)

        def decapsulate(priv, ct):
            return priv.decrypt(ct, oaep)

        return keygen, encapsulate, decapsulate

    for bits in (3072, 7680):
        if bits == 7680 and not include_rsa_7680:
            continue
        kg, en, de = make_rsa(bits)
        algs.append((f"RSA-OAEP-{bits}", kg, en, de, RSA_KEYGEN_RUNS))

    # ECDH: ephemeral key pair + exchange; ciphertext = uncompressed point
    def make_ecdh(curve_cls):
        curve = curve_cls()

        def keygen():
            return ec.generate_private_key(curve)

        def encapsulate(pub):
            eph = ec.generate_private_key(curve)
            eph.exchange(ec.ECDH(), pub)
            return eph.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )

        def decapsulate(priv, ct):
            peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, ct)
            return priv.exchange(ec.ECDH(), peer)

        return keygen, encapsulate, decapsulate

    for name, curve_cls in (("ECDH-P-256", ec.SECP256R1),
                            ("ECDH-P-384", ec.SECP384R1),
                            ("ECDH-P-521", ec.SECP521R1)):
        kg, en, de = make_ecdh(curve_cls)
        algs.append((name, kg, en, de, RUNS))

    # X25519: ephemeral key pair + exchange; ciphertext = raw public bytes
    def x_keygen():
        return x25519.X25519PrivateKey.generate()

    def x_encapsulate(pub):
        eph = x25519.X25519PrivateKey.generate()
        eph.exchange(pub)
        return eph.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def x_decapsulate(priv, ct):
        peer = x25519.X25519PublicKey.from_public_bytes(ct)
        return priv.exchange(peer)

    algs.append(("X25519", x_keygen, x_encapsulate, x_decapsulate, RUNS))

    # ML-KEM: encapsulate() returns (shared_secret, ciphertext)
    def make_mlkem(cls):
        def keygen():
            return cls.generate()

        def encapsulate(pub):
            return pub.encapsulate()[1]

        def decapsulate(priv, ct):
            return priv.decapsulate(ct)

        return keygen, encapsulate, decapsulate

    for name, cls in (("ML-KEM-768", mlkem.MLKEM768PrivateKey),
                      ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)):
        kg, en, de = make_mlkem(cls)
        algs.append((name, kg, en, de, RUNS))

    return algs


def run_kem(writer, runs_override=None, include_rsa_7680=True):
    print("Key establishment", file=sys.stderr)
    for name, keygen, encapsulate, decapsulate, kg_runs in kem_algorithms(include_rsa_7680):
        kg_n = kg_runs if runs_override is None else runs_override
        n = RUNS if runs_override is None else runs_override

        # keygen is timed on its own runs ...
        measure(writer, "kem", name, "keygen", 0, keygen, kg_n)

        # ... and one separate key pair is used for everything else
        priv = keygen()
        pub = priv.public_key()
        ct = encapsulate(pub)  # produced before the clock starts

        measure(writer, "kem", name, "encapsulate", 0, lambda: encapsulate(pub), n)
        measure(writer, "kem", name, "decapsulate", 0, lambda: decapsulate(priv, ct), n)


# --------------------------------------------------------------------------
# Part 2: digital signatures
# --------------------------------------------------------------------------
def signature_algorithms(include_rsa_7680=True):
    """Return a list of (name, keygen, sign(priv, msg), verify(pub, sig, msg), keygen_runs)."""
    algs = []

    # RSA-PSS: SHA-256 for hash and MGF1, salt length = digest length (32 B)
    def make_rsa(bits):
        pss = padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=hashes.SHA256().digest_size,
        )

        def keygen():
            return rsa.generate_private_key(public_exponent=65537, key_size=bits)

        def sign(priv, msg):
            return priv.sign(msg, pss, hashes.SHA256())

        def verify(pub, sig, msg):
            return pub.verify(sig, msg, pss, hashes.SHA256())

        return keygen, sign, verify

    for bits in (3072, 7680):
        if bits == 7680 and not include_rsa_7680:
            continue
        kg, sg, vf = make_rsa(bits)
        algs.append((f"RSA-PSS-{bits}", kg, sg, vf, RSA_KEYGEN_RUNS))

    # ECDSA: SHA-256 / SHA-384 / SHA-512 with P-256 / P-384 / P-521
    def make_ecdsa(curve_cls, hash_cls):
        curve = curve_cls()
        algo = ec.ECDSA(hash_cls())

        def keygen():
            return ec.generate_private_key(curve)

        def sign(priv, msg):
            return priv.sign(msg, algo)

        def verify(pub, sig, msg):
            return pub.verify(sig, msg, algo)

        return keygen, sign, verify

    for name, curve_cls, hash_cls in (
        ("ECDSA-P-256", ec.SECP256R1, hashes.SHA256),
        ("ECDSA-P-384", ec.SECP384R1, hashes.SHA384),
        ("ECDSA-P-521", ec.SECP521R1, hashes.SHA512),
    ):
        kg, sg, vf = make_ecdsa(curve_cls, hash_cls)
        algs.append((name, kg, sg, vf, RUNS))

    # Ed25519 and ML-DSA take the message directly
    def make_direct(cls):
        def keygen():
            return cls.generate()

        def sign(priv, msg):
            return priv.sign(msg)

        def verify(pub, sig, msg):
            return pub.verify(sig, msg)

        return keygen, sign, verify

    kg, sg, vf = make_direct(ed25519.Ed25519PrivateKey)
    algs.append(("Ed25519", kg, sg, vf, RUNS))

    for name, cls in (("ML-DSA-44", mldsa.MLDSA44PrivateKey),
                      ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
                      ("ML-DSA-87", mldsa.MLDSA87PrivateKey)):
        kg, sg, vf = make_direct(cls)
        algs.append((name, kg, sg, vf, RUNS))

    return algs


def run_signatures(writer, runs_override=None, include_rsa_7680=True):
    print("Digital signatures", file=sys.stderr)
    message = os.urandom(SIGN_MESSAGE_BYTES)  # one message for every algorithm
    for name, keygen, sign, verify, kg_runs in signature_algorithms(include_rsa_7680):
        kg_n = kg_runs if runs_override is None else runs_override
        n = RUNS if runs_override is None else runs_override

        measure(writer, "signature", name, "keygen", 0, keygen, kg_n)

        priv = keygen()
        pub = priv.public_key()
        sig = sign(priv, message)  # produced before the clock starts

        measure(writer, "signature", name, "sign", 0, lambda: sign(priv, message), n)
        measure(writer, "signature", name, "verify", 0, lambda: verify(pub, sig, message), n)


# --------------------------------------------------------------------------
# Part 3: authenticated encryption
# --------------------------------------------------------------------------
AEAD_ALGORITHMS = (
    ("AES-128-GCM", AESGCM, 16),
    ("AES-256-GCM", AESGCM, 32),
    ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
    ("AES-256-GCM-SIV", AESGCMSIV, 32),
)


def run_aead(writer, runs_override=None):
    print("Authenticated encryption", file=sys.stderr)
    n = RUNS if runs_override is None else runs_override
    for name, cls, key_len in AEAD_ALGORITHMS:
        for length in AEAD_LENGTHS:
            key = os.urandom(key_len)
            message = os.urandom(length)
            cipher = cls(key)

            # ciphertext for decrypt, produced before the clock starts
            dec_nonce = os.urandom(12)
            ciphertext = cipher.encrypt(dec_nonce, message, None)

            # a fresh random nonce per encrypt run, generated before the clock
            measure(
                writer, "aead", name, "encrypt", length,
                lambda nonce: cipher.encrypt(nonce, message, None),
                n,
                prepare=lambda: (os.urandom(12),),
            )
            measure(
                writer, "aead", name, "decrypt", length,
                lambda: cipher.decrypt(dec_nonce, ciphertext, None),
                n,
            )


# --------------------------------------------------------------------------
# Environment description (for Part 1 of the report)
# --------------------------------------------------------------------------
def cpu_model():
    # Linux (x86 uses "model name"; Raspberry Pi uses "Model" / "Hardware")
    try:
        info = {}
        with open("/proc/cpuinfo") as f:
            for line in f:
                if ":" in line:
                    key, value = line.split(":", 1)
                    info.setdefault(key.strip().lower(), value.strip())
        for key in ("model name", "model", "hardware"):
            value = info.get(key)
            if value and not value.isdigit():
                return value
    except OSError:
        pass
    # macOS / Windows fallbacks
    if sys.platform == "darwin":
        try:
            import subprocess
            return subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
            ).strip()
        except Exception:
            pass
    return platform.processor() or "unknown"


def total_memory_gib():
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    except (ValueError, OSError, AttributeError):
        return None


def openssl_version():
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        return backend.openssl_version_text()
    except Exception:
        try:
            from cryptography.hazmat.bindings.openssl.binding import Binding
            return Binding.lib.OpenSSL_version(0)  # may not be a str on all builds
        except Exception:
            return "unknown"


def describe_environment():
    mem = total_memory_gib()
    lines = [
        f"cpu_model: {cpu_model()}",
        f"architecture: {platform.machine()}",
        f"logical_cores: {os.cpu_count()}",
        f"memory_gib: {mem:.1f}" if mem is not None else "memory_gib: unknown",
        f"os: {platform.platform()}",
        f"python: {platform.python_version()} ({platform.python_implementation()})",
        f"cryptography: {cryptography.__version__}",
        f"openssl: {openssl_version()}",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="CryptoBench timing script")
    parser.add_argument("outdir", help="directory to write raw.csv into, e.g. results/run-1")
    parser.add_argument(
        "--smoke-test", action="store_true",
        help="DEBUGGING ONLY: 3 runs per measurement and no RSA-7680. "
             "Never use this output for your report.",
    )
    args = parser.parse_args()

    major = int(cryptography.__version__.split(".")[0])
    if major < 50:
        sys.exit(f"pyca/cryptography 50 or later is required (found {cryptography.__version__})")

    os.makedirs(args.outdir, exist_ok=True)
    env = describe_environment()
    print(env, file=sys.stderr)
    with open(os.path.join(args.outdir, "environment.txt"), "w") as f:
        f.write(env)

    runs_override = 3 if args.smoke_test else None
    include_7680 = not args.smoke_test
    if args.smoke_test:
        print("*** SMOKE TEST: output is NOT valid for the project ***", file=sys.stderr)

    with open(os.path.join(args.outdir, "raw.csv"), "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(HEADER)
        run_kem(writer, runs_override, include_7680)
        f.flush()
        run_signatures(writer, runs_override, include_7680)
        f.flush()
        run_aead(writer, runs_override)

    print(f"Done. Wrote {os.path.join(args.outdir, 'raw.csv')}", file=sys.stderr)


if __name__ == "__main__":
    main()
