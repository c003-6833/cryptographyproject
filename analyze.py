#!/usr/bin/env python3
"""Compute the report tables and plots from raw.csv.

Usage:
    python analyze.py results/run-1
    python analyze.py results/run-2

Reads  <dir>/raw.csv
Writes <dir>/summary.csv, <dir>/tables.md,
       <dir>/kem.png, <dir>/signature.png, <dir>/aead.png

Needs matplotlib (pip install matplotlib). Run it in a separate environment
if you like: my_project.py itself only needs pyca/cryptography.
"""

import csv
import math
import os
import statistics
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Row order = order of Tables 1 to 3 in the project brief
KEM_ALGS = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384",
            "ECDH-P-521", "X25519", "ML-KEM-768", "ML-KEM-1024"]
SIG_ALGS = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384",
            "ECDSA-P-521", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
AEAD_ALGS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
AEAD_LENGTHS = [64, 1024, 16384, 1048576]

KEM_OPS = ["keygen", "encapsulate", "decapsulate"]
SIG_OPS = ["keygen", "sign", "verify"]
AEAD_OPS = ["encrypt", "decrypt"]


def fmt(x):
    """Format a time in ms to 3 significant figures, without exponents."""
    if x == 0:
        return "0"
    decimals = max(0, 2 - math.floor(math.log10(abs(x))))
    return f"{x:.{decimals}f}"


def load(path):
    """Return {(part, algorithm, operation, message_bytes): [(run, ns), ...]}."""
    data = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            key = (row["part"], row["algorithm"], row["operation"],
                   int(row["message_bytes"]))
            data[key].append((int(row["run"]), int(row["nanoseconds"])))
    return data


def summarise(data):
    """Median and IQR in ms of runs 1..N (run 0 is the warm-up)."""
    stats = {}
    for key, runs in data.items():
        runs.sort()
        ms = [ns / 1e6 for run, ns in runs if run > 0]  # drop the warm-up
        q1, _, q3 = statistics.quantiles(ms, n=4)
        stats[key] = {"n": len(ms), "median": statistics.median(ms), "iqr": q3 - q1}
        expected = 20 if (key[2] == "keygen" and key[1].startswith("RSA")) else 100
        if len(ms) != expected:
            print(f"WARNING: {key} has {len(ms)} measured runs, expected {expected}",
                  file=sys.stderr)
    return stats


def md_table(header, rows):
    lines = ["| " + " | ".join(header) + " |",
             "|" + "|".join(["---"] * len(header)) + "|"]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(lines)


def op_table(stats, part, algs, ops):
    header = ["Algorithm"]
    for op in ops:
        header += [f"{op} median (ms)", f"{op} IQR (ms)"]
    rows = []
    for alg in algs:
        row = [alg]
        for op in ops:
            s = stats.get((part, alg, op, 0))
            row += [fmt(s["median"]), fmt(s["iqr"])] if s else ["-", "-"]
        rows.append(row)
    return md_table(header, rows)


def aead_table(stats):
    header = ["Algorithm", "Message (B)", "encrypt median (ms)", "encrypt IQR (ms)",
              "decrypt median (ms)", "decrypt IQR (ms)"]
    rows = []
    for alg in AEAD_ALGS:
        for length in AEAD_LENGTHS:
            row = [alg, f"{length:,}"]
            for op in AEAD_OPS:
                s = stats.get(("aead", alg, op, length))
                row += [fmt(s["median"]), fmt(s["iqr"])] if s else ["-", "-"]
            rows.append(row)
    return md_table(header, rows)


def bar_plot(stats, part, algs, ops, title, path):
    present = [a for a in algs if any((part, a, op, 0) in stats for op in ops)]
    width = 0.8 / len(ops)
    fig, ax = plt.subplots(figsize=(11, 5))
    for i, op in enumerate(ops):
        xs = [j + (i - (len(ops) - 1) / 2) * width for j in range(len(present))]
        ys = [stats[(part, a, op, 0)]["median"] if (part, a, op, 0) in stats else float("nan")
              for a in present]
        ax.bar(xs, ys, width, label=op)
    ax.set_yscale("log")
    ax.set_xticks(range(len(present)))
    ax.set_xticklabels(present, rotation=30, ha="right")
    ax.set_xlabel("Algorithm")
    ax.set_ylabel("Median time (ms, log scale)")
    ax.set_title(title)
    ax.grid(axis="y", which="major", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def aead_plot(stats, title, path):
    fig, ax = plt.subplots(figsize=(8, 5))
    for alg in AEAD_ALGS:
        pts = [(L, stats[("aead", alg, "encrypt", L)]["median"])
               for L in AEAD_LENGTHS if ("aead", alg, "encrypt", L) in stats]
        if pts:
            ax.plot(*zip(*pts), marker="o", label=alg)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Message length (bytes, log scale)")
    ax.set_ylabel("Median encrypt time (ms, log scale)")
    ax.set_title(title)
    ax.grid(which="both", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python analyze.py results/run-1")
    outdir = sys.argv[1]
    label = os.path.basename(os.path.normpath(outdir))
    stats = summarise(load(os.path.join(outdir, "raw.csv")))

    # summary.csv: every statistic, full precision, in milliseconds
    with open(os.path.join(outdir, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["part", "algorithm", "operation", "message_bytes",
                    "measured_runs", "median_ms", "iqr_ms"])
        for (part, alg, op, size), s in sorted(stats.items()):
            w.writerow([part, alg, op, size, s["n"], s["median"], s["iqr"]])

    with open(os.path.join(outdir, "tables.md"), "w") as f:
        f.write(f"## Key establishment ({label})\n\n{op_table(stats, 'kem', KEM_ALGS, KEM_OPS)}\n\n")
        f.write(f"## Digital signatures ({label})\n\n{op_table(stats, 'signature', SIG_ALGS, SIG_OPS)}\n\n")
        f.write(f"## Authenticated encryption ({label})\n\n{aead_table(stats)}\n")

    bar_plot(stats, "kem", KEM_ALGS, KEM_OPS,
             f"Key establishment: median time per operation ({label})",
             os.path.join(outdir, "kem.png"))
    bar_plot(stats, "signature", SIG_ALGS, SIG_OPS,
             f"Digital signatures: median time per operation ({label})",
             os.path.join(outdir, "signature.png"))
    aead_plot(stats, f"Authenticated encryption: median encrypt time ({label})",
              os.path.join(outdir, "aead.png"))
    print(f"Wrote summary.csv, tables.md, kem.png, signature.png, aead.png to {outdir}")


if __name__ == "__main__":
    main()
