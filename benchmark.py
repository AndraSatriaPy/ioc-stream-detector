import csv
import os
import random
import string
import sys
import time

from generate_data import generate, make_iocs
from iocdetect.aho_corasick import AhoCorasick
from iocdetect.bloom_filter import BloomFilter
from iocdetect.defaults import DEFAULT_SIGNATURES

os.makedirs("results", exist_ok=True)


def timeit(fn):
    t0 = time.perf_counter()
    result = fn()
    return time.perf_counter() - t0, result


def make_lines(n, seed=7):
    rng = random.Random(seed)
    iocs = make_iocs(2000, rng)
    return [ln.lower() for ln, _ in generate(n, iocs, rng, ioc_rate=0.002, sig_rate=0.001)]


def naive_scan(lines, patterns):
    hits = 0
    for line in lines:
        for p in patterns:
            if p in line:
                hits += 1
    return hits


def ac_scan(lines, ac):
    return sum(1 for line in lines for _ in ac.search(line))


def random_patterns(m, rng, lo=8, hi=16):
    pats = set()
    while len(pats) < m:
        pats.add("".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(rng.randint(lo, hi))))
    return sorted(pats)


def exp_vs_n():
    print("\n[1] Waktu vs ukuran log (m tetap = %d pola)" % len(DEFAULT_SIGNATURES))
    ac = AhoCorasick(DEFAULT_SIGNATURES)
    rows = []
    print(f"{'baris':>9} {'karakter':>11} {'AC (s)':>9} {'naive (s)':>10} {'AC us/char':>11}")
    for n in (25_000, 50_000, 100_000, 200_000, 400_000):
        lines = make_lines(n)
        chars = sum(map(len, lines))
        t_ac, h1 = timeit(lambda: ac_scan(lines, ac))
        t_nv, h2 = timeit(lambda: naive_scan(lines, DEFAULT_SIGNATURES))
        assert h1 == h2, "hasil AC dan naive harus sama"
        rows.append([n, chars, round(t_ac, 4), round(t_nv, 4)])
        print(f"{n:>9,} {chars:>11,} {t_ac:>9.3f} {t_nv:>10.3f} {t_ac / chars * 1e6:>11.3f}")
    write_csv("results/exp1_waktu_vs_n.csv", ["baris", "karakter", "aho_corasick_s", "naive_s"], rows)


def exp_vs_m():
    print("\n[2] Waktu vs jumlah pola (n tetap = 20.000 baris)")
    lines = make_lines(20_000)
    rng = random.Random(3)
    rows = []
    print(f"{'m (pola)':>9} {'build AC (s)':>13} {'search AC (s)':>14} {'naive (s)':>10}")
    for m in (10, 100, 1_000, 5_000, 20_000):
        pats = random_patterns(m, rng)
        t_build, ac = timeit(lambda: AhoCorasick(pats))
        t_ac, _ = timeit(lambda: ac_scan(lines, ac))
        t_nv = ""
        if m <= 1_000:
            t_nv, _ = timeit(lambda: naive_scan(lines, pats))
            t_nv = round(t_nv, 4)
        rows.append([m, round(t_build, 4), round(t_ac, 4), t_nv])
        print(f"{m:>9,} {t_build:>13.3f} {t_ac:>14.3f} {str(t_nv) if t_nv != '' else '(dilewati)':>10}")
    write_csv("results/exp2_waktu_vs_m.csv", ["pola", "build_ac_s", "search_ac_s", "naive_s"], rows)


def exp_bloom():
    print("\n[3] Bloom Filter vs Python set (target FP 1%)")
    rng = random.Random(5)
    rows = []
    print(f"{'IoC (n)':>9} {'Bloom KiB':>10} {'set KiB':>10} {'rasio':>7} {'FP terukur':>11} {'FP teori':>9}")
    for n in (10_000, 100_000, 500_000):
        members = [f"{rng.randint(1, 255)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}#{i}"
                   for i in range(n)]
        bf = BloomFilter(n, 0.01)
        for x in members:
            bf.add(x)
        s = set(members)
        set_bytes = sys.getsizeof(s) + sum(sys.getsizeof(x) for x in members)
        probes = [f"probe-{i}" for i in range(100_000)]
        fp = sum(1 for p in probes if p in bf) / len(probes)
        rows.append([n, bf.memory_bytes, set_bytes, round(fp, 5), round(bf.estimated_fp_rate(), 5)])
        print(f"{n:>9,} {bf.memory_bytes / 1024:>10.0f} {set_bytes / 1024:>10.0f} "
              f"{set_bytes / bf.memory_bytes:>6.1f}x {fp:>11.4%} {bf.estimated_fp_rate():>9.4%}")
    write_csv("results/exp3_bloom.csv", ["n_ioc", "bloom_bytes", "set_bytes", "fp_terukur", "fp_teori"], rows)


def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


if __name__ == "__main__":
    exp_vs_n()
    exp_vs_m()
    exp_bloom()
    print("\nSelesai. CSV ada di folder results/")
