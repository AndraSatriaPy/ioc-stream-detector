import argparse
import json
import os
import random
import string

from iocdetect.defaults import DEFAULT_SIGNATURES

# Oktet pertama dari alamat IP berbahaya dan aman dipisahkan untuk mencegah unintended overlap
BAD_FIRST_OCTETS = [185, 45, 91, 194]
GOOD_FIRST_OCTETS = [10, 172, 192, 8, 34, 52, 104, 142]
GOOD_DOMAINS = ["google.com", "github.com", "cloudflare.com", "ubuntu.com", "python.org",
                "microsoft.com", "uns.ac.id", "surakarta.go.id", "wikipedia.org", "debian.org"]
PATHS = ["/", "/index.html", "/api/v1/users", "/api/v1/courses", "/login", "/static/app.js",
         "/static/style.css", "/images/logo.png", "/health", "/api/v1/orders?id=42"]
AGENTS = ["Mozilla/5.0 (X11; Linux x86_64)", "curl/8.5.0", "Mozilla/5.0 (Windows NT 10.0; Win64)",
          "python-requests/2.31"]

def rand_hex(rng, n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))

def rand_ip(rng, octets):
    return f"{rng.choice(octets)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"

def rand_bad_domain(rng):
    name = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(8, 14)))
    return f"{name}.{rng.choice(['xyz', 'top', 'ru', 'click'])}"

def make_iocs(n, rng):
    """n IoC total: 50% IP, 30% domain, 20% hash."""
    iocs = {"ip": set(), "domain": set(), "hash": set()}
    targets = {"ip": n // 2, "domain": n * 3 // 10, "hash": n - n // 2 - n * 3 // 10}
    while len(iocs["ip"]) < targets["ip"]:
        iocs["ip"].add(rand_ip(rng, BAD_FIRST_OCTETS))
    while len(iocs["domain"]) < targets["domain"]:
        iocs["domain"].add(rand_bad_domain(rng))
    while len(iocs["hash"]) < targets["hash"]:
        iocs["hash"].add(rand_hex(rng, 64))
    return {k: sorted(v) for k, v in iocs.items()}

def benign_line(rng, t):
    ts = f"2026-11-28T{(t // 3600) % 24:02d}:{(t // 60) % 60:02d}:{t % 60:02d}+07:00"
    kind = rng.random()
    if kind < 0.55:
        return (f'{rand_ip(rng, GOOD_FIRST_OCTETS)} - - [{ts}] "GET {rng.choice(PATHS)} HTTP/1.1" '
                f'200 {rng.randint(200, 90000)} "-" "{rng.choice(AGENTS)}"')
    if kind < 0.75:
        return (f"{ts} named[812]: client {rand_ip(rng, GOOD_FIRST_OCTETS)}#{rng.randint(1024, 65000)}: "
                f"query: {rng.choice(GOOD_DOMAINS)} IN A +")
    if kind < 0.90:
        return (f"{ts} srv-01 sshd[{rng.randint(1000, 9999)}]: Accepted publickey for deploy from "
                f"{rand_ip(rng, GOOD_FIRST_OCTETS)} port {rng.randint(1024, 65000)} ssh2")
    return (f"{ts} edr host=srv-{rng.randint(1, 20):02d} event=file_write "
            f"path=C:\\temp\\{rand_hex(rng, 6)}.tmp sha256={rand_hex(rng, 64)}")

def ioc_line(rng, t, typ, value):
    ts = f"2026-11-28T{(t // 3600) % 24:02d}:{(t // 60) % 60:02d}:{t % 60:02d}+07:00"
    if typ == "ip":
        return (f'{value} - - [{ts}] "POST /login HTTP/1.1" 401 512 "-" "{rng.choice(AGENTS)}"')
    if typ == "domain":
        return f"{ts} named[812]: client 10.0.0.{rng.randint(2, 250)}#5353: query: {value} IN A +"
    return f"{ts} edr host=srv-{rng.randint(1, 20):02d} event=file_write path=C:\\temp\\x.bin sha256={value}"

def signature_line(rng, t, sig):
    ts = f"2026-11-28T{(t // 3600) % 24:02d}:{(t // 60) % 60:02d}:{t % 60:02d}+07:00"
    return f"{ts} edr host=srv-{rng.randint(1, 20):02d} event=process_start cmdline={sig.upper() if rng.random() < .3 else sig} args=-x"

def generate(n_lines, iocs, rng, ioc_rate=0.002, sig_rate=0.001, signatures=None):
    """Generator baris log; mengembalikan (baris, tipe_injeksi) secara lazy."""
    signatures = signatures or DEFAULT_SIGNATURES
    flat = [(t, v) for t, vs in iocs.items() for v in vs]
    for i in range(n_lines):
        r = rng.random()
        if r < ioc_rate and flat:
            typ, val = rng.choice(flat)
            yield ioc_line(rng, i, typ, val), "ioc"
        elif r < ioc_rate + sig_rate:
            yield signature_line(rng, i, rng.choice(signatures)), "sig"
        else:
            yield benign_line(rng, i), None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lines", type=int, default=200_000)
    ap.add_argument("--iocs", type=int, default=100_000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    os.makedirs(args.out, exist_ok=True)
    iocs = make_iocs(args.iocs, rng)

    with open(os.path.join(args.out, "iocs.csv"), "w", encoding="utf-8") as f:
        f.write("# tipe,nilai\n")
        for typ, vals in iocs.items():
            for v in vals:
                f.write(f"{typ},{v}\n")
    with open(os.path.join(args.out, "signatures.txt"), "w", encoding="utf-8") as f:
        f.write("# satu signature per baris\n")
        f.write("\n".join(DEFAULT_SIGNATURES) + "\n")

    truth = {"ioc_lines": [], "sig_lines": []}
    with open(os.path.join(args.out, "logs.txt"), "w", encoding="utf-8") as f:
        for no, (line, kind) in enumerate(generate(args.lines, iocs, rng), 1):
            f.write(line + "\n")
            if kind == "ioc":
                truth["ioc_lines"].append(no)
            elif kind == "sig":
                truth["sig_lines"].append(no)
    with open(os.path.join(args.out, "truth.json"), "w") as f:
        json.dump(truth, f)

    print(f"OK: {args.lines:,} baris log, {args.iocs:,} IoC -> {args.out}/")
    print(f"disisipi {len(truth['ioc_lines'])} baris IoC dan {len(truth['sig_lines'])} baris signature")

if __name__ == "__main__":
    main()