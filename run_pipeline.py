import argparse
import json
import os
import sys

from iocdetect.defaults import DEFAULT_SIGNATURES
from iocdetect.pipeline import Detector, IoCIndex, load_iocs, load_signatures

def main():
    ap = argparse.ArgumentParser(description="Deteksi IoC & signature pada log (Aho-Corasick + Bloom Filter)")
    ap.add_argument("--logs", required=True, help="path file log, atau '-' untuk stdin")
    ap.add_argument("--iocs", required=True, help="CSV: tipe,nilai")
    ap.add_argument("--signatures", help="file signature (default: bawaan)")
    ap.add_argument("--fp-rate", type=float, default=0.01, help="target false positive Bloom Filter")
    ap.add_argument("--alerts", help="tulis alert ke file JSONL (default: tidak ditulis)")
    ap.add_argument("--truth", help="truth.json untuk hitung precision/recall")
    ap.add_argument("--quiet", action="store_true", help="jangan cetak alert ke layar")
    args = ap.parse_args()

    iocs = load_iocs(args.iocs)
    signatures = load_signatures(args.signatures) if args.signatures else DEFAULT_SIGNATURES
    index = IoCIndex(iocs, fp_rate=args.fp_rate)
    det = Detector(index, signatures)

    print(f"[init] IoC: {len(index.exact):,} | Bloom: {index.bloom.memory_bytes/1024:.0f} KiB, "
          f"k={index.bloom.num_hashes} | signature: {det.ac.pattern_count} "
          f"(m={det.ac.total_pattern_len}, node={det.ac.node_count})", file=sys.stderr)

    src = sys.stdin if args.logs == "-" else open(args.logs, encoding="utf-8", errors="replace")
    out = open(args.alerts, "w", encoding="utf-8") if args.alerts else None
    flagged = set()
    try:
        for alert in det.run(src):
            flagged.add(alert.line_no)
            if out:
                out.write(alert.to_json() + "\n")
            if not args.quiet:
                print(f"[{alert.severity.upper():8}] baris {alert.line_no}: "
                      f"sig={alert.signatures} ioc={[i['value'] for i in alert.iocs]}")
    finally:
        if args.logs != "-":
            src.close()
        if out:
            out.close()

    print("\n=== RINGKASAN ===")
    print(det.stats.summary())

    if args.truth and os.path.exists(args.truth):
        with open(args.truth) as f:
            t = json.load(f)
        actual = set(t["ioc_lines"]) | set(t["sig_lines"])
        tp = len(flagged & actual)
        fp = len(flagged - actual)
        fn = len(actual - flagged)
        prec = tp / (tp + fp) if tp + fp else 0
        rec = tp / (tp + fn) if tp + fn else 0
        print(f"\n=== EVALUASI (ground truth) ===\nTP={tp} FP={fp} FN={fn}  "
              f"precision={prec:.4f}  recall={rec:.4f}")

if __name__ == "__main__":
    main()