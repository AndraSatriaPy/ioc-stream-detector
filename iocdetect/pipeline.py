import csv
import json
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Set

from .aho_corasick import AhoCorasick
from .bloom_filter import BloomFilter

TOKEN_RE = re.compile(
    r"(?P<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)"
    r"|(?P<hash>\b(?:[a-f0-9]{64}|[a-f0-9]{32})\b)"
    r"|(?P<domain>\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b)"
)


def load_iocs(path: str) -> Dict[str, List[str]]:
    """Baca file CSV `tipe,nilai` (tipe: ip | domain | hash)."""
    iocs: Dict[str, List[str]] = {"ip": [], "domain": [], "hash": []}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if len(row) < 2 or row[0].startswith("#"):
                continue
            typ, value = row[0].strip().lower(), row[1].strip().lower()
            if typ in iocs and value:
                iocs[typ].append(value)
    return iocs


def load_signatures(path: str) -> List[str]:
    with open(path, encoding="utf-8") as f:
        return [ln.strip().lower() for ln in f if ln.strip() and not ln.startswith("#")]


class IoCIndex:
    """Bloom Filter (tahap 1) + himpunan eksak (tahap 2)."""

    def __init__(self, iocs: Dict[str, Iterable[str]], fp_rate: float = 0.01) -> None:
        values: Set[str] = set()
        for vals in iocs.values():
            values.update(v.strip().lower() for v in vals if v.strip())
        self.exact: Set[str] = values
        self.bloom = BloomFilter(max(len(values), 1), fp_rate)
        for v in values:
            self.bloom.add(v)


@dataclass
class Alert:
    line_no: int
    severity: str
    signatures: List[str]
    iocs: List[dict]
    line: str

    def to_json(self) -> str:
        return json.dumps(self.__dict__, ensure_ascii=False)


@dataclass
class Stats:
    lines: int = 0
    chars: int = 0
    tokens: int = 0
    bloom_positive: int = 0  
    bloom_false_positive: int = 0 
    ioc_confirmed: int = 0
    signature_hits: int = 0
    alerts: int = 0
    elapsed: float = 0.0

    @property
    def lookups_saved(self) -> int:
        """Lookup ke store eksak yang dihindari berkat Bloom Filter."""
        return self.tokens - self.bloom_positive

    def summary(self) -> str:
        rate = self.lines / self.elapsed if self.elapsed else 0
        fp = self.bloom_false_positive / self.tokens if self.tokens else 0
        saved = 100 * self.lookups_saved / self.tokens if self.tokens else 0
        return (
            f"baris diproses      : {self.lines:,}\n"
            f"karakter            : {self.chars:,}\n"
            f"token (IP/dom/hash) : {self.tokens:,}\n"
            f"lolos Bloom         : {self.bloom_positive:,}\n"
            f"  false positive    : {self.bloom_false_positive:,} ({fp:.4%} dari token)\n"
            f"lookup eksak dihemat: {saved:.2f}%\n"
            f"IoC terkonfirmasi   : {self.ioc_confirmed:,}\n"
            f"signature cocok     : {self.signature_hits:,}\n"
            f"alert               : {self.alerts:,}\n"
            f"waktu               : {self.elapsed:.2f} s ({rate:,.0f} baris/detik)"
        )

class Detector:
    def __init__(self, ioc_index: IoCIndex, signatures: Iterable[str]) -> None:
        self.index = ioc_index
        self.ac = AhoCorasick(signatures)
        self.stats = Stats()

    def scan_line(self, line_no: int, line: str) -> Optional[Alert]:
        st = self.stats
        low = line.lower()
        st.lines += 1
        st.chars += len(line)

        # Aho-Corasick: semua signature sekaligus, satu kali lewat
        sigs = sorted({p for _, p in self.ac.search(low)})
        st.signature_hits += len(sigs)

        # Ekstrak token -> Bloom Filter -> konfirmasi eksak
        iocs: List[dict] = []
        bloom, exact = self.index.bloom, self.index.exact
        for m in TOKEN_RE.finditer(low):
            tok = m.group()
            st.tokens += 1
            if tok in bloom:
                st.bloom_positive += 1
                if tok in exact:
                    st.ioc_confirmed += 1
                    iocs.append({"type": m.lastgroup, "value": tok})
                else:
                    st.bloom_false_positive += 1

        if not sigs and not iocs:
            return None
        severity = "critical" if (sigs and iocs) else ("high" if iocs else "medium")
        st.alerts += 1
        return Alert(line_no, severity, sigs, iocs, line.rstrip("\n")[:300])

    def run(self, lines: Iterable[str]) -> Iterator[Alert]:
        """Konsumsi aliran baris (generator / file / stdin) secara lazy."""
        start = time.perf_counter()
        try:
            for no, line in enumerate(lines, 1):
                alert = self.scan_line(no, line)
                if alert:
                    yield alert
        finally:
            self.stats.elapsed = time.perf_counter() - start
