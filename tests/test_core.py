import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from iocdetect.aho_corasick import AhoCorasick
from iocdetect.bloom_filter import BloomFilter
from iocdetect.pipeline import Detector, IoCIndex


def naive_search(text, patterns):
    res = []
    for p in set(patterns):
        start = text.find(p)
        while start != -1:
            res.append((start, p))
            start = text.find(p, start + 1)
    return sorted(res)


class TestAhoCorasick(unittest.TestCase):
    def test_classic_example(self):
        ac = AhoCorasick(["he", "she", "his", "hers"])
        self.assertEqual(sorted(ac.search("ushers")), [(1, "she"), (2, "he"), (2, "hers")])

    def test_overlap_and_suffix_patterns(self):
        ac = AhoCorasick(["a", "ab", "bab", "bc", "bca", "c", "caa"])
        text = "abccab"
        self.assertEqual(sorted(ac.search(text)), naive_search(text, ["a", "ab", "bab", "bc", "bca", "c", "caa"]))

    def test_no_match(self):
        self.assertEqual(list(AhoCorasick(["xyz"]).search("abcabc")), [])

    def test_empty_pattern_rejected(self):
        with self.assertRaises(ValueError):
            AhoCorasick([""])

    def test_random_against_naive(self):
        rng = random.Random(1)
        for _ in range(200):
            pats = ["".join(rng.choice("abc") for _ in range(rng.randint(1, 5))) for _ in range(rng.randint(1, 8))]
            text = "".join(rng.choice("abc") for _ in range(rng.randint(0, 60)))
            ac = AhoCorasick(pats)
            self.assertEqual(sorted(ac.search(text)), naive_search(text, pats), (pats, text))


class TestBloomFilter(unittest.TestCase):
    def test_no_false_negative(self):
        bf = BloomFilter(5000, 0.01)
        items = [f"item-{i}" for i in range(5000)]
        for it in items:
            bf.add(it)
        self.assertTrue(all(it in bf for it in items))

    def test_false_positive_rate_close_to_target(self):
        bf = BloomFilter(10000, 0.01)
        for i in range(10000):
            bf.add(f"in-{i}")
        fp = sum(1 for i in range(20000) if f"out-{i}" in bf) / 20000
        self.assertLess(fp, 0.02)

    def test_invalid_params(self):
        with self.assertRaises(ValueError):
            BloomFilter(0)
        with self.assertRaises(ValueError):
            BloomFilter(10, 1.5)


class TestPipeline(unittest.TestCase):
    def setUp(self):
        iocs = {"ip": ["185.1.2.3"], "domain": ["evil.xyz"], "hash": ["a" * 64]}
        self.det = Detector(IoCIndex(iocs), ["mimikatz", "union select"])

    def test_benign_line_no_alert(self):
        self.assertIsNone(self.det.scan_line(1, '10.0.0.1 - - "GET / HTTP/1.1" 200 12'))

    def test_ioc_ip(self):
        a = self.det.scan_line(1, "from 185.1.2.3 port 22")
        self.assertEqual(a.severity, "high")
        self.assertEqual(a.iocs[0]["value"], "185.1.2.3")

    def test_signature_case_insensitive(self):
        a = self.det.scan_line(1, "cmdline=MIMIKATZ.exe")
        self.assertEqual(a.severity, "medium")
        self.assertEqual(a.signatures, ["mimikatz"])

    def test_critical_when_both(self):
        a = self.det.scan_line(1, "query evil.xyz via UNION SELECT")
        self.assertEqual(a.severity, "critical")

    def test_hash_ioc(self):
        a = self.det.scan_line(1, "sha256=" + "A" * 64)
        self.assertEqual(a.iocs[0]["type"], "hash")

    def test_streaming_run_is_lazy(self):
        def gen():
            yield "ok line\n"
            yield "mimikatz here\n"
        alerts = list(self.det.run(gen()))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].line_no, 2)


if __name__ == "__main__":
    unittest.main()
