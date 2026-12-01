from collections import deque
from typing import Dict, Iterable, Iterator, List, Optional, Tuple


class AhoCorasick:
    def __init__(self, patterns: Optional[Iterable[str]] = None) -> None:
        self._goto: List[Dict[str, int]] = [{}]   
        self._fail: List[int] = [0]               
        self._dlink: List[int] = [0]   
        self._out: List[Optional[str]] = [None]
        self._built = False
        self.pattern_count = 0
        self.total_pattern_len = 0                  
        if patterns:
            for p in patterns:
                self.add(p)
            self.build()

    # ------------------------------------------------------------------ build
    def add(self, pattern: str) -> None:
        """Masukkan satu pola ke Trie. O(len(pattern))."""
        if not pattern:
            raise ValueError("pola kosong tidak diperbolehkan")
        node = 0
        for ch in pattern:
            nxt = self._goto[node].get(ch)
            if nxt is None:
                nxt = len(self._goto)
                self._goto.append({})
                self._fail.append(0)
                self._dlink.append(0)
                self._out.append(None)
                self._goto[node][ch] = nxt
            node = nxt
        if self._out[node] is None:
            self.pattern_count += 1
            self.total_pattern_len += len(pattern)
        self._out[node] = pattern
        self._built = False

    def build(self) -> None:
        """Hitung fail link & dictionary link dengan BFS. O(m)."""
        queue = deque()
        for child in self._goto[0].values():
            self._fail[child] = 0
            self._dlink[child] = 0
            queue.append(child)

        while queue:
            u = queue.popleft()
            for ch, v in self._goto[u].items():
                f = self._fail[u]
                while f and ch not in self._goto[f]:
                    f = self._fail[f]
                fv = self._goto[f].get(ch, 0)
                self._fail[v] = fv
                self._dlink[v] = fv if self._out[fv] is not None else self._dlink[fv]
                queue.append(v)
        self._built = True


    def search(self, text: str) -> Iterator[Tuple[int, str]]:
        """
        Satu kali lewat (single pass) atas teks.
        Menghasilkan (posisi_awal, pola) untuk setiap kecocokan.
        Waktu: O(n + z) -- pointer state hanya maju, fail-jump amortized O(1).
        """
        if not self._built:
            self.build()
        goto, fail, dlink, out = self._goto, self._fail, self._dlink, self._out
        state = 0
        for i, ch in enumerate(text):
            while state and ch not in goto[state]:
                state = fail[state]
            state = goto[state].get(ch, 0)

            t = state if out[state] is not None else dlink[state]
            while t:
                p = out[t]
                yield (i - len(p) + 1, p)
                t = dlink[t]

    def contains_any(self, text: str) -> bool:
        return next(self.search(text), None) is not None

    @property
    def node_count(self) -> int:
        return len(self._goto)
