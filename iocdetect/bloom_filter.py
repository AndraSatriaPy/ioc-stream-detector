import hashlib
import math


class BloomFilter:
    def __init__(self, capacity: int, fp_rate: float = 0.01) -> None:
        if capacity <= 0:
            raise ValueError("capacity harus > 0")
        if not 0 < fp_rate < 1:
            raise ValueError("fp_rate harus di antara 0 dan 1")
        self.capacity = capacity
        self.fp_rate = fp_rate
        self.size_bits = max(8, math.ceil(-capacity * math.log(fp_rate) / (math.log(2) ** 2)))
        self.num_hashes = max(1, round(self.size_bits / capacity * math.log(2)))
        self._bits = bytearray((self.size_bits + 7) // 8)
        self.count = 0

    def _indexes(self, item: str):
        digest = hashlib.blake2b(item.encode("utf-8"), digest_size=16).digest()
        h1 = int.from_bytes(digest[:8], "little")
        h2 = int.from_bytes(digest[8:], "little") | 1 
        m = self.size_bits
        for i in range(self.num_hashes):
            yield (h1 + i * h2) % m

    def add(self, item: str) -> None:
        for idx in self._indexes(item):
            self._bits[idx >> 3] |= 1 << (idx & 7)
        self.count += 1

    def __contains__(self, item: str) -> bool:
        bits = self._bits
        for idx in self._indexes(item):
            if not bits[idx >> 3] & (1 << (idx & 7)):
                return False
        return True

    @property
    def memory_bytes(self) -> int:
        return len(self._bits)

    def estimated_fp_rate(self) -> float:
        """Perkiraan false-positive rate pada jumlah elemen saat ini."""
        return (1 - math.exp(-self.num_hashes * self.count / self.size_bits)) ** self.num_hashes
