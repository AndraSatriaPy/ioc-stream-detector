# 🛡️ IoC Stream Detector

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen)
![Algorithms](https://img.shields.io/badge/Algorithms-Aho--Corasick%20%7C%20Bloom%20Filter-orange)
![Focus](https://img.shields.io/badge/Domain-Cybersecurity%20%26%20Data%20Pipelining-critical)

Sistem deteksi *Indicator of Compromise* (IoC) dan *signature* serangan siber secara *real-time streaming* pada aliran log server. Proyek ini mengimplementasikan algoritma **Aho-Corasick** (*multi-pattern string matching*) dan **Bloom Filter** (*probabilistic membership filtering*) dari nol tanpa pustaka pihak ketiga untuk mencapai pemrosesan log berkecepatan tinggi dengan jejak memori minimal.

> **Konteks Riset:** Dikembangkan sebagai implementasi eksperimental mata kuliah **Desain dan Analisis Algoritma (DAA)** dengan studi kasus pemrosesan log dalam skenario pertahanan siber dan mitigasi insiden kebocoran data/infrastruktur pusat data (seperti insiden PDNS).

---

## 📌 Ringkasan Arsitektur Pipeline

Setiap baris log diproses secara *streaming* (baris demi baris tanpa memuat seluruh berkas ke RAM) melalui lima tahapan berurutan:

```text
[Log Stream / Stdin]
       │
       ├──► 1. Aho-Corasick Automaton ───────────────────────┐ (Deteksi Signature)
       │       (Single-pass scan pada seluruh baris)         │
       │                                                     ▼
       └──► 2. Regex Token Extractor ──► 3. Bloom Filter ──► 4. Exact Store ──► 5. Severity Classifier
               (IP, Domain, Hash)         (Eliminasi cepat      (Validasi FP:       (JSONL Alert Output)
                                           non-IoC O(k))         Redis/DB mock)
```

1. **Pencocokan Pola Simultan (Aho-Corasick):** Memindai seluruh *signature* serangan dalam satu kali pembacaan teks (*single pass*) menggunakan struktur *trie*, *failure link*, dan *dictionary link*.
2. **Ekstraksi Token (Regex):** Mengekstrak kandidat indikator berupa alamat IP, nama domain, dan *hash* kriptografis dari baris log.
3. **Penyaringan Probabilistik (Bloom Filter):** Memeriksa keanggotaan setiap token. Token dengan status *"pasti bukan IoC"* langsung dibuang dalam waktu konstan $O(k)$.
4. **Konfirmasi Eksak (*False-Positive Elimination*):** Hanya token yang lolos dari Bloom Filter yang diteruskan ke penyimpanan eksak (merepresentasikan Redis/Database pada sistem produksi) untuk mengeliminasi *false positive* bawaan Bloom Filter.
5. **Klasifikasi Tingkat Keparahan (*Severity*):**
   * `medium` — Terdeteksi kecocokan *signature* serangan saja.
   * `high` — Terdeteksi kecocokan IoC terverifikasi saja.
   * `critical` — Terdeteksi kombinasi *signature* serangan dan IoC secara bersamaan.

---

## 📊 Analisis Kompleksitas Algoritma

| Komponen Pipeline | Kompleksitas Waktu | Kompleksitas Ruang | Keterangan |
| :--- | :---: | :---: | :--- |
| **Konstruksi Automaton AC** | $O(m)$ | $O(m)$ | Membangun *trie*, *failure link*, dan *output link* |
| **Pencarian Aho-Corasick** | $O(n + z)$ | $O(1)$ *(ekstra)* | Pemindaian linear terhadap panjang teks log $n$ |
| **Bloom Filter (`add` / `query`)** | $O(k)$ | $O(N \cdot 1{,}44 \log_2(1/p))$ bit | *Double hashing* berbasis `BLAKE2b` dengan $k$ konstan |
| **Total Pipeline per Batch** | **$O(n + m + z)$** | **$O(m + N \log_2(1/p))$** | Karena jumlah token $t \le n$ dan $k$ konstan |

**Notasi Variabel:**
* $n$: Total karakter dalam aliran log yang diproses
* $m$: Total panjang seluruh string pola *signature*
* $z$: Jumlah total kecocokan *signature* yang ditemukan
* $t$: Jumlah kandidat token (IP/domain/hash) yang diekstrak
* $N$: Jumlah entri IoC unik dalam basis data
* $p$: Target probabilitas *false positive* pada Bloom Filter

---

## 📁 Struktur Repositori

```text
├── iocdetect/
│   ├── aho_corasick.py   # Implementasi Aho-Corasick dari nol (Trie + Fail & Dictionary Links)
│   ├── bloom_filter.py   # Implementasi Bloom Filter dari nol (Double Hashing BLAKE2b)
│   ├── pipeline.py       # Orkestrasi streaming pipeline (AC + Tokenizer + Bloom + Exact Store)
│   └── defaults.py       # Daftar signature serangan bawaan untuk pengujian
├── tests/
│   └── test_core.py      # Suite pengujian unit (14 skenario verifikasi algoritma & edge cases)
├── generate_data.py      # Generator dataset log sintetis, daftar IoC, dan ground truth
├── run_pipeline.py       # Antarmuka CLI untuk eksekusi deteksi batch maupun live stdin
└── benchmark.py          # Skrip eksperimen evaluasi performa (menghasilkan results/exp1..3.csv)
```

---

## 🚀 Panduan Penggunaan & Reproduksibilitas

Seluruh kode berjalan menggunakan **Python 3.9+** tanpa memerlukan instalasi dependensi eksternal (`pip install` tidak dibutuhkan).

### 1. Verifikasi Unit Test
Pastikan seluruh implementasi struktur data dan algoritma berjalan sesuai spesifikasi:
```bash
python -m unittest discover -s tests -v
```

### 2. Pembangkitan Dataset Eksperimen
Membuat dataset sintetis berisi 200.000 baris log, 100.000 entri IoC, serta berkas *ground truth* untuk validasi:
```bash
python generate_data.py --lines 200000 --iocs 100000 --seed 42
```
> **Format `data/iocs.csv`:** Satu entri per baris dengan skema `tipe,nilai`, di mana `tipe` bernilai `ip`, `domain`, atau `hash`.

### 3. Eksekusi Deteksi & Evaluasi Akurasi
Menjalankan *pipeline* deteksi pada berkas log dan menghitung metrik *precision* serta *recall* terhadap *ground truth*:
```bash
python run_pipeline.py \
    --logs data/logs.txt \
    --iocs data/iocs.csv \
    --signatures data/signatures.txt \
    --alerts results/alerts.jsonl \
    --truth data/truth.json \
    --quiet
```

### 4. Reproduksi Eksperimen Benchmark
Menjalankan 3 skenario pengujian skalabilitas (variasi ukuran log $n$ dan jumlah pola $m$) yang hasilnya diekspor ke `results/exp1..3.csv`:
```bash
python benchmark.py
```

### 5. Mode *Live Streaming* (Integrasi Server Nyata)
Membaca aliran log secara langsung melalui *standard input* (`stdin`) tanpa menyimpannya ke memori:
```bash
tail -F /var/log/nginx/access.log | python run_pipeline.py --logs - --iocs data/iocs.csv
```

---

## 👥 Anggota Kelompok 1

**Mata Kuliah:** Desain dan Analisi Algoritma

| No | Nama Lengkap | NIM |
| :---: | :--- | :---: |
| 1 | IRAWAN PRASETYO | L0125016 |
| 2 | MUHAMMAD ENNO RAMADHAN AL FIRDAUS | L0125024 |
| 3 | MUHAMMAD YOGA PRAKASA | L0125056 |
| 4 | ANDRA SATRIA ARDIANSYAH | L0125072 |