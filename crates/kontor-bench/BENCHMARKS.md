# M0 benchmarks (spec doc 13 W8)

Leaf encoding experiments that settle Q-10.1, and engine costs that inform
Q-14.1 (rebuild cadence). Reproduce with:

```
cargo run --release -p kontor-bench -- leaf
cargo run --release -p kontor-bench -- engine 1000 10000 50000 200000
```

The leaf experiments compute sizes with the real encoders (`Limits`,
`record_ct_len`, `LeafEntry::encoded_len`) and the engine's packing rule,
so their numbers are exact and machine-independent; the alternatives are
modelled on top of them (`src/leaf.rs` says how). Timings were taken on
one core of an AMD Ryzen AI 7 PRO 350, Rust 1.100.1, release build, with
the simulator's in-memory disks: CPU cost only, no device latency.

## Conclusions

### Q-10.1: leaf entry encoding (proposal P-38)

**Keep full keys: no prefix compression in format version 1.**

- It saves 0 to 13% of leaf pages, and only for structured keys (paths,
  counters, tenant prefixes) with small values. With hashed keys it saves
  nothing and costs 2 bytes per entry; with values of 1 KiB or more it
  saves nothing, because a few bytes per entry rarely let one more entry
  into a page.
- Restoring keys would add about 15% to decoding a leaf (0.4 us on 2.5 us
  for a 16 KiB page), which is small, but entry sizes would depend on their
  neighbours: the canonical-form rules, the engine's packing and the
  P-24 size limit all get more complex for a gain that is mostly zero.
- `format_version` allows revisiting this if real key sets turn out to be
  long and structured.

**Inline values up to the leaf limit (P-24); values a leaf cannot hold go
to chunk pages (D-51).**

- Moving values to chunk pages of their own is never better and often much
  worse: a page per value.
- Packing out-of-line values into shared value pages saves up to about
  half the space where a sealed value leaves most of a leaf unused (2 KiB
  values in 16 KiB pages: 47%; the mixed set: 29%) and little elsewhere
  (8 KiB values in 16 KiB pages: 3%), at one more page read per lookup of
  those rows. It also needs a lifecycle of its own (a value page
  is shared by rows rewritten at different times, so reclamation and
  tombstones, D-121, get harder). Left as a later format option for
  large-value workloads.

### What dominates space

Space is 2 to 4 times the logical size of keys and values, and neither
option above changes that much. For a 46-byte key and a 128-byte value
(174 bytes):

| Part | Bytes |
|------|------:|
| Record and payload framing inside the ciphertext (op, lengths, blind, subject flag, counts) | 51 |
| Size-class padding to 256 (D-183) | 31 |
| AEAD tag | 16 |
| Leaf entry framing outside it (key length, kind, address, position, IV, length) | 85 |
| **Leaf entry** | **403** (2.3x) |

Split leaves are then filled to three quarters (P-32), and each page
carries a 156-byte header and tag: about 3.1x in all. Power-of-two size
classes cost up to 2x on their own (a 2 KiB value seals to 4 KiB), and a
transaction of 16 records adds a 128-byte Merkle path to each entry. These
are privacy and provenance costs (D-183, D-167), chosen deliberately; the
benchmarks put a number on them.

### Q-14.1: rebuild cost and cadence (input, not a decision)

- **Full rebuild:** 20 to 26 us per row for one member (decrypting,
  checking and resealing every row, building the tree), so about 25 s per
  million rows per member. Acceptance compares two rebuilds: 8 to 11% of a
  rebuild.
- **Incremental rebuild:** about 60 to 67 us per new row, as path copying
  rewrites the pages each new row touches.
- **Reads over an unrebuilt tail:** a verified point read on a rebuilt
  tree takes 140 to 250 us. Reads then walk every transaction after the
  tree, about 2 to 2.4 us per transaction; with 1,250 pending transactions a
  read takes 3.2 ms instead of 0.18 ms.
- **Commits:** about 1 ms per 16-row transaction, mostly the hybrid
  signature and its verification.

So the tail bounds the cadence today: rebuilding every hundred
transactions or so keeps reads within about twice their rebuilt cost, for
about 60 us of rebuild per new row on each of the two rebuilding members,
plus acceptance. An in-memory index of the tail would remove most of the
read penalty and let rebuilds run far less often; deep erasure (doc 14
§10) is a full rebuild, so its cost is the first figure above.

## Results

### Key prefix compression

100000 rows per key set. Leaves are packed as the engine packs split leaves. Height is without / with prefix compression.

| page | keys | value | records/txn | leaf B/row | leaves | leaves, prefix | saved | height |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 4 KiB | counter (17 B) | 16 B | 1 | 246 | 8334 | 8334 | 0.0% | 4 / 4 |
| 4 KiB | counter (17 B) | 16 B | 16 | 374 | 14286 | 12500 | 12.5% | 4 / 4 |
| 4 KiB | counter (17 B) | 128 B | 1 | 374 | 14286 | 12500 | 12.5% | 4 / 4 |
| 4 KiB | counter (17 B) | 128 B | 16 | 630 | 25000 | 25000 | 0.0% | 4 / 4 |
| 4 KiB | counter (17 B) | 1024 B | 1 | 2166 | 100000 | 100000 | 0.0% | 4 / 4 |
| 4 KiB | counter (17 B) | 1024 B | 16 | 2166 | 100000 | 100000 | 0.0% | 4 / 4 |
| 16 KiB | counter (17 B) | 16 B | 1 | 246 | 2041 | 1924 | 5.7% | 3 / 3 |
| 16 KiB | counter (17 B) | 16 B | 16 | 374 | 3125 | 3031 | 3.0% | 3 / 3 |
| 16 KiB | counter (17 B) | 128 B | 1 | 374 | 3125 | 3031 | 3.0% | 3 / 3 |
| 16 KiB | counter (17 B) | 128 B | 16 | 630 | 5264 | 5264 | 0.0% | 3 / 3 |
| 16 KiB | counter (17 B) | 1024 B | 1 | 2166 | 20000 | 20000 | 0.0% | 3 / 3 |
| 16 KiB | counter (17 B) | 1024 B | 16 | 2166 | 20000 | 20000 | 0.0% | 3 / 3 |
| 64 KiB | counter (17 B) | 16 B | 1 | 246 | 503 | 474 | 5.7% | 2 / 2 |
| 64 KiB | counter (17 B) | 16 B | 16 | 374 | 764 | 736 | 3.6% | 2 / 2 |
| 64 KiB | counter (17 B) | 128 B | 1 | 374 | 764 | 736 | 3.6% | 2 / 2 |
| 64 KiB | counter (17 B) | 128 B | 16 | 630 | 1299 | 1266 | 2.5% | 3 / 3 |
| 64 KiB | counter (17 B) | 1024 B | 1 | 2166 | 4546 | 4546 | 0.0% | 3 / 3 |
| 64 KiB | counter (17 B) | 1024 B | 16 | 2166 | 4546 | 4546 | 0.0% | 3 / 3 |
| 4 KiB | hashed (16 B) | 16 B | 1 | 245 | 8334 | 8334 | 0.0% | 4 / 4 |
| 4 KiB | hashed (16 B) | 16 B | 16 | 373 | 14286 | 14286 | 0.0% | 4 / 4 |
| 4 KiB | hashed (16 B) | 128 B | 1 | 373 | 14286 | 14286 | 0.0% | 4 / 4 |
| 4 KiB | hashed (16 B) | 128 B | 16 | 629 | 25000 | 25000 | 0.0% | 4 / 4 |
| 4 KiB | hashed (16 B) | 1024 B | 1 | 2165 | 100000 | 100000 | 0.0% | 4 / 4 |
| 4 KiB | hashed (16 B) | 1024 B | 16 | 2165 | 100000 | 100000 | 0.0% | 4 / 4 |
| 16 KiB | hashed (16 B) | 16 B | 1 | 245 | 2041 | 2041 | 0.0% | 3 / 3 |
| 16 KiB | hashed (16 B) | 16 B | 16 | 373 | 3125 | 3125 | 0.0% | 3 / 3 |
| 16 KiB | hashed (16 B) | 128 B | 1 | 373 | 3125 | 3125 | 0.0% | 3 / 3 |
| 16 KiB | hashed (16 B) | 128 B | 16 | 629 | 5264 | 5264 | 0.0% | 3 / 3 |
| 16 KiB | hashed (16 B) | 1024 B | 1 | 2165 | 20000 | 20000 | 0.0% | 3 / 3 |
| 16 KiB | hashed (16 B) | 1024 B | 16 | 2165 | 20000 | 20000 | 0.0% | 3 / 3 |
| 64 KiB | hashed (16 B) | 16 B | 1 | 245 | 500 | 503 | -0.6% | 2 / 2 |
| 64 KiB | hashed (16 B) | 16 B | 16 | 373 | 764 | 764 | 0.0% | 2 / 2 |
| 64 KiB | hashed (16 B) | 128 B | 1 | 373 | 764 | 764 | 0.0% | 2 / 2 |
| 64 KiB | hashed (16 B) | 128 B | 16 | 629 | 1299 | 1299 | 0.0% | 3 / 3 |
| 64 KiB | hashed (16 B) | 1024 B | 1 | 2165 | 4546 | 4546 | 0.0% | 3 / 3 |
| 64 KiB | hashed (16 B) | 1024 B | 16 | 2165 | 4546 | 4546 | 0.0% | 3 / 3 |
| 4 KiB | tenant/uuid (46 B) | 16 B | 1 | 275 | 10000 | 9091 | 9.0% | 4 / 4 |
| 4 KiB | tenant/uuid (46 B) | 16 B | 16 | 403 | 14286 | 14286 | 0.0% | 4 / 4 |
| 4 KiB | tenant/uuid (46 B) | 128 B | 1 | 403 | 14286 | 14286 | 0.0% | 4 / 4 |
| 4 KiB | tenant/uuid (46 B) | 128 B | 16 | 659 | 25000 | 25000 | 0.0% | 4 / 4 |
| 4 KiB | tenant/uuid (46 B) | 1024 B | 1 | 2195 | 100000 | 100000 | 0.0% | 5 / 5 |
| 4 KiB | tenant/uuid (46 B) | 1024 B | 16 | 2195 | 100000 | 100000 | 0.0% | 5 / 5 |
| 16 KiB | tenant/uuid (46 B) | 16 B | 1 | 275 | 2273 | 2174 | 4.3% | 3 / 3 |
| 16 KiB | tenant/uuid (46 B) | 16 B | 16 | 403 | 3334 | 3226 | 3.2% | 3 / 3 |
| 16 KiB | tenant/uuid (46 B) | 128 B | 1 | 403 | 3334 | 3226 | 3.2% | 3 / 3 |
| 16 KiB | tenant/uuid (46 B) | 128 B | 16 | 659 | 5556 | 5556 | 0.0% | 3 / 3 |
| 16 KiB | tenant/uuid (46 B) | 1024 B | 1 | 2195 | 20000 | 20000 | 0.0% | 3 / 3 |
| 16 KiB | tenant/uuid (46 B) | 1024 B | 16 | 2195 | 20000 | 20000 | 0.0% | 3 / 3 |
| 64 KiB | tenant/uuid (46 B) | 16 B | 1 | 275 | 562 | 535 | 4.8% | 2 / 2 |
| 64 KiB | tenant/uuid (46 B) | 16 B | 16 | 403 | 827 | 800 | 3.2% | 3 / 3 |
| 64 KiB | tenant/uuid (46 B) | 128 B | 1 | 403 | 827 | 800 | 3.2% | 3 / 3 |
| 64 KiB | tenant/uuid (46 B) | 128 B | 16 | 659 | 1352 | 1334 | 1.3% | 3 / 3 |
| 64 KiB | tenant/uuid (46 B) | 1024 B | 1 | 2195 | 4546 | 4546 | 0.0% | 3 / 3 |
| 64 KiB | tenant/uuid (46 B) | 1024 B | 16 | 2195 | 4546 | 4546 | 0.0% | 3 / 3 |
| 4 KiB | path (44 B) | 16 B | 1 | 267 | 9091 | 8334 | 8.3% | 4 / 4 |
| 4 KiB | path (44 B) | 16 B | 16 | 395 | 14286 | 12500 | 12.5% | 4 / 4 |
| 4 KiB | path (44 B) | 128 B | 1 | 395 | 14286 | 12500 | 12.5% | 4 / 4 |
| 4 KiB | path (44 B) | 128 B | 16 | 651 | 25000 | 25000 | 0.0% | 4 / 4 |
| 4 KiB | path (44 B) | 1024 B | 1 | 2187 | 100000 | 100000 | 0.0% | 5 / 4 |
| 4 KiB | path (44 B) | 1024 B | 16 | 2187 | 100000 | 100000 | 0.0% | 5 / 4 |
| 16 KiB | path (44 B) | 16 B | 1 | 267 | 2223 | 1924 | 13.4% | 3 / 3 |
| 16 KiB | path (44 B) | 16 B | 16 | 395 | 3334 | 3031 | 9.0% | 3 / 3 |
| 16 KiB | path (44 B) | 128 B | 1 | 395 | 3334 | 3031 | 9.0% | 3 / 3 |
| 16 KiB | path (44 B) | 128 B | 16 | 651 | 5556 | 5264 | 5.2% | 3 / 3 |
| 16 KiB | path (44 B) | 1024 B | 1 | 2187 | 20000 | 20000 | 0.0% | 3 / 3 |
| 16 KiB | path (44 B) | 1024 B | 16 | 2187 | 20000 | 20000 | 0.0% | 3 / 3 |
| 64 KiB | path (44 B) | 16 B | 1 | 267 | 547 | 477 | 12.7% | 2 / 2 |
| 64 KiB | path (44 B) | 16 B | 16 | 395 | 807 | 741 | 8.1% | 3 / 2 |
| 64 KiB | path (44 B) | 128 B | 1 | 395 | 807 | 741 | 8.1% | 3 / 2 |
| 64 KiB | path (44 B) | 128 B | 16 | 651 | 1334 | 1266 | 5.0% | 3 / 3 |
| 64 KiB | path (44 B) | 1024 B | 1 | 2187 | 4546 | 4546 | 0.0% | 3 / 3 |
| 64 KiB | path (44 B) | 1024 B | 16 | 2187 | 4546 | 4546 | 0.0% | 3 / 3 |

### Value inlining threshold

100000 rows, tenant/uuid keys, one record per transaction. A row whose sealed entry is in a larger size class than the threshold keeps its key, address and IV in the leaf and its ciphertext out of line, either in chunk pages of its own or packed into shared value pages. "Only above the leaf limit" is the current rule (P-24) plus chunk pages (D-51) for what a leaf cannot hold. Space counts whole pages (156 B header and tag included) against keys plus values. Mixed values: 90% 100 B, 9% 2000 B, 1% 12000 B.

| page | values | out of line | pages | space | pages, packed | space, packed | pages per lookup |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4 KiB | 256 B | only above the leaf limit | 25863 | 3.50x | 25863 | 3.50x | 4.00 |
| 4 KiB | 256 B | above 4 KiB class | 25863 | 3.50x | 25863 | 3.50x | 4.00 |
| 4 KiB | 256 B | above 1 KiB class | 25863 | 3.50x | 25863 | 3.50x | 4.00 |
| 4 KiB | 256 B | above 256 B class | 106467 | 14.44x | 19882 | 2.69x | 5.00 |
| 4 KiB | 2 KiB | only above the leaf limit | 103451 | 2.02x | 103451 | 2.02x | 5.00 |
| 4 KiB | 2 KiB | above 4 KiB class | 103451 | 2.02x | 103451 | 2.02x | 5.00 |
| 4 KiB | 2 KiB | above 1 KiB class | 106467 | 2.08x | 91300 | 1.78x | 5.00 |
| 4 KiB | 2 KiB | above 256 B class | 106467 | 2.08x | 91300 | 1.78x | 5.00 |
| 4 KiB | 8 KiB | only above the leaf limit | 506467 | 2.51x | 423134 | 2.10x | 9.00 |
| 4 KiB | 8 KiB | above 4 KiB class | 506467 | 2.51x | 423134 | 2.10x | 9.00 |
| 4 KiB | 8 KiB | above 1 KiB class | 506467 | 2.51x | 423134 | 2.10x | 9.00 |
| 4 KiB | 8 KiB | above 256 B class | 506467 | 2.51x | 423134 | 2.10x | 9.00 |
| 4 KiB | mixed | only above the leaf limit | 27761 | 2.60x | 26928 | 2.52x | 4.05 |
| 4 KiB | mixed | above 4 KiB class | 27761 | 2.60x | 26928 | 2.52x | 4.05 |
| 4 KiB | mixed | above 1 KiB class | 27967 | 2.62x | 25769 | 2.42x | 4.14 |
| 4 KiB | mixed | above 256 B class | 27967 | 2.62x | 25769 | 2.42x | 4.14 |
| 16 KiB | 256 B | only above the leaf limit | 5602 | 3.03x | 5602 | 3.03x | 3.00 |
| 16 KiB | 256 B | above 4 KiB class | 5602 | 3.03x | 5602 | 3.03x | 3.00 |
| 16 KiB | 256 B | above 1 KiB class | 5602 | 3.03x | 5602 | 3.03x | 3.00 |
| 16 KiB | 256 B | above 256 B class | 101506 | 55.06x | 4761 | 2.58x | 4.00 |
| 16 KiB | 2 KiB | only above the leaf limit | 50402 | 3.94x | 50402 | 3.94x | 4.00 |
| 16 KiB | 2 KiB | above 4 KiB class | 50402 | 3.94x | 50402 | 3.94x | 4.00 |
| 16 KiB | 2 KiB | above 1 KiB class | 101506 | 7.94x | 26852 | 2.10x | 4.00 |
| 16 KiB | 2 KiB | above 256 B class | 101506 | 7.94x | 26852 | 2.10x | 4.00 |
| 16 KiB | 8 KiB | only above the leaf limit | 100802 | 2.00x | 100802 | 2.00x | 4.00 |
| 16 KiB | 8 KiB | above 4 KiB class | 101506 | 2.01x | 97827 | 1.94x | 4.00 |
| 16 KiB | 8 KiB | above 1 KiB class | 101506 | 2.01x | 97827 | 1.94x | 4.00 |
| 16 KiB | 8 KiB | above 256 B class | 101506 | 2.01x | 97827 | 1.94x | 4.00 |
| 16 KiB | mixed | only above the leaf limit | 9073 | 3.40x | 9073 | 3.40x | 3.00 |
| 16 KiB | mixed | above 4 KiB class | 8561 | 3.21x | 8525 | 3.20x | 3.01 |
| 16 KiB | mixed | above 1 KiB class | 13194 | 4.95x | 6439 | 2.41x | 3.10 |
| 16 KiB | mixed | above 256 B class | 13194 | 4.95x | 6439 | 2.41x | 3.10 |
| 64 KiB | 256 B | only above the leaf limit | 1356 | 2.94x | 1356 | 2.94x | 3.00 |
| 64 KiB | 256 B | above 4 KiB class | 1356 | 2.94x | 1356 | 2.94x | 3.00 |
| 64 KiB | 256 B | above 1 KiB class | 1356 | 2.94x | 1356 | 2.94x | 3.00 |
| 64 KiB | 256 B | above 256 B class | 100368 | 217.80x | 1176 | 2.55x | 3.00 |
| 64 KiB | 2 KiB | only above the leaf limit | 9110 | 2.85x | 9110 | 2.85x | 3.00 |
| 64 KiB | 2 KiB | above 4 KiB class | 9110 | 2.85x | 9110 | 2.85x | 3.00 |
| 64 KiB | 2 KiB | above 1 KiB class | 100368 | 31.41x | 6658 | 2.08x | 3.00 |
| 64 KiB | 2 KiB | above 256 B class | 100368 | 31.41x | 6658 | 2.08x | 3.00 |
| 64 KiB | 8 KiB | only above the leaf limit | 50100 | 3.98x | 50100 | 3.98x | 3.00 |
| 64 KiB | 8 KiB | above 4 KiB class | 100368 | 7.98x | 25454 | 2.02x | 3.00 |
| 64 KiB | 8 KiB | above 1 KiB class | 100368 | 7.98x | 25454 | 2.02x | 3.00 |
| 64 KiB | 8 KiB | above 256 B class | 100368 | 7.98x | 25454 | 2.02x | 3.00 |
| 64 KiB | mixed | only above the leaf limit | 2005 | 3.01x | 2005 | 3.01x | 3.00 |
| 64 KiB | mixed | above 4 KiB class | 2561 | 3.84x | 1812 | 2.72x | 3.01 |
| 64 KiB | mixed | above 1 KiB class | 10781 | 16.20x | 1598 | 2.40x | 3.10 |
| 64 KiB | mixed | above 256 B class | 10781 | 16.20x | 1598 | 2.40x | 3.10 |

### Decode cost

A full leaf of tenant/uuid keys and 128-byte values: time to decode the decrypted body, and the extra time prefix compression would add to restore its keys.

| page | rows per leaf | decode | prefix rebuild |
| --- | --- | --- | --- |
| 4 KiB | 9 | 0.5 us | 0.1 us |
| 16 KiB | 40 | 2.5 us | 0.4 us |
| 64 KiB | 162 | 11.4 us | 1.5 us |

### Engine

16 KiB pages, two mirrors in memory, transactions of 16 puts of 128-byte values under random 46-byte keys, V1Chacha. A rebuild is one member's; acceptance compares two. Reads are verified point reads, averaged over 1000.

| rows | commit / txn | full rebuild | per row | accept | pages written | read, rebuilt | read, +10% tail | rebuild of tail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1000 | 1384 us | 23.8 ms | 23 us | 2.5 ms | 58 | 143 us | 153 us | 6.7 ms (100 rows) |
| 10000 | 1084 us | 234.1 ms | 23 us | 19.9 ms | 566 | 202 us | 312 us | 63.9 ms (1000 rows) |
| 50000 | 1034 us | 1301.4 ms | 26 us | 106.7 ms | 2817 | 246 us | 904 us | 335.5 ms (5000 rows) |
| 200000 | 873 us | 4008.6 ms | 20 us | 350.3 ms | 11259 | 177 us | 3161 us | 1212.5 ms (20000 rows) |

