# Page format, version 1

Byte layouts implemented by `kontor-page`, following spec doc 14 §9
(D-171) and doc 10. All integers are big-endian. `D` is the suite's digest
length: 32 for `0x0001` and `0x0002`, 48 for `0x0003`. Every decoder
rejects non-canonical input: trailing bytes, non-zero padding, unsorted
keys or sets, and unknown codes. Choices the specification left open are
marked **(D-n)**, with their numbers in the spec's decision log.

## Header (140 bytes)

| Offset | Field | Size | Log page | Tree page |
|--------|-------|------|----------|-----------|
| 0 | `magic` | 4 | `KNTR` | `KNTR` |
| 4 | `format_version` | 2 | 1 **(D-205)** | 1 |
| 6 | `suite_id` | 2 | | |
| 8 | `domain_id` | 16 | | |
| 24 | `keyspace_id` | 16 | | |
| 40 | `partition_id` | 16 | blinded | blinded |
| 56 | `author_id` | 16 | non-zero | zero |
| 72 | `seq` | 8 | author sequence | zero |
| 80 | `page_index` | 4 | index in transaction | zero |
| 84 | `page_no` | 8 | zero | page number |
| 92 | `version` | 8 | zero | rebuild end position |
| 100 | `epoch` | 8 | submission epoch | end-position epoch |
| 108 | `siv` | 32 | zero | synthetic IV |

The page kind is not a field: the all-zero author ID is reserved, so a
non-zero author marks a log page **(D-205)**. Fields a kind does not use
must be zero.

Page hash: `H("kontor/v1/page-hash" || page)` over the whole page.

## Tree pages

`header (140) || ciphertext (page_size − 156) || tag (16)`, sealed with
synthetic-IV encryption under `S_e` for the header's epoch, with the header
(its `siv` zeroed) as associated data. The plaintext body:

```
node_type u8 (1 leaf, 2 internal) || level u8 || count u16 || items || zeros
```

Internal item: `key_len u16 || separator || page_no u64 || version u64 ||
hash (D)`. The first separator is empty; separators strictly increase.
Keys are at most 512 bytes **(D-206)**.

Leaf item: `key_len u16 || key || kind u8 || fields || siv (32) || ct_len
u32 || ciphertext`, keys strictly increasing.

| Kind | Fields |
|------|--------|
| 1 record | `epoch u64 || author_id (16) || seq u64 || page_index u32 || record_index u16 || position u64` |
| 2 merged value | `epoch u64 || position u64 || row_id (32) || subject` |

A record leaf entry carries the epoch the record was submitted in, besides
the fields doc 14 §4 lists, because the entry's key and associated data
depend on it **(D-207)**. `position` is the record's own log position, which
is the row's last write as of the rebuild (doc 14 §6). `subject` is `0`, or
`1 || tag (16) || generation u32`.

## Entries

### Record `r_i`

`op u8 || key_len u16 || key || value_len u32 || value`. Operations: 1 put,
2 delete (empty value), 3 counter add (8-byte signed delta), 4 shred (key =
16-byte subject tag, value = 4-byte generation) **(D-208)**.

### Record entry: two layers (D-209)

Associated data (55 bytes): `0x01 || partition_id || epoch || author_id ||
seq || page_index u32 || record_index u16`. `record_index` counts records in
the whole transaction, so it is also the Merkle leaf index **(D-210)**.

Outer layer, under `N_e`, padded with zeros to a size class:

```
subject (1 or 21) || record_count u16 || path_len u8 || path (path_len × D)
|| payload_len u32 || payload || zeros
```

`payload` is `blind (32) || record_len u32 || r_i` for an ordinary row. For
a subject row it is the same bytes sealed under `N_e,s` with the same
associated data (`siv (32) || ciphertext`), so shredding removes the
record, its key, and its blind, while members can still see which subject
generation an entry belongs to.

Size classes: 128, 256, 512, … bytes, capped at the largest outer
plaintext a leaf can hold next to a 512-byte key, which is also a class
**(D-211)**.

### Merged value

Sealed under `N_e` (or `N_e,s`) for the rebuild's end epoch. Associated
data (57 bytes): `0x02 || partition_id || row_id || end_position`.
Plaintext: `merge_blind (32) || value_len u32 || value`, where
`merge_blind = KDF(N_e, "kontor/v1/merge-blind" || row_id || end)`
(D-188).

## Log pages

`header (140) || body (page_size − 140)`, no encryption. A transaction
is the envelope followed by its entries, over consecutive page indices:

```
body = env_len u32 || envelope fragment || count u16
       || (ct_len u32 || siv (32) || ciphertext) × count || zeros
```

The envelope fills pages first; each entry goes on the current page if it
fits, otherwise on the next. Entries never straddle pages. The layout is
unique, and readers check it **(D-212)**.

### Envelope: the author content statement

```
version u8 (1) || partition_id || author_id || seq u64 || kind u8
|| read_version u64 || record_count u16 || R (D)
|| read_count u32 || read_set (32 each, sorted, unique)
|| write_count u32 || write_set (32 each, sorted, unique)
|| signature (3375)
```

The signature, context `txn`, covers every field before it except the
version byte. Kinds: 1 serializable, 2 mergeable, 3 shred. The statement
also signs the kind and record count **(D-213)**.

`R` is the root of the commitment tree over `c_i = H("kontor/v1/commit" ||
r_i || blind_i)`, with RFC 9162 shape and `H("kontor/v1/merkle-node" || l
|| r)` for interior nodes **(D-214)**.

## Manifests and chains

**Log manifest** (signed by the submitter, D-178):

```
domain || keyspace || partition || author_id || seq || epoch
|| page_count u32 || page hashes (D each)
|| submitter_id (16) || statement_hash (D) || signature
```

`statement_hash = H("kontor/v1/statement" || message || author
signature)`. The submitter signs, with context `submit`, `statement_hash ||
H("kontor/v1/manifest" || "log" || manifest fields)`. The submitter
statement lives in the manifest, not in the pages, because the manifest
lists the pages' hashes **(D-215)**.

**Log link** (D-149, D-173): `position u64 || log_time u64 || control_pos
u64 || manifest_hash (D) || prev (D)`. The chain hash is
`H("kontor/v1/log-chain" || link)`, and `manifest_hash = H("kontor/v1/manifest"
|| "signed-log" || signed manifest)`.

**Rebuild manifest:** location, previous accepted manifest hash, start and
end positions, end epoch, log chain hash at the end, the root reference
(or none), next page number, every new page with its hash, leaf lineage
(old leaf ID to new leaf IDs, D-156), and a verdict for every transaction
in the span (1 applied, 2 mismatch: D-185, D-195). Each rebuilder signs
`H("kontor/v1/manifest" || "rebuild" || encoding)` with context `rebuild`;
two distinct rebuilders make an `AcceptedRoot` (D-116).

**Re-certification record** (D-120, D-143): location, reason, old-to-new
rebuild manifest hashes, and old-to-new log manifest hashes per position,
signed with context `recert` by a threshold of admins.

## Verification

```
RawPage → Page<Verified>   hash against the signed log manifest, an accepted
                           root, or the parent's child reference
        → Page<Opened>     tree pages only: decrypted under S_e
        → Entry<Sealed>    from a leaf, or from a whole log transaction
        → Entry<Opened>    decrypted under N_e (and N_e,s)
        → Entry<Verified>  record: commitment and Merkle path against the
                           author's verified statement; a leaf record must
                           be a put with the leaf's key. Merged value: its
                           page chains to an accepted root.
```
