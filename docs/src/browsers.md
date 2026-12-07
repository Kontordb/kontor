# What browsers keep

A device in a browser keeps everything in the site's storage: its pages in
the Origin Private File System (OPFS) or IndexedDB, its small files and its
sealed keys in IndexedDB, and the writes it queued while offline among its
pages. This page says how long browsers keep that storage, what they delete
and when, and what that means for a device. It is drawn from the browsers'
own documentation (sources at the end), not from measurements of our own.

## How browsers keep a site's storage

Storage is **best-effort** by default: kept while the site is under its
quota, the disk has room, and the user does not clear it. A site can ask for
**persistent** storage with `navigator.storage.persist()`, which Kontor's
`persist()` calls and whose answer it returns (D-90).

| | Chrome, Edge | Firefox | Safari (17 and later) |
|---|---|---|---|
| Quota per site | 60% of the disk | best-effort: 10% of the disk or 10 GiB, whichever is less; persistent: 50% of the disk | 60% of the disk in the browser, 15% in other apps |
| Deletes best-effort data | under storage pressure, least recently used sites first | the same | the same; and, with tracking prevention on, all data scripts wrote for a site the user has not interacted with in 7 days of browser use |
| Deletes persistent data | only when the user does | only when the user does | "might" exclude it from eviction |
| Grants `persist()` | by itself, from how much the user uses the site; no prompt | asks the user | by itself, by heuristics such as being a Home Screen web app; no prompt |
| Private windows | deleted when the session ends | the same | the same |

In every browser, eviction is **all or nothing per site**: all of its
storage is deleted at once, never part of it.

## What that means for a device

**Nothing half-deleted.** Because a browser deletes a site's storage
whole, a device is never left with some pages and not others, or keys
without pages. What it can lose is everything at once: the next `load`
finds no device.

**What is lost with the device:**

- its keys: the device is gone, as if the machine were lost. Remove it from
  the domain and add a new one, or recover with the recovery codes or the
  domain's other devices ([walkthrough](walkthrough.md));
- **its queued writes**, which never reached a node. Nothing else knows of
  them. A write the node already ordered is safe; one still queued is gone,
  and the application is not told, because there is no device left to tell
  it;
- its copy of what it had read: nothing that matters, as the node and the
  other devices have the data.

**Safari's seven days.** With tracking prevention on (the default), Safari
deletes what a site's scripts stored if the user has not interacted with the
site for seven days of browser use. That covers IndexedDB and OPFS, so it
covers a Kontor device and its queued writes. A device used less often than
weekly in Safari should be treated as temporary. Neither Apple's nor
Mozilla's documentation says whether a Home Screen web app or persistent
storage is exempt; do not count on it.

**Durability within a session.** A sync returns only once IndexedDB has
committed a transaction with strict durability, or OPFS has flushed (P-67).
Pages appended since the last sync are lost if the tab closes, as unsynced
pages are lost when a process dies; a queued write is synced before `queue`
returns.

## What to do

1. Call `persist()` when the device is made, and warn the user if the
   browser says no.
2. Send queued writes as soon as the node can be reached; do not let them
   wait in the browser for days.
3. Treat a browser device as one of several: give the domain another
   device or recovery codes, so that losing a browser's storage loses
   nothing but that device.
4. Do not keep a device in a private window beyond the session.

## Sources

- [Storage quotas and eviction criteria](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria),
  MDN (revised January 2026).
- [Updates to Storage Policy](https://webkit.org/blog/14403/updates-to-storage-policy/),
  WebKit (August 2023).

Not yet done: measuring these in each browser, rather than relying on what
their makers document.
