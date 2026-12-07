//! A device that queues writes and sends them over a network that holds
//! requests back and loses answers, while another client writes. The traces
//! are checked against `tla/OfflineSubmission.tla`.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::disallowed_methods,
    reason = "test-only code: a panic is a test failure (D-76); settings and traces are the environment's"
)]

use alloc::collections::BTreeMap;

use kontor_client::offline::{Outcome, Resolution, WINDOW};
use kontor_page::manifest::SignedLogManifest;

use super::*;

const NOW: u64 = 1_800_000_000_000;
/// The keys queued writes and the other client's writes share.
const KEYS: [&str; 2] = ["k1", "k2"];

/// A request held back in the network: whose, and whether it replaces a
/// discarded write.
struct Held {
    request: Vec<u8>,
    id: u64,
    void: bool,
}

struct Run {
    trace: Vec<String>,
    /// The id of each queued write, by its sequence number.
    ids: BTreeMap<u64, u64>,
    held: Vec<Held>,
    /// What the device said became of each write.
    settled: BTreeMap<u64, &'static str>,
}

fn set(keys: &[&str]) -> String {
    let quoted: Vec<String> = keys.iter().map(|k| format!("\"{k}\"")).collect();
    format!("{{{}}}", quoted.join(", "))
}

const fn tla(b: bool) -> &'static str {
    if b { "TRUE" } else { "FALSE" }
}

fn says(status: u8) -> &'static str {
    // The node's error codes: kontor-wire's ERRORS, from 1.
    match status {
        0 => "ok",
        9 => "duplicate",
        10 => "conflict",
        s => panic!("the node answered {s}"),
    }
}

fn outcome(o: &Outcome<[u8; 32]>) -> &'static str {
    match o {
        Outcome::Committed(_) => "committed",
        Outcome::Aborted(KvError::Conflict) => "aborted",
        Outcome::Discarded => "discarded",
        Outcome::Aborted(e) => panic!("aborted: {e:?}"),
    }
}

impl Run {
    fn event(&mut self, e: &str, more: &str) {
        self.trace.push(format!("[e |-> \"{e}\"{more}]"));
    }

    fn of(&self, request: &[u8]) -> u64 {
        let mut r = Reader::new(request.get(1..).unwrap());
        let m = SignedLogManifest::<S>::decode(r.bytes32().unwrap()).unwrap();
        *self.ids.get(&m.manifest().seq.to_u64()).unwrap()
    }

    /// Records what the wire saw of one call by the device: the requests it
    /// sent, what became of each, and as each answer reached the device,
    /// what it settled, from `settled` in order. `void`: they replace a
    /// discarded write.
    fn sent(&mut self, w: &World, void: bool, settled: &[(u64, &'static str)]) {
        let mut settled = settled.iter();
        // A fault no request met is not kept for the next.
        w.wire.hold.set(false);
        w.wire.lose_next.set(false);
        let orders: Vec<Order> = w.wire.orders.borrow_mut().drain(..).collect();
        for o in orders {
            let id = self.of(&o.request);
            self.event(
                if void { "void" } else { "send" },
                &format!(", id |-> {id}"),
            );
            let Some(status) = o.said else {
                self.held.push(Held {
                    request: o.request,
                    id,
                    void,
                });
                continue;
            };
            let more = format!(", id |-> {id}, void |-> {}", tla(void));
            self.event("node", &format!("{more}, says |-> \"{}\"", says(status)));
            if o.heard {
                let (settled, outcome) = settled.next().unwrap();
                assert_eq!(*settled, id);
                self.settle(id, outcome);
            } else {
                self.event("lose", &more);
            }
        }
        assert!(settled.next().is_none());
    }

    fn settle(&mut self, id: u64, o: &'static str) {
        self.event("settle", &format!(", id |-> {id}, outcome |-> \"{o}\""));
        assert!(self.settled.insert(id, o).is_none());
    }

    /// The held requests that `which` picks reach the node at last; the
    /// device no longer waits for their answers.
    async fn release(&mut self, w: &World, which: impl Fn(&Held) -> bool) {
        let held = core::mem::take(&mut self.held);
        let (now, later): (Vec<Held>, Vec<Held>) = held.into_iter().partition(which);
        self.held = later;
        for h in now {
            let mut node = w.wire.node.take().unwrap();
            let answer = serve::<S, _>(&mut node, w.wire.device.get(), &h.request).await;
            w.wire.node.set(Some(node));
            let more = format!(", id |-> {}, void |-> {}", h.id, tla(h.void));
            let status = *answer.first().unwrap();
            self.event("node", &format!("{more}, says |-> \"{}\"", says(status)));
            self.event("lose", &more);
        }
    }
}

/// Holds back the next request, or loses its answer, or neither.
fn fault(w: &World, rng: &mut SimRng) {
    match rng.below(4) {
        0 => w.wire.hold.set(true),
        1 => w.wire.lose_next.set(true),
        _ => {}
    }
}

async fn wander(mut w: World, seed: u64) -> BTreeMap<u64, &'static str> {
    let mut rng = SimRng::from_seed(seed);
    let mut c = Box::pin(w.create()).await;
    let both = [&w.alice, &w.bob];
    let p = Box::pin(c.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
    let p = p.unwrap();
    // The other client, opened before anything is queued.
    let o = Box::pin(w.newcomer(w.wire.share())).await.unwrap();
    let mut other = Box::pin(o.finish()).await.unwrap();
    // Each learns the node's time, and so the window it orders in: their
    // first try is refused, and repeated, otherwise.
    put(&mut c, p, &w.dave, b"warm", b"1").await;
    put(&mut other, p, &w.alice, b"warm", b"2").await;
    Box::pin(c.catch_up()).await.unwrap();
    let base = c.begin(p).unwrap().read_version().to_u64();
    w.wire.orders.borrow_mut().clear();

    let mut run = Run {
        trace: Vec::new(),
        ids: BTreeMap::new(),
        held: Vec::new(),
        settled: BTreeMap::new(),
    };
    let mut queued = 0u64;
    for _ in 0..40 {
        // The network is back.
        if let Some(node) = w.wire.parked.take() {
            w.wire.node.set(Some(node));
        }
        match rng.below(8) {
            0 | 1 if queued < 4 => {
                let mut t = c.begin(p).unwrap();
                let rv = t.read_version().to_u64() - base;
                let mut reads = Vec::new();
                for k in KEYS {
                    if rng.below(2) == 0 {
                        Box::pin(c.txn_get(&mut t, k.as_bytes())).await.unwrap();
                        reads.push(k);
                    }
                }
                let mut writes = vec![*KEYS.get(rng.index(2)).unwrap()];
                if rng.below(3) == 0 {
                    writes = KEYS.to_vec();
                }
                for k in &writes {
                    t.put(k.as_bytes(), b"device");
                }
                // A row only this write writes: whether it is there tells
                // whether the write was ordered. No one reads it.
                t.put(format!("q{queued}").as_bytes(), b"1");
                let id = Box::pin(c.queue(t, &w.dave, NOW)).await.unwrap();
                assert_eq!(id, queued);
                let seq = c.tentative().find(|t| t.id() == id).unwrap().seq();
                run.ids.insert(seq.to_u64(), id);
                let more = format!(
                    ", id |-> {id}, rv |-> {rv}, reads |-> {}, writes |-> {}",
                    set(&reads),
                    set(&writes)
                );
                run.event("queue", &more);
                queued += 1;
            }
            2 => {
                let k = *KEYS.get(rng.index(2)).unwrap();
                put(&mut other, p, &w.alice, k.as_bytes(), b"other").await;
                w.wire.orders.borrow_mut().clear();
                run.event("other", &format!(", k |-> \"{k}\""));
            }
            3 => {
                Box::pin(c.catch_up()).await.unwrap();
            }
            4 => {
                run.release(&w, |h| !h.void).await;
                fault(&w, &mut rng);
                let report = Box::pin(c.submit_tentative(&w.dave, NOW, WINDOW)).await;
                let settled: Vec<_> = report
                    .settled
                    .iter()
                    .map(|(t, o)| (t.id(), outcome(o)))
                    .collect();
                run.sent(&w, false, &settled);
            }
            5 | 6 => {
                let pending: Vec<u64> = c.tentative().map(|t| t.id()).collect();
                if pending.is_empty() {
                    continue;
                }
                let id = *pending.get(rng.index(pending.len())).unwrap();
                let discard = rng.below(2) == 0;
                run.release(&w, |h| h.void == discard && (!discard || h.id == id))
                    .await;
                fault(&w, &mut rng);
                let how = if discard {
                    Resolution::Discard
                } else {
                    Resolution::Submit
                };
                let r = Box::pin(c.resolve_tentative(id, how, &w.dave)).await;
                let asked = !w.wire.orders.borrow().is_empty();
                match r {
                    Ok(Some((_, Outcome::Discarded))) if !asked => {
                        run.sent(&w, discard, &[]);
                        run.event("drop", &format!(", id |-> {id}"));
                        assert!(run.settled.insert(id, "discarded").is_none());
                    }
                    Ok(Some((t, o))) => run.sent(&w, discard, &[(t.id(), outcome(&o))]),
                    Err(KvError::Io(_)) => run.sent(&w, discard, &[]),
                    r => panic!("seed {seed}: {:?}", r.map(|x| x.map(|(t, _)| t.id()))),
                }
            }
            _ => run.release(&w, |_| true).await,
        }
    }
    // Whatever was held back arrives.
    if let Some(node) = w.wire.parked.take() {
        w.wire.node.set(Some(node));
    }
    run.release(&w, |_| true).await;

    // What the device said of each write is what the log holds.
    Box::pin(other.catch_up()).await.unwrap();
    for (id, said) in &run.settled {
        let row = Box::pin(other.get(p, format!("q{id}").as_bytes(), None)).await;
        let ordered = row.unwrap().is_some();
        assert_eq!(ordered, *said == "committed", "seed {seed}: {id} {said}");
    }
    assert_eq!(
        run.settled.len() + c.tentative().count(),
        usize::try_from(queued).unwrap()
    );

    if let Ok(dir) = std::env::var("KONTOR_SIM_TRACE_DIR") {
        let dir = std::path::Path::new(&dir).join(format!("offline-{seed}"));
        std::fs::create_dir_all(&dir).unwrap();
        let trace = run.trace.join(",\n  ");
        let module = format!("---- MODULE SimTrace ----\nTrace == <<\n  {trace}\n>>\n====\n");
        std::fs::write(dir.join("SimTrace.tla"), module).unwrap();
    }
    run.settled
}

/// Over a network that delays requests and loses answers, what a device is
/// told of each queued write is true, and stays true.
#[test]
fn queued_writes_settle_truly_over_a_faulty_network() {
    let setting = |name| std::env::var(name).ok().map(|s| s.parse::<u64>().unwrap());
    let from = setting("KONTOR_SIM_FROM").unwrap_or(0);
    let seeds = setting("KONTOR_SIM_SEEDS").unwrap_or(12);
    let seen = Rc::new(RefCell::new(BTreeMap::<&'static str, u32>::new()));
    for seed in from..from + seeds {
        let seen = Rc::clone(&seen);
        run(seed, move |w| async move {
            for o in Box::pin(wander(w, seed)).await.into_values() {
                *seen.borrow_mut().entry(o).or_default() += 1;
            }
        });
    }
    // Every outcome came up.
    let seen = seen.borrow();
    for o in ["committed", "aborted", "discarded"] {
        assert!(seen.get(o).is_some(), "{o}: {seen:?}");
    }
}
