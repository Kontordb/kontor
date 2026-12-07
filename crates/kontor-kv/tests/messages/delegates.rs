//! A delegate over hours of log time, while members write, epochs rotate,
//! and its delegation ends or its delegate is revoked. The traces are
//! checked against `tla/Delegation.tla`.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::disallowed_methods,
    reason = "test-only code: a panic is a test failure (D-76); settings and traces are the environment's"
)]

use kontor_client::delegation::Grant;

use super::*;

/// The last hour a run reaches, from 0.
const HOURS: u64 = 5;

/// An entry, as the model has it.
struct Written {
    key: Vec<u8>,
    hour: u64,
}

struct Run {
    trace: Vec<String>,
    log: Vec<Written>,
    /// The delegation: first and last hour, and whether it may write.
    given: Option<(u64, u64, bool)>,
    /// How long the log was when it ended.
    ended: Option<usize>,
    /// How many reads the delegate could do: a run that reads nothing
    /// checks nothing.
    read: u32,
}

impl Run {
    fn event(&mut self, e: &str, more: &str) {
        self.trace.push(format!("[e |-> \"{e}\"{more}]"));
    }
}

async fn delegated(mut w: World, seed: u64) -> u32 {
    let mut rng = SimRng::from_seed(seed);
    let mut e = w.entropy.pop().unwrap();
    let (secret, public) = kem::generate(&mut e).unwrap();
    let erin = Signer::new(sig::generate::<S, _>(&mut e).unwrap());
    let mut c = Box::pin(w.create()).await;
    Box::pin(c.add_principal(&w.alice, erin.verifying_key(), Role::Delegate))
        .await
        .unwrap();
    let both = [&w.alice, &w.bob];
    let p = Box::pin(c.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
    let p = p.unwrap();
    let start = LogTime::from_u64(1_800_000_000_000).window();
    let home = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(seed ^ 0x6465));
    let remote = Remote::connect(w.wire.share()).await.unwrap();
    let o = Opening::<S, _, _, _>::guest(remote, vec![home.store()], e, Custody::new());
    let mut o = Box::pin(o).await.unwrap();
    Box::pin(o.catch_up()).await.unwrap();
    let mut g = Box::pin(o.finish()).await.unwrap();
    // The delegate seals under the window of its own clock, as a device
    // does: without one, it would keep the node's time when it opened.
    g.set_clock(Rc::new(w.clock.share()));

    let mut run = Run {
        trace: Vec::new(),
        log: Vec::new(),
        given: None,
        ended: None,
        read: 0,
    };
    let (mut hour, mut rotations, mut writes) = (0u64, 0u32, 0u32);
    for _ in 0..30 {
        match rng.below(9) {
            0 if hour < HOURS => {
                w.sleep(1).await;
                hour += 1;
                run.event("tick", "");
            }
            1 if rotations < 2 => {
                Box::pin(c.rotate_epoch(&w.alice, p)).await.unwrap();
                rotations += 1;
                run.event("rotate", "");
            }
            2 if run.given.is_none() => {
                let first = rng.below(HOURS + 1);
                let last = first + rng.below(HOURS + 1 - first);
                let write = rng.below(2) == 0;
                let grant = Grant {
                    delegate: erin.id(),
                    partition: p,
                    windows: start + first..=start + last,
                    write,
                    to: &public,
                    enclave: None,
                };
                let keys = Box::pin(c.delegate(&w.alice, grant)).await.unwrap();
                Box::pin(g.catch_up()).await.unwrap();
                let r = Box::pin(g.receive_delegation(&keys, erin.id(), &secret)).await;
                assert_eq!(r, Ok(p));
                run.given = Some((first, last, write));
                let more = format!(", first |-> {first}, last |-> {last}, write |-> {}", {
                    if write { "TRUE" } else { "FALSE" }
                });
                run.event("delegate", &more);
            }
            3 | 4 => {
                let key = format!("m{writes}").into_bytes();
                writes += 1;
                put(&mut c, p, &w.dave, &key, b"1").await;
                run.log.push(Written { key, hour });
                run.event("write", ", who |-> \"member\"");
            }
            5 if run.given.is_some() => {
                let key = format!("d{writes}").into_bytes();
                writes += 1;
                Box::pin(g.catch_up()).await.unwrap();
                match try_put(&mut g, p, &erin, &key, b"1").await {
                    Ok(()) => {
                        // Scope.
                        let (first, last, write) = run.given.unwrap();
                        assert!(write && (first..=last).contains(&hour), "seed {seed}");
                        assert!(run.ended.is_none(), "seed {seed}");
                        run.log.push(Written { key, hour });
                        run.event("write", ", who |-> \"delegate\"");
                    }
                    Err(KvError::KeyCustody | KvError::Unauthorized) => {
                        run.event("refused", "");
                    }
                    Err(e) => panic!("seed {seed}: {e:?}"),
                }
            }
            6 if run.given.is_some() && run.ended.is_none() => {
                if rng.below(2) == 0 {
                    Box::pin(c.end_delegation(&w.alice, erin.id(), p))
                        .await
                        .unwrap();
                } else {
                    Box::pin(c.revoke(&w.alice, erin.id())).await.unwrap();
                }
                run.ended = Some(run.log.len());
                run.event("end", "");
            }
            7 | 8 if !run.log.is_empty() => {
                let i = rng.index(run.log.len());
                Box::pin(g.catch_up()).await.unwrap();
                let entry = run.log.get(i).unwrap();
                let ok = Box::pin(g.get(p, &entry.key, None)).await;
                let ok = match ok {
                    Ok(v) => v.is_some(),
                    Err(KvError::KeyCustody) => false,
                    Err(e) => panic!("seed {seed}: {e:?}"),
                };
                if ok {
                    // ReadScope and NoReadAfterEnd.
                    let (first, last, _) = run.given.unwrap();
                    assert!((first..=last).contains(&entry.hour), "seed {seed}");
                    assert!(run.ended.is_none_or(|end| i < end), "seed {seed}");
                    run.read += 1;
                }
                let more = format!(", i |-> {}, ok |-> {}", i + 1, {
                    if ok { "TRUE" } else { "FALSE" }
                });
                run.event("read", &more);
            }
            _ => {}
        }
    }
    if let Ok(dir) = std::env::var("KONTOR_SIM_TRACE_DIR") {
        let dir = std::path::Path::new(&dir).join(format!("delegation-{seed}"));
        std::fs::create_dir_all(&dir).unwrap();
        let trace = run.trace.join(",\n  ");
        let module = format!("---- MODULE SimTrace ----\nTrace == <<\n  {trace}\n>>\n====\n");
        std::fs::write(dir.join("SimTrace.tla"), module).unwrap();
    }
    run.read
}

/// Whatever hours a delegation covers, and however it ends, its delegate
/// writes and reads only in them, and reads nothing written after.
#[test]
fn a_delegate_keeps_to_its_windows_over_many_runs() {
    let setting = |name| std::env::var(name).ok().map(|s| s.parse::<u64>().unwrap());
    let from = setting("KONTOR_SIM_FROM").unwrap_or(0);
    let seeds = setting("KONTOR_SIM_SEEDS").unwrap_or(12);
    let read = Rc::new(Cell::new(0));
    for seed in from..from + seeds {
        let read = Rc::clone(&read);
        run(seed, move |w| async move {
            let n = Box::pin(delegated(w, seed)).await;
            read.set(read.get() + n);
        });
    }
    assert!(read.get() > 0);
}
