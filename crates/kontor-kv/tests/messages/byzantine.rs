//! A node that shows each client whatever history it likes. The traces are
//! checked against `tla/ClientNode.tla`.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::disallowed_methods,
    reason = "test-only code: a panic is a test failure (D-76); settings and traces are the environment's"
)]

use super::*;

/// What a client has seen of the log: each entry as a number.
struct Shown {
    name: &'static str,
    client: Option<Remotely>,
    /// Which of the node's histories it is shown.
    branch: usize,
    view: Vec<usize>,
    next: u64,
}

/// A node that keeps several histories, and shows each client any of them.
struct Byzantine {
    branches: Vec<(Option<Server>, SimDisk)>,
    /// Every log entry there has been, by its hash.
    entries: Vec<[u8; 32]>,
    trace: Vec<String>,
}

impl Byzantine {
    fn event(&mut self, c: &str, e: &str, more: &str) {
        self.trace
            .push(format!("[e |-> \"{e}\", c |-> \"{c}\"{more}]"));
    }

    /// Notes what a client has followed since the last time.
    async fn note(&mut self, d: &mut Shown, w: &World, log: &NoteKey) {
        let head = d.client.as_mut().unwrap().gossip(log).await.unwrap();
        let mut node = w.wire.node.take().unwrap();
        let size: usize = head.lines().nth(1).unwrap().parse().unwrap();
        while d.view.len() < size {
            let f = node.frame(d.next).await.unwrap().unwrap();
            d.next = f.id + 1;
            let h = kontor_witness::tree::leaf(&[&[f.kind], &f.payload]);
            let known = self.entries.iter().position(|x| *x == h);
            let id = known.unwrap_or_else(|| {
                self.entries.push(h);
                self.event(d.name, "write", "");
                self.entries.len() - 1
            });
            d.view.push(id);
            self.event(d.name, "show", &format!(", id |-> {}", id + 1));
        }
        w.wire.node.set(Some(node));
    }
}

/// Remembers requests to the witness and the status of its answers.
struct Minutes {
    post: Post,
    asked: Vec<(u64, usize, u16)>,
}

impl Cosigner for Minutes {
    async fn add_checkpoint(&mut self, request: &str) -> Result<Response, IoError> {
        let r = self.post.add_checkpoint(request).await?;
        let old = request
            .lines()
            .next()
            .unwrap()
            .strip_prefix("old ")
            .unwrap();
        // The note follows an empty line: origin, size, root.
        let note = request.split_once("\n\n").unwrap().1;
        let size = note.lines().nth(1).unwrap().parse().unwrap();
        self.asked.push((old.parse().unwrap(), size, r.status));
        Ok(r)
    }
}

/// Two clients, a witness, and a node that forks and rolls back at random.
/// Returns how many forks and rollbacks the clients reported.
async fn deceive(mut w: World, seed: u64) -> (u32, u32) {
    let mut rng = SimRng::from_seed(seed);
    let n = Notary::new();
    let mut c = Box::pin(w.create()).await;
    let both = [&w.alice, &w.bob];
    let mode = Mode::Serializable;
    let p = Box::pin(c.create_partition(&w.alice, KS, mode, both)).await;
    let p = p.unwrap();
    drop(c);
    let first = copy(&w.disk, &w.clock, &[]).await;
    let mut node = Byzantine {
        branches: vec![(Some(first.0), first.1)],
        entries: Vec::new(),
        trace: Vec::new(),
    };
    let mut devices = ["a", "b"].map(|name| Shown {
        name,
        client: None,
        branch: 0,
        view: Vec::new(),
        next: 0,
    });
    // The longest history the witness confirmed.
    let mut proved: Vec<usize> = Vec::new();
    let (mut forks, mut rollbacks) = (0, 0);
    for step in 0..60u8 {
        let d = devices.get_mut(rng.index(2)).unwrap();
        if rng.below(6) == 0 {
            // Another history from here on, perhaps an old or a new one.
            let from = rng.index(node.branches.len());
            d.branch = from;
            if node.branches.len() < 4 {
                let disk = &node.branches.get(from).unwrap().1;
                let (server, disk) = copy(disk, &w.clock, &[]).await;
                d.branch = node.branches.len();
                node.branches.push((Some(server), disk));
            }
        }
        let server = node.branches.get_mut(d.branch).unwrap().0.take();
        w.wire.node.set(server);
        if d.client.is_none() {
            let e = SimEntropy::new(SimRng::from_seed(rng.below(u64::MAX)));
            w.entropy.push(e);
            let o = Box::pin(w.newcomer(w.wire.share())).await.unwrap();
            d.client = Some(Box::pin(o.finish()).await.unwrap());
            d.view.clear();
            d.next = 0;
            node.event(d.name, "forget", "");
        }
        let client = d.client.as_mut().unwrap();
        let mut ok = Box::pin(client.catch_up()).await.is_ok();
        if ok && rng.below(2) == 0 {
            let mut t = client.begin(p).unwrap();
            t.put(&[step], &[step]);
            ok = Box::pin(client.commit(t, &w.dave)).await.is_ok();
        }
        if ok {
            node.note(d, &w, &n.log).await;
        }
        if ok && rng.below(2) == 0 {
            let client = d.client.as_mut().unwrap();
            let mut m = Minutes {
                post: n.post(),
                asked: Vec::new(),
            };
            let r = Box::pin(client.attest(&mut m, &n.known, &n.log)).await;
            for (old, size, status) in m.asked {
                let more = format!(", old |-> {old}, size |-> {size}");
                node.event(d.name, "ask", &more);
                node.event(d.name, "answer", &format!(", status |-> {status}"));
            }
            match r {
                Ok(_) => {
                    assert!(d.view.starts_with(&proved), "seed {seed}");
                    proved.clone_from(&d.view);
                }
                Err(KvError::Fork) => {
                    assert!(!d.view.starts_with(&proved), "seed {seed}");
                    forks += 1;
                }
                Err(KvError::Rollback) => {
                    assert!(d.view.len() < proved.len(), "seed {seed}");
                    rollbacks += 1;
                    node.event(d.name, "rollback", "");
                }
                Err(e) => panic!("seed {seed}: {e:?}"),
            }
            ok = r.is_ok();
        }
        // Whoever was deceived starts over.
        if !ok {
            d.client = None;
        }
        let server = w.wire.node.take();
        node.branches.get_mut(d.branch).unwrap().0 = server;
    }
    if let Ok(dir) = std::env::var("KONTOR_SIM_TRACE_DIR") {
        let dir = std::path::Path::new(&dir).join(format!("byzantine-{seed}"));
        std::fs::create_dir_all(&dir).unwrap();
        let trace = node.trace.join(",\n  ");
        let module = format!("---- MODULE SimTrace ----\nTrace == <<\n  {trace}\n>>\n====\n");
        std::fs::write(dir.join("SimTrace.tla"), module).unwrap();
    }
    (forks, rollbacks)
}

/// Whatever history the node shows to whom, clients that ask the witness agree
/// on one, and see all that others saw before.
#[test]
fn a_byzantine_node_fools_nobody_who_asks() {
    let setting = |name| std::env::var(name).ok().map(|s| s.parse::<u64>().unwrap());
    let from = setting("KONTOR_SIM_FROM").unwrap_or(0);
    let seeds = setting("KONTOR_SIM_SEEDS").unwrap_or(12);
    let found = Rc::new(Cell::new((0, 0)));
    for seed in from..from + seeds {
        let found = Rc::clone(&found);
        run(seed, move |w| async move {
            let (f, r) = Box::pin(deceive(w, seed)).await;
            let (forks, rollbacks) = found.get();
            found.set((forks + f, rollbacks + r));
        });
    }
    let (forks, rollbacks) = found.get();
    assert!(forks > 0 && rollbacks > 0, "{forks} {rollbacks}");
}
