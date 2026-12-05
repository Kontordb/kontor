//! `kontor`: a domain of one's own, on a storage node that is not trusted.
//!
//! ```text
//! kontor key     --dir <directory> --log <name>
//! kontor init    --dir <directory> --node <identity>@<address>
//!                (--witness <name>=<identity>@<address>
//!                 | --witness <verifier key>@<URL> | --no-witness)
//! kontor sql     --dir <directory> [<statement>]
//! kontor forget  --dir <directory> <kind> <data subject>
//! kontor tend    --dir <directory>
//! kontor recover (as init)
//! kontor apply   (as init) > <application>
//! kontor add     --dir <directory> (admin | member) < <application>
//! kontor members --dir <directory>
//! kontor remove  --dir <directory> <member>...
//! ```
//!
//! `key` makes the device's keys and prints what the node and the witness have
//! to be started with. `init` creates the domain and prints its recovery code:
//! whoever has the code can read everything. `recover` asks for it on standard
//! input, on a new device that used `key` with the same log name.
//!
//! `sql` reads statements from standard input unless it is given one. Each ends
//! with a semicolon at the end of a line. `forget` makes a person's rows
//! unreadable, which `tend` completes: those of every table that seals by a
//! subject of that kind (`SEALED BY SUBJECT (column) AS kind`; without `AS`,
//! the kind is the table's name, as `keyspace.table`). Run `tend` daily.
//!
//! Another device, or another person's, sends an application. Once an admin has
//! added it, it can use `sql`. Make sure who sent it: it can read everything.
//! `remove` takes the members as `add` named them, and keeps new data from them.
//!
//! The witness shows whether the node hides anything (D-125). To do without one
//! has to be asked for. Any witness that speaks the C2SP protocol over HTTP or
//! HTTPS will do, if it knows the log (D-249): give its verifier key, as it
//! publishes it, and its URL.

#![cfg(unix)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use core::net::SocketAddr;
use std::io::{BufRead as _, Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use kontor_caps::{Entropy as _, IoError, PeerIdentity, SecretStore as _};
use kontor_client::database::{Answer, Database};
use kontor_client::group::sign_application;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Opening, Signer};
use kontor_crypto::sig::VerifyingKey;
use kontor_crypto::{HolderKey, V1Aes, kem};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{
    FileBlockStore, FileSecrets, HttpWitness, OsEntropy, SystemWallClock, TlsDialer, TransportKey,
};
use kontor_ir::{Statement, Value};
use kontor_log::KvError;
use kontor_log::check::PageSource as _;
use kontor_log::codec::{Reader, Writer};
use kontor_log::control::{Role, id_of};
use kontor_log::recovery::{Holder, Kind, Plan};
use kontor_mls::MlsMember;
use kontor_server::{hex, key_bytes};
use kontor_types::{DomainId, PageSize};
use kontor_wire::{Dialed, Kept, Remote, RemoteWitness};
use kontor_witness::note::{NoteKey, Verifier};
use kontor_witness::{Cosigner, Response};
use zeroize::Zeroizing;

type S = V1Aes;
type Node = Remote<S, Kept<S, Dialed<TlsDialer>, FileBlockStore>>;
type Me = Client<S, Node, FileBlockStore, OsEntropy>;

/// Pages per segment file.
const SLOTS: u64 = 4096;
/// Transactions after which the trees are rebuilt.
const BEHIND: usize = 1000;
/// Milliseconds.
const DAY: u64 = 86_400_000;

type Failure = Box<dyn core::error::Error>;

/// Where a witness is.
enum Reach {
    /// A Kontor witness, over a Kontor link.
    Link(Peer),
    /// Any C2SP witness, at this URL (D-249).
    Http(String),
}

/// A witness to ask.
enum Asked {
    Link(Box<RemoteWitness<Dialed<TlsDialer>>>),
    Http(HttpWitness),
}

impl Cosigner for Asked {
    async fn add_checkpoint(&mut self, request: &str) -> Result<Response, IoError> {
        match self {
            Self::Link(w) => w.add_checkpoint(request).await,
            Self::Http(w) => {
                let (status, body) = w.post(request.as_bytes()).map_err(|_| IoError::Device)?;
                let body = String::from_utf8(body).map_err(|_| IoError::Device)?;
                Ok(Response { status, body })
            }
        }
    }
}

/// A machine to reach.
#[derive(Clone, Copy)]
struct Peer {
    identity: PeerIdentity,
    address: SocketAddr,
}

impl Peer {
    fn read(s: &str) -> Option<Self> {
        let (id, address) = s.split_once('@')?;
        let identity = PeerIdentity::from_bytes(key_bytes(id)?);
        Some(Self {
            identity: kontor_host_std::usable(&identity).then_some(identity)?,
            address: address.parse().ok()?,
        })
    }
}

struct Options {
    dir: PathBuf,
    /// Options by name, for `init` to keep.
    set: BTreeMap<String, String>,
    words: Vec<String>,
}

fn options(args: impl Iterator<Item = String>) -> Result<Options, Failure> {
    let (mut set, mut words) = (BTreeMap::new(), Vec::new());
    let mut args = args.skip(1);
    while let Some(a) = args.next() {
        match a.strip_prefix("--") {
            None => words.push(a),
            Some("no-witness") => {
                set.insert("no-witness".into(), String::new());
            }
            Some(name @ ("dir" | "log" | "node" | "witness")) => {
                let v = args.next().ok_or(format!("{a} needs a value"))?;
                set.insert(name.into(), v);
            }
            Some(_) => return Err(format!("unknown option {a}").into()),
        }
    }
    let dir = set.remove("dir").ok_or("--dir is required")?;
    Ok(Options {
        dir: dir.into(),
        set,
        words,
    })
}

/// This device's keys, and how to reach the others.
struct Device {
    dir: PathBuf,
    transport: [u8; 32],
    log: NoteKey,
    me: Signer<S>,
    /// Rebuilds are checked by a second principal. With one device, it is the
    /// same one.
    second: Signer<S>,
    node: Option<Peer>,
    witness: Option<(Verifier, Reach)>,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the composition root keeps its own settings (D-66)"
)]
impl Device {
    /// Makes the device's keys.
    fn create(o: &Options) -> Result<(), Failure> {
        std::fs::create_dir_all(&o.dir)?;
        let mut store = FileSecrets::new(o.dir.join("device"));
        if !store.load()?.is_empty() {
            return Err("there is a device already".into());
        }
        let mut e = OsEntropy::open()?;
        let mut secrets = Zeroizing::new(vec![0; 64]);
        secrets.reserve_exact(140);
        e.fill(&mut secrets)?;
        for _ in 0..2 {
            let (_, code) = HolderKey::<S>::generate(&mut e)?;
            secrets.extend_from_slice(code.as_bytes());
        }
        store.replace(&secrets)?;
        Self::keep(&o.dir, &o.set)
    }

    fn keep(dir: &std::path::Path, set: &BTreeMap<String, String>) -> Result<(), Failure> {
        let lines: Vec<String> = set.iter().map(|(k, v)| format!("{k} {v}\n")).collect();
        std::fs::write(dir.join("settings"), lines.concat())?;
        Ok(())
    }

    /// The device, with settings from before and those in `o`.
    fn load(o: &Options) -> Result<Self, Failure> {
        let mut store = FileSecrets::new(o.dir.join("device"));
        let secrets = Zeroizing::new(store.load()?);
        let damaged = || "no device here: run `kontor key`";
        let (transport, rest) = secrets.split_first_chunk().ok_or_else(damaged)?;
        let (log, codes) = rest.split_first_chunk().ok_or_else(damaged)?;
        let codes = str::from_utf8(codes)?;
        let half = codes.len().checked_div(2).unwrap_or(0);
        let (a, b) = codes.split_at_checked(half).ok_or_else(damaged)?;
        let signer = |code| HolderKey::<S>::from_code(code).map(|k| Signer::new(k.sign));

        let text = std::fs::read_to_string(o.dir.join("settings"))?;
        let mut set: BTreeMap<String, String> = text
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        set.extend(o.set.clone());
        Self::keep(&o.dir, &set)?;
        let name = set.get("log").ok_or("--log is required")?;
        let node = set.get("node").map(|n| Peer::read(n).ok_or("--node"));
        let witness = set.get("witness").map(|w| {
            if w.contains("://") {
                let (vkey, url) = w.split_once('@').ok_or("--witness")?;
                let known = Verifier::parse(vkey).ok_or("--witness: not a verifier key")?;
                return Ok::<_, &str>((known, Reach::Http(url.into())));
            }
            let (name, peer) = w.split_once('=').ok_or("--witness")?;
            let peer = Peer::read(peer).ok_or("--witness")?;
            let known = Verifier::witness(name, &peer.identity.to_bytes());
            Ok((known.ok_or("--witness")?, Reach::Link(peer)))
        });
        let witness = witness.transpose()?;
        if node.is_some() && witness.is_none() && !set.contains_key("no-witness") {
            return Err("--witness or --no-witness is required".into());
        }
        Ok(Self {
            dir: o.dir.clone(),
            transport: *transport,
            log: NoteKey::log(name, log).ok_or("--log: not a usable name")?,
            me: signer(a)?,
            second: signer(b)?,
            node: node.transpose()?,
            witness,
        })
    }

    fn key(&self) -> Result<TransportKey, Failure> {
        Ok(TransportKey::from_seed(&self.transport)?)
    }

    fn dial(&self, to: Peer) -> Result<Dialed<TlsDialer>, Failure> {
        let known = BTreeMap::from([(to.identity, to.address)]);
        let dialer = TlsDialer::new(self.key()?, known);
        Ok(Dialed::new(dialer, to.identity))
    }

    /// A connection to the node, and this client's own storage.
    async fn parts(&self) -> Result<(Node, Vec<FileBlockStore>, Custody<S>), Failure> {
        let to = self.node.ok_or("--node is required")?;
        let copy = FileBlockStore::open(&self.dir.join("log"), PageSize::MIN, SLOTS)?;
        let link = Kept::open(self.dial(to)?, vec![copy], PageSize::MIN).await;
        let link = link.map_err(|e| match e {
            KvError::Rollback => "the node lacks commits that this device has seen".into(),
            e => Failure::from(e),
        })?;
        let node = Remote::connect(link).await?;
        let home = FileBlockStore::open(&self.dir.join("data"), node.page_size(), SLOTS)?;
        let roots = FileSecrets::new(self.dir.join("roots"));
        Ok((node, vec![home], Custody::stored(Box::new(roots))?))
    }

    fn ask(&self, at: &Reach) -> Result<Asked, Failure> {
        Ok(match at {
            Reach::Link(peer) => Asked::Link(Box::new(RemoteWitness(self.dial(*peer)?))),
            Reach::Http(url) => Asked::Http(HttpWitness::new(url)?),
        })
    }

    /// Checks with the witness that the node hides nothing.
    async fn attest(&self, c: &mut Me) -> Result<(), Failure> {
        if let Some((known, at)) = &self.witness {
            let mut w = self.ask(at)?;
            let r = Box::pin(c.attest(&mut w, known, &self.log)).await;
            r.map_err(distrust)?;
        }
        Ok(())
    }

    async fn check(
        &self,
        o: &mut Opening<S, Node, FileBlockStore, OsEntropy>,
    ) -> Result<(), Failure> {
        Box::pin(o.catch_up()).await?;
        if let Some((known, at)) = &self.witness {
            let mut w = self.ask(at)?;
            let r = Box::pin(o.attest(&mut w, known, &self.log)).await;
            r.map_err(distrust)?;
        }
        Ok(o.check(None)?)
    }

    async fn open(&self) -> Result<Me, Failure> {
        let (node, home, custody) = self.parts().await?;
        let mut o = Opening::new(node, home, OsEntropy::open()?, custody).await?;
        let saved = o.stored_group()?.ok_or("the domain was not set up")?;
        let group = MlsMember::load(saved, OsEntropy::open()?)?;
        o.join(Box::new(group))?;
        self.check(&mut o).await?;
        let mut c = Box::pin(o.finish()).await?;
        c.set_clock(Rc::new(SystemWallClock));
        Ok(c)
    }

    async fn init(&self) -> Result<(), Failure> {
        let mut e = OsEntropy::open()?;
        let mut domain = [0; 16];
        e.fill(&mut domain)?;
        let domain = DomainId::from_bytes(domain);
        let (code, text) = HolderKey::<S>::generate(&mut e)?;
        let (node, home, custody) = self.parts().await?;
        let admins = [&self.me, &self.second];
        let c = Client::create(node, home, e, custody, domain, &admins, 1);
        let mut c = Box::pin(c).await?;
        let group = MlsMember::found(domain, self.me.id(), OsEntropy::open()?)?;
        c.found_group(Box::new(group)).await?;
        c.grant_shred(&self.me, self.me.id()).await?;
        let plan = Plan::new(1, vec![Holder::new(Kind::Code, &code)?]);
        Box::pin(c.set_recovery(&self.me, plan, Vec::new())).await?;
        let present = Box::pin(c.check_holder(&code)).await?;
        c.confirm_holder(&self.me, present).await?;
        self.attest(&mut c).await?;
        say(&format!("recovery code: {}", text.as_str()))
    }

    async fn recover(&self) -> Result<(), Failure> {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().lock().read_line(&mut line)?;
        let code = HolderKey::<S>::from_code(line.trim())?;
        let mut e = OsEntropy::open()?;
        let (secret, public) = kem::generate(&mut e)?;
        let (node, home, custody) = self.parts().await?;
        let mut o = Opening::guest(node, home, e, custody).await?;
        self.check(&mut o).await?;
        let mut c = Box::pin(o.finish()).await?;
        c.set_clock(Rc::new(SystemWallClock));
        let device = self.me.verifying_key();
        let shares = Box::pin(c.approve_recovery(&code, &device, &public)).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let lost: Vec<_> = c.control().admins().iter().map(|(id, _)| *id).collect();
        let group = MlsMember::found(domain, self.me.id(), OsEntropy::open()?)?;
        let shares = [shares];
        // The lost admins are revoked as this device becomes one.
        let c = c.recover(&self.me, &secret, &shares, &lost, Box::new(group));
        let mut c = Box::pin(c).await?;
        c.add_principal(&self.me, self.second.verifying_key(), Role::Admin)
            .await?;
        c.grant_shred(&self.me, self.me.id()).await?;
        self.attest(&mut c).await
    }

    /// Asks to join a domain. What it returns is for an admin.
    async fn apply(&self) -> Result<Vec<u8>, Failure> {
        let (node, home, custody) = self.parts().await?;
        let mut o = Opening::guest(node, home, OsEntropy::open()?, custody).await?;
        self.check(&mut o).await?;
        let mut guest = Box::pin(o.finish()).await?;
        guest.set_clock(Rc::new(SystemWallClock));
        let domain = guest.control().domain().ok_or(KvError::Missing)?;
        let (group, package) = MlsMember::apply(domain, self.me.id(), OsEntropy::open()?)?;
        guest.found_group(Box::new(group)).await?;
        let mut e = OsEntropy::open()?;
        let signed = sign_application(&self.me, domain, &package, &mut e)?;
        let mut w = Writer::new();
        w.put(&self.me.verifying_key().to_bytes())
            .put(&self.second.verifying_key().to_bytes())
            .put(&signed);
        Ok(w.finish())
    }

    async fn add(&self, role: Role, application: &[u8]) -> Result<(), Failure> {
        let mut r = Reader::new(application);
        let key = VerifyingKey::<S>::from_bytes(&r.array()?)?;
        let second = VerifyingKey::<S>::from_bytes(&r.array()?)?;
        let mut c = Box::pin(self.open()).await?;
        let id = Box::pin(c.add_member(&self.me, key, role, r.rest())).await?;
        let other = id_of(&second);
        c.add_principal(&self.me, second, role).await?;
        self.attest(&mut c).await?;
        say(&format!(
            "added {} {}",
            hex(&id.to_bytes()),
            hex(&other.to_bytes())
        ))
    }

    async fn members(&self) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        for (id, p) in c.control().principals() {
            if p.revoked.is_none() {
                say(&format!("{} {:?}", hex(&id.to_bytes()), p.role))?;
            }
        }
        Ok(())
    }

    async fn remove(&self, members: &[String]) -> Result<(), Failure> {
        let mut c = Box::pin(self.open()).await?;
        let known: Vec<_> = c.control().principals().map(|(id, _)| *id).collect();
        for m in members {
            let id = known.iter().find(|id| hex(&id.to_bytes()) == *m);
            let id = *id.ok_or(format!("no member {m}"))?;
            c.revoke(&self.me, id).await?;
            // Only the first of a device's two is in the group.
            match Box::pin(c.remove_member(&self.me, id)).await {
                Ok(()) | Err(KvError::Missing) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.attest(&mut c).await
    }

    /// What has to be done daily.
    async fn tend(&self) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        Box::pin(db.forget_history(&self.me)).await?;
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        Box::pin(c.refresh(&self.me, DAY)).await?;
        let all: Vec<_> = c.control().partitions().map(|(p, _)| *p).collect();
        Box::pin(c.rebuild_all([&self.me, &self.second], 0)).await?;
        for p in all {
            Box::pin(c.complete_shreds(&self.me, p)).await?;
        }
        Box::pin(c.renew_recovery(&self.me)).await?;
        self.attest(&mut c).await
    }

    async fn forget(&self, kind: &str, who: &str) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        // Subjects have types: the person could be either.
        let mut values = vec![Value::Text(who.into())];
        values.extend(who.parse().ok().map(Value::Int));
        let mut shredded = 0usize;
        for v in &values {
            let n = Box::pin(db.forget(&self.me, kind, v)).await?;
            shredded = shredded.saturating_add(n);
        }
        if shredded == 0 {
            say(&format!("no rows of {kind} {who}"))?;
        }
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        self.attest(&mut c).await
    }

    async fn sql(&self, given: Option<&str>) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        if let Some(s) = given {
            self.execute(&mut db, s).await?;
        } else {
            let mut s = String::new();
            for line in std::io::stdin().lock().lines() {
                s.push_str(&line?);
                s.push('\n');
                if s.trim_end().ends_with(';') {
                    self.execute(&mut db, &s).await?;
                    s.clear();
                    // This is only for speed, and another device may have been
                    // faster.
                    let both = [&self.me, &self.second];
                    let _ = Box::pin(db.client(domain)?.rebuild_all(both, BEHIND)).await;
                }
            }
            if !s.trim().is_empty() {
                self.execute(&mut db, &s).await?;
            }
        }
        self.attest(db.client(domain)?).await
    }

    async fn execute(
        &self,
        db: &mut Database<S, Node, FileBlockStore, OsEntropy>,
        s: &str,
    ) -> Result<(), Failure> {
        let s = s.trim().trim_end_matches(';');
        match s.to_ascii_lowercase().as_str() {
            "begin" => return Ok(db.begin().await?),
            "commit" => return Ok(Box::pin(db.commit(&self.me)).await?),
            "rollback" => {
                db.roll_back();
                return Ok(());
            }
            _ => {}
        }
        let s = kontor_sql::parse(s)?;
        match s {
            Statement::Select(_)
            | Statement::Insert(..)
            | Statement::Update(..)
            | Statement::Delete(..) => print(&Box::pin(db.run(&self.me, &s, &[])).await?),
            _ => Ok(Box::pin(db.define(&self.me, [&self.me, &self.second], &s)).await?),
        }
    }
}

/// Says what the witness found.
fn distrust(e: KvError) -> Failure {
    match e {
        KvError::Rollback => "the node hides commits that the witness knows".into(),
        KvError::Fork => "the node shows another history than the witness knows".into(),
        e => format!("the witness does not confirm this: {e}").into(),
    }
}

fn say(line: &str) -> Result<(), Failure> {
    Ok(writeln!(std::io::stdout(), "{line}")?)
}

/// Prints columns separated by tabs.
fn print(a: &Answer) -> Result<(), Failure> {
    if a.columns.is_empty() {
        return say(&format!("{} changed", a.changed));
    }
    say(&a.columns.join("\t"))?;
    for r in &a.rows {
        let row: Vec<String> = r.iter().map(text).collect();
        say(&row.join("\t"))?;
    }
    Ok(())
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Text(s) => s.clone(),
        Value::Bytes(b) => hex(b),
    }
}

async fn run(o: Options) -> Result<(), Failure> {
    let mut words = o.words.iter().map(String::as_str);
    let command = words.next();
    let word = words.next();
    let rest = o.words.get(1..).unwrap_or_default();
    if command == Some("key") {
        Device::create(&o)?;
    }
    let d = Device::load(&o)?;
    match (command, word) {
        (Some("key"), None) => {
            say(&format!(
                "--client {}",
                hex(&d.key()?.identity().to_bytes())
            ))?;
            let name = d.log.verifier().name();
            say(&format!("--log {name}={}", hex(&d.log.to_bytes())))
        }
        (Some("init"), None) => d.init().await,
        (Some("recover"), None) => d.recover().await,
        (Some("apply"), None) => Ok(std::io::stdout().write_all(&d.apply().await?)?),
        (Some("add"), Some(role @ ("admin" | "member"))) => {
            let mut application = Vec::new();
            std::io::stdin().lock().read_to_end(&mut application)?;
            let admin = role == "admin";
            let role = if admin { Role::Admin } else { Role::Member };
            d.add(role, &application).await
        }
        (Some("members"), None) => d.members().await,
        (Some("remove"), Some(_)) => d.remove(rest).await,
        (Some("tend"), None) => d.tend().await,
        (Some("forget"), Some(_)) => match rest {
            [kind, who] => d.forget(kind, who).await,
            _ => Err("use: forget <kind> <data subject>".into()),
        },
        (Some("sql"), s) => d.sql(s).await,
        _ => {
            Err("use: key, init, sql, forget, tend, recover, apply, add, members or remove".into())
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the composition root reads its arguments and reports why it stops"
)]
fn main() -> ExitCode {
    let r = options(std::env::args()).and_then(|o| {
        let r = Executor::new(Fifo).run(run(o));
        r.ok().flatten().unwrap_or(Err("stalled".into()))
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kontor: {e}");
            ExitCode::FAILURE
        }
    }
}
