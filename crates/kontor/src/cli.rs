//! The `kontor` program: a domain of one's own, on a storage node that is not trusted.
//!
//! ```text
#![doc = include_str!("usage/kontor.txt")]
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
//! `import` loads rows into a table that exists: CSV on standard input, with a
//! header that names the columns, or a table of an SQLite file, which it reads
//! with the `sqlite3` program. Rows commit in batches, so a mistake halfway
//! leaves the rows before it; it says how many.
//!
//! Another device, or another person's, sends an application. Once an admin has
//! added it, it can use `sql`. Make sure who sent it: it can read everything.
//! `remove` takes the members as `add` named them, and keeps new data from them.
//!
//! The witness shows whether the node hides anything (D-125). To do without one
//! has to be asked for. Any witness that speaks the C2SP protocol over HTTP or
//! HTTPS will do, if it knows the log (D-249): give its verifier key, as it
//! publishes it, and its URL.
//!
//! With `--anchor`, `tend` also publishes the head of the domain's log in a
//! C2SP tiled transparency log (D-16, D-54), given by its verifier key and
//! URL, and checks that the log's checkpoint holds it and extends the one
//! kept from the time before. With `--anchor-witness`, that witness must
//! have cosigned the checkpoint.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use core::cell::RefCell;
use core::net::SocketAddr;
use std::io::{BufRead, Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::import::{self, Csv};
use crate::{hex, key_bytes};
use kontor_caps::{Entropy as _, IoError, PeerIdentity, SecretStore, WallClock as _};
use kontor_client::SignedIr;
use kontor_client::database::{Answer, Database};
use kontor_client::delegation::{Grant, ask, read_answer};
use kontor_client::extension::sign_extension;
use kontor_client::group::sign_application;
use kontor_client::keytree::Custody;
use kontor_client::offline::{Outcome, Resolution, WINDOW};
use kontor_client::{Client, Opening, Signer};
use kontor_crypto::sig::VerifyingKey;
use kontor_crypto::{HolderKey, V1Aes, kem};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{
    FileBlockStore, FileSecrets, HttpLog, HttpWitness, OsEntropy, SystemWallClock, TlsDialer,
    TlsServer, TransportKey,
};
use kontor_ir::version::Versioned;
use kontor_ir::{Capabilities, Column, Statement, Table, Type, Value};
use kontor_log::KvError;
use kontor_log::check::PageSource as _;
use kontor_log::codec::{Reader, Writer};
use kontor_log::control::{Role, id_of};
use kontor_log::recovery::{Holder, Kind, Plan};
use kontor_mls::MlsMember;
use kontor_types::{DomainId, PageSize};
use kontor_wire::{Dialed, Kept, Remote, RemoteWitness, Transport};
use kontor_witness::anchor::{Anchors, Signers};
use kontor_witness::note::{NoteKey, Verifier};
use kontor_witness::tiles::{Reader as TileReader, Tiles};
use kontor_witness::{Cosigner, Response};
use zeroize::Zeroizing;

pub(crate) type S = V1Aes;
pub(crate) type Node = Remote<S, Kept<S, Probe, FileBlockStore>>;
/// The database of a device's domain.
pub(crate) type Db = Database<S, Node, FileBlockStore, OsEntropy>;

/// The link to the node. Once the node cannot be reached, it is not tried
/// again in this run, so that working offline does not wait for it at
/// every request.
pub(crate) struct Probe {
    link: Dialed<TlsDialer>,
    down: bool,
}

impl Transport for Probe {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        if self.down {
            return Err(KvError::Io(IoError::Device));
        }
        let answer = self.link.call(request).await;
        self.down = matches!(answer, Err(KvError::Io(_)));
        answer
    }
}
pub(crate) type Me = Client<S, Node, FileBlockStore, OsEntropy>;

/// Pages per segment file.
const SLOTS: u64 = 4096;

const USAGE: &str = include_str!("usage/kontor.txt");
/// Transactions after which the trees are rebuilt.
const BEHIND: usize = 1000;
/// Milliseconds.
const DAY: u64 = 86_400_000;
/// Rows that `import` writes in one transaction.
const BATCH: usize = 256;

pub(crate) type Failure = Box<dyn core::error::Error>;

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

/// A tiled log that others run, over HTTP or HTTPS.
struct Published(HttpLog);

impl Tiles for Published {
    async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, IoError> {
        self.0.get(path).map_err(|_| IoError::Device)
    }
}

impl Anchors for Published {
    async fn add(&mut self, entry: &[u8]) -> Result<u64, IoError> {
        self.0.add(entry).map_err(|_| IoError::Device)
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

pub(crate) struct Options {
    dir: PathBuf,
    /// Where the device's secrets are.
    keys: Rc<dyn Keystore>,
    /// Where the program reads and writes.
    io: Rc<RefCell<Io>>,
    /// Options by name, for `init` to keep.
    set: BTreeMap<String, String>,
    /// Options for this run only, which are not kept.
    import: BTreeMap<String, String>,
    words: Vec<String>,
}

impl Options {
    /// The options of a device whose directory is `dir`, as it kept them.
    pub(crate) fn at(dir: PathBuf, keys: Option<Rc<dyn Keystore>>) -> Self {
        Self {
            keys: keys.unwrap_or_else(|| Rc::new(Files(dir.clone()))),
            io: Rc::new(RefCell::new(Io::std())),
            dir,
            set: BTreeMap::new(),
            import: BTreeMap::new(),
            words: Vec::new(),
        }
    }
}

/// Where a device keeps its secrets, by name: `device` (its own keys),
/// `roots` (the domain's root keys) and `delegation` (the keys a delegate
/// was given). By default they are files in the device's directory; on a
/// phone, the platform's keystore (spec doc 17 W14).
pub trait Keystore {
    /// The secrets of that name.
    fn open(&self, name: &str) -> Box<dyn SecretStore>;
}

/// Secrets in files in a directory, that only their user can read.
pub struct Files(pub PathBuf);

impl Keystore for Files {
    fn open(&self, name: &str) -> Box<dyn SecretStore> {
        Box::new(FileSecrets::new(self.0.join(name)))
    }
}

/// Where the program reads its input and writes its output and warnings.
pub(crate) struct Io {
    pub(crate) input: Box<dyn BufRead>,
    pub(crate) out: Box<dyn std::io::Write>,
    pub(crate) err: Box<dyn std::io::Write>,
}

impl Io {
    /// Standard input, output and error.
    fn std() -> Self {
        Self {
            input: Box::new(std::io::BufReader::new(std::io::stdin())),
            out: Box::new(std::io::stdout()),
            err: Box::new(std::io::stderr()),
        }
    }
}

/// What a statement did.
pub(crate) enum Ran {
    /// It read rows.
    Read(Answer),
    /// It wrote rows.
    Wrote(Answer),
    /// It began, ended or changed something else.
    Done,
}

/// The options, or `None` when help was asked for.
fn options(args: impl Iterator<Item = String>) -> Result<Option<Options>, Failure> {
    let (mut set, mut words) = (BTreeMap::new(), Vec::new());
    let mut import = BTreeMap::new();
    let mut args = args.skip(1);
    while let Some(a) = args.next() {
        if a == "--help" || a == "-h" {
            return Ok(None);
        }
        match a.strip_prefix("--") {
            None => words.push(a),
            Some("no-witness") => {
                set.insert("no-witness".into(), String::new());
            }
            Some(name @ ("dir" | "log" | "node" | "witness" | "anchor" | "anchor-witness")) => {
                let v = args.next().ok_or(format!("{a} needs a value"))?;
                set.insert(name.into(), v);
            }
            Some(name @ ("sqlite" | "from" | "listen" | "delegate")) => {
                let v = args.next().ok_or(format!("{a} needs a value"))?;
                import.insert(name.into(), v);
            }
            Some(_) => return Err(format!("unknown option {a}").into()),
        }
    }
    let dir: PathBuf = set.remove("dir").ok_or("--dir is required")?.into();
    Ok(Some(Options {
        keys: Rc::new(Files(dir.clone())),
        io: Rc::new(RefCell::new(Io::std())),
        dir,
        set,
        import,
        words,
    }))
}

/// This device's keys, and how to reach the others.
pub(crate) struct Device {
    dir: PathBuf,
    transport: [u8; 32],
    log: NoteKey,
    me: Signer<S>,
    /// Rebuilds are checked by a second principal. With one device, it is the
    /// same one.
    second: Signer<S>,
    node: Option<Peer>,
    witness: Option<(Verifier, Reach)>,
    /// The tiled log that heads are anchored in, its URL, and the witness
    /// that must cosign its checkpoints, if one must.
    anchor: Option<(Verifier, String, Option<Verifier>)>,
    /// Whether the node could be reached when the client was opened.
    online: core::cell::Cell<bool>,
    /// Whether this device is a delegate: it holds only the keys that
    /// delegations gave it, and is in no group.
    delegate: bool,
    keys: Rc<dyn Keystore>,
    io: Rc<RefCell<Io>>,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the composition root keeps its own settings (D-66)"
)]
impl Device {
    /// Makes the device's keys.
    fn create(o: &Options) -> Result<(), Failure> {
        std::fs::create_dir_all(&o.dir)?;
        let mut store = o.keys.open("device");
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
    pub(crate) fn load(o: &Options) -> Result<Self, Failure> {
        let mut store = o.keys.open("device");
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
        let anchor = set.get("anchor").map(|a| {
            let (vkey, url) = a.split_once('@').ok_or("--anchor")?;
            let log = Verifier::parse(vkey).ok_or("--anchor: not a verifier key")?;
            let cosigner = set.get("anchor-witness").map(|w| Verifier::parse(w));
            let cosigner = cosigner.map(|w| w.ok_or("--anchor-witness: not a verifier key"));
            Ok::<_, &str>((log, url.to_owned(), cosigner.transpose()?))
        });
        let anchor = anchor.transpose()?;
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
            anchor,
            online: core::cell::Cell::new(true),
            delegate: set.contains_key("delegate"),
            keys: Rc::clone(&o.keys),
            io: Rc::clone(&o.io),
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
        let probe = Probe {
            link: self.dial(to)?,
            down: false,
        };
        let link = Kept::open(probe, vec![copy], PageSize::MIN).await;
        let link = link.map_err(|e| match e {
            KvError::Rollback => "the node lacks commits that this device has seen".into(),
            e => Failure::from(e),
        })?;
        let link = link.with_pages();
        let node = Remote::connect(link).await?;
        let home = FileBlockStore::open(&self.dir.join("data"), node.page_size(), SLOTS)?;
        let roots = self.keys.open("roots");
        Ok((node, vec![home], Custody::stored(roots)?))
    }

    fn ask(&self, at: &Reach) -> Result<Asked, Failure> {
        Ok(match at {
            Reach::Link(peer) => Asked::Link(Box::new(RemoteWitness(self.dial(*peer)?))),
            Reach::Http(url) => Asked::Http(HttpWitness::new(url)?),
        })
    }

    /// Checks with the witness that the node hides nothing.
    pub(crate) async fn attest(&self, c: &mut Me) -> Result<(), Failure> {
        if !self.online.get() {
            return Ok(());
        }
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
        let online = Box::pin(o.catch_up_or_offline()).await?;
        self.online.set(online);
        if !online {
            self.warn(
                "the node cannot be reached: reading what this device kept, and queueing writes",
            );
            return Ok(o.check(None)?);
        }
        if let Some((known, at)) = &self.witness {
            let mut w = self.ask(at)?;
            let r = Box::pin(o.attest(&mut w, known, &self.log)).await;
            r.map_err(distrust)?;
        }
        Ok(o.check(None)?)
    }

    pub(crate) async fn open(&self) -> Result<Me, Failure> {
        if self.delegate {
            return self.open_delegate().await;
        }
        let (node, home, custody) = self.parts().await?;
        let mut o = Opening::new(node, home, OsEntropy::open()?, custody).await?;
        let saved = o.stored_group()?.ok_or("the domain was not set up")?;
        let group = MlsMember::load(saved, OsEntropy::open()?)?;
        o.join(Box::new(group))?;
        self.check(&mut o).await?;
        let mut c = Box::pin(o.finish()).await?;
        c.set_clock(Rc::new(SystemWallClock));
        if self.online.get() {
            self.send_queued(&mut c).await?;
        }
        Ok(c)
    }

    /// A delegate's client: with the keys it was given, or none yet.
    async fn open_delegate(&self) -> Result<Me, Failure> {
        let (node, home, custody) = self.parts().await?;
        let o = match Opening::new(node, home, OsEntropy::open()?, custody).await {
            Ok(o) => o,
            Err(KvError::KeyCustody) => {
                let (node, home, custody) = self.parts().await?;
                Opening::guest(node, home, OsEntropy::open()?, custody).await?
            }
            Err(e) => return Err(e.into()),
        };
        let mut o = o;
        self.check(&mut o).await?;
        let mut c = Box::pin(o.finish()).await?;
        c.set_clock(Rc::new(SystemWallClock));
        Ok(c)
    }

    /// This device's key for receiving delegations: kept as its seed, made
    /// the first time.
    fn delegation_key(&self) -> Result<(kem::DecapsKey, kem::EncapsKey), Failure> {
        let mut store = self.keys.open("delegation");
        let mut seed = Zeroizing::new(store.load()?);
        if seed.is_empty() {
            seed.resize(64, 0);
            OsEntropy::open()?.fill(&mut seed)?;
            store.replace(&seed)?;
        }
        let seed: &[u8; 64] = seed
            .as_slice()
            .try_into()
            .map_err(|_| "damaged delegation key")?;
        Ok(kem::from_seed(seed))
    }

    /// Offers this device as a delegate. What it returns is for an admin.
    #[expect(
        clippy::disallowed_methods,
        reason = "the composition root keeps its own settings (D-66)"
    )]
    fn offer(&self) -> Result<Vec<u8>, Failure> {
        let (_, public) = self.delegation_key()?;
        let mut set: BTreeMap<String, String> = std::fs::read_to_string(self.dir.join("settings"))?
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        set.insert("delegate".into(), "yes".into());
        Self::keep(&self.dir, &set)?;
        let mut w = Writer::new();
        w.put(&self.me.verifying_key().to_bytes())
            .put(&public.to_bytes());
        Ok(w.finish())
    }

    /// Adds a delegate that offered itself.
    async fn add_delegate(&self, offer: &[u8]) -> Result<(), Failure> {
        let mut r = Reader::new(offer);
        let key = VerifyingKey::<S>::from_bytes(&r.array()?)?;
        let id = id_of(&key);
        let mut c = Box::pin(self.open()).await?;
        c.add_principal(&self.me, key, Role::Delegate).await?;
        self.attest(&mut c).await?;
        self.say(&format!("added {}", hex(&id.to_bytes())))
    }

    /// Delegates a table's rows of some hours, and the tables' definitions,
    /// to a delegate that offered itself. Returns the keys, sealed to it.
    async fn delegate(
        &self,
        name: &str,
        back: u64,
        ahead: u64,
        write: bool,
        offer: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        let mut r = Reader::new(offer);
        let id = id_of(&VerifyingKey::<S>::from_bytes(&r.array()?)?);
        let to = kem::EncapsKey::from_bytes(&r.array()?)?;
        r.finish()?;
        let (keyspace, table) = name
            .split_once('.')
            .ok_or("name the table as keyspace.table")?;
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        Box::pin(db.refresh()).await?;
        let t = db.catalog().table(&Table::new(keyspace, table))?;
        let places: Vec<_> = t.places.values().map(|p| p.partition).collect();
        let c = db.client(domain)?;
        let schema = c.control().schema().ok_or(KvError::Missing)?.partition;
        let hour = kontor_types::LogTime::from_u64(now()?).window();
        let first = hour.saturating_sub(back);
        let last = hour.saturating_add(ahead);
        let mut grants = vec![(schema, 0..=last, false)];
        grants.extend(places.into_iter().map(|p| (p, first..=last, write)));
        let mut w = Writer::new();
        w.u32(u32::try_from(grants.len())?);
        for (partition, windows, write) in grants {
            let grant = Grant {
                delegate: id,
                partition,
                windows,
                write,
                to: &to,
                enclave: None,
            };
            w.bytes32(&Box::pin(c.delegate(&self.me, grant)).await?)?;
        }
        self.attest(c).await?;
        Ok(w.finish())
    }

    /// Takes the keys of delegations to this device.
    async fn accept(&self, keys: &[u8]) -> Result<(), Failure> {
        let (secret, _) = self.delegation_key()?;
        let mut c = Box::pin(self.open()).await?;
        let mut r = Reader::new(keys);
        for _ in 0..r.u32()? {
            let bundle = r.bytes32()?;
            Box::pin(c.receive_delegation(bundle, self.me.id(), &secret)).await?;
        }
        r.finish()?;
        Ok(())
    }

    /// Answers statements that members signed, as their delegate, and keeps
    /// what it ran in `audit` first (D-86).
    #[expect(
        clippy::disallowed_types,
        reason = "the composition root keeps its audit trail (D-66)"
    )]
    async fn serve(&self, at: &str) -> Result<(), Failure> {
        let at: SocketAddr = at.parse().map_err(|_| "--listen: not an address")?;
        let c = Box::pin(self.open()).await?;
        let mut db = Database::new(c)?;
        let key = self.key()?;
        // Members say who they are by what they sign.
        let server = TlsServer::listen(at, &key, None)?;
        let mut audit = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.dir.join("audit"))?;
        self.say(&format!(
            "{} {}",
            hex(&key.identity().to_bytes()),
            server.address()
        ))?;
        while let Some(next) = server.next_within(core::time::Duration::from_secs(10)) {
            let Some(request) = next else {
                continue;
            };
            let (answer, audited) = Box::pin(db.answer(&self.me, &request.message)).await;
            if let Some(a) = audited {
                let line = format!(
                    "{} {} {}\n",
                    now()?,
                    hex(&a.author.to_bytes()),
                    hex(a.hash.as_ref())
                );
                audit.write_all(line.as_bytes())?;
                audit.sync_data()?;
            }
            request.answer(answer);
        }
        Err("no longer listening".into())
    }

    /// Has a delegate run a statement, signed by this device.
    async fn ask_delegate(&self, at: &str, s: &str) -> Result<(), Failure> {
        let peer = Peer::read(at).ok_or("--delegate: use <identity>@<address>")?;
        let s = kontor_sql::parse(s.trim().trim_end_matches(';'))?;
        let mut e = OsEntropy::open()?;
        let signed = SignedIr::sign(&Versioned::new(s), &self.me, &mut e)?;
        let mut link = self.dial(peer)?;
        let answer = link.call(&ask(&signed, &[])).await?;
        self.print(&read_answer(&answer)?)
    }

    /// Sends the writes queued while offline, and says what became of them.
    async fn send_queued(&self, c: &mut Me) -> Result<(), Failure> {
        let report = Box::pin(c.submit_tentative(&self.me, now()?, WINDOW)).await;
        for (t, outcome) in &report.settled {
            match outcome {
                Outcome::Committed(_) => self.warn(&format!("queued write {} committed", t.id())),
                Outcome::Aborted(e) => {
                    self.warn(&format!("queued write {} was refused: {e}", t.id()))
                }
                Outcome::Discarded => {}
            }
        }
        for id in &report.expired {
            self.warn(&format!(
                "queued write {id} is older than 7 days: run `kontor resolve {id} submit` or `discard`"
            ));
        }
        match report.stopped {
            Some(KvError::Io(_)) => {
                self.online.set(false);
                self.warn("the node cannot be reached: queued writes stay queued");
                Ok(())
            }
            Some(e) => Err(e.into()),
            None => Ok(()),
        }
    }

    /// Lists the writes queued while offline.
    async fn queued(&self) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let now = now()?;
        self.say("id\tage\twrites")?;
        for t in c.tentative() {
            let hours = now.saturating_sub(t.queued()) / 3_600_000;
            self.say(&format!("{}\t{hours} h\t{}", t.id(), t.writes().count()))?;
        }
        Ok(())
    }

    /// Sends or drops a queued write, as its owner decides.
    async fn resolve(&self, id: &str, how: &str) -> Result<(), Failure> {
        let id: u64 = id.parse().map_err(|_| "use: resolve <id> submit|discard")?;
        let how = match how {
            "submit" => Resolution::Submit,
            "discard" => Resolution::Discard,
            _ => return Err("use: resolve <id> submit|discard".into()),
        };
        let mut c = Box::pin(self.open()).await?;
        if !self.online.get() && how == Resolution::Submit {
            return Err("the node cannot be reached".into());
        }
        let r = Box::pin(c.resolve_tentative(id, how, &self.me)).await?;
        match r.ok_or("there is no queued write with that number")?.1 {
            Outcome::Committed(_) => self.say(&format!("queued write {id} committed")),
            Outcome::Aborted(e) => self.say(&format!("queued write {id} was refused: {e}")),
            Outcome::Discarded => self.say(&format!("queued write {id} dropped")),
        }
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
        self.say(&format!("recovery code: {}", text.as_str()))
    }

    async fn recover(&self) -> Result<(), Failure> {
        let mut line = Zeroizing::new(String::new());
        self.io.borrow_mut().input.read_line(&mut line)?;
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
        self.say(&format!(
            "added {} {}",
            hex(&id.to_bytes()),
            hex(&other.to_bytes())
        ))
    }

    async fn members(&self) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        for (id, p) in c.control().principals() {
            if p.revoked.is_none() {
                self.say(&format!("{} {:?}", hex(&id.to_bytes()), p.role))?;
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
        Box::pin(db.compress(&self.me)).await?;
        self.resealed(&mut db).await?;
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        Box::pin(c.refresh(&self.me, DAY)).await?;
        let all: Vec<_> = c.control().partitions().map(|(p, _)| *p).collect();
        Box::pin(c.rebuild_all([&self.me, &self.second], 0)).await?;
        for p in all {
            Box::pin(c.complete_shreds(&self.me, p)).await?;
        }
        Box::pin(c.renew_recovery(&self.me)).await?;
        self.attest(&mut c).await?;
        self.anchor(&mut c).await
    }

    /// Publishes the head in the tiled log, if there is one, and keeps the
    /// log's checkpoint to check the next one against.
    #[expect(
        clippy::disallowed_methods,
        reason = "the composition root keeps its own settings (D-66)"
    )]
    async fn anchor(&self, c: &mut Me) -> Result<(), Failure> {
        let Some((log, url, cosigner)) = &self.anchor else {
            return Ok(());
        };
        let witnesses: Vec<Verifier> = cosigner.iter().cloned().collect();
        let signers = Signers {
            log,
            witnesses: &witnesses,
            quorum: witnesses.len(),
        };
        let kept = self.dir.join("anchored");
        let seen = match std::fs::read_to_string(&kept) {
            Ok(text) => Some(
                signers
                    .open(&text)
                    .ok_or("the kept anchor checkpoint is damaged")?,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let mut reader = TileReader::new(Published(HttpLog::new(url)?));
        let a = Box::pin(c.anchor(&mut reader, &signers, &self.log, seen.as_ref())).await;
        let a = a.map_err(|e| match e {
            KvError::Fork => {
                "the anchor log forked: it does not extend what it showed before".into()
            }
            KvError::Rollback => "the anchor log lacks the head it took".into(),
            e => Failure::from(e),
        })?;
        std::fs::write(&kept, &a.signed)?;
        self.say(&format!(
            "anchored as entry {} of {}",
            a.index, a.checkpoint.origin
        ))
    }

    /// Moves the tables that are being resealed (D-81).
    async fn reseal(&self) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        self.resealed(&mut db).await?;
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        self.attest(&mut c).await
    }

    /// Says which tables are not resealed yet, and why.
    async fn resealed(
        &self,
        db: &mut Database<S, Node, FileBlockStore, OsEntropy>,
    ) -> Result<(), Failure> {
        let failed = Box::pin(db.reseal_all(&self.me, [&self.me, &self.second])).await?;
        for (t, e) in failed {
            self.say(&format!(
                "{}.{} is not resealed yet: {e}",
                t.keyspace, t.name
            ))?;
        }
        Ok(())
    }

    /// Adds an extension that this device wrote, as its author, and
    /// approves it (D-34, D-35). Other admins whose approval it needs run
    /// `approve`.
    async fn extension(&self, name: &str, file: &str, grants: &[String]) -> Result<(), Failure> {
        let (keyspace, short) = name
            .split_once('.')
            .ok_or("name the extension as keyspace.name")?;
        let mut may = Capabilities::default();
        for pair in grants.chunks(2) {
            let (what, to) = match pair {
                [what, to] => (what.as_str(), to.clone()),
                _ => return Err("grant read <keyspace>, write <keyspace> or net <host>".into()),
            };
            match what {
                "read" => may.read.push(to),
                "write" => may.write.push(to),
                "net" => may.net.push(to),
                _ => return Err("grant read <keyspace>, write <keyspace> or net <host>".into()),
            }
        }
        let module = std::fs::read(file)?;
        let mut e = OsEntropy::open()?;
        let ext = sign_extension(&self.me, Table::new(keyspace, short), module, may, &mut e)?;
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        let s = Statement::CreateExtension(ext.clone());
        Box::pin(db.define(&self.me, [&self.me, &self.second], &s)).await?;
        db.client(domain)?.approve_extension(&self.me, &ext).await?;
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        self.attest(&mut c).await?;
        self.say(&format!("added {name}, and approved it"))
    }

    /// Approves an extension that another admin added.
    async fn approve(&self, name: &str) -> Result<(), Failure> {
        let (keyspace, short) = name
            .split_once('.')
            .ok_or("name the extension as keyspace.name")?;
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        Box::pin(db.refresh()).await?;
        let ext = db
            .catalog()
            .extension(&Table::new(keyspace, short))
            .cloned();
        let ext = ext.ok_or_else(|| format!("no extension {name}"))?;
        db.client(domain)?.approve_extension(&self.me, &ext).await?;
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        self.attest(&mut c).await?;
        self.say(&format!("approved {name}"))
    }

    async fn forget(&self, kind: &str, who: &str) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        // Subjects have types: the person could be any of these.
        let mut values = vec![Value::Text(who.into())];
        values.extend(who.parse().ok().map(Value::Int));
        values.extend(import::value(Some(who), &Type::Uuid).ok());
        let mut shredded = 0usize;
        for v in &values {
            let n = Box::pin(db.forget(&self.me, kind, v)).await?;
            shredded = shredded.saturating_add(n);
        }
        if shredded == 0 {
            self.say(&format!("no rows of {kind} {who}"))?;
        }
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        self.attest(&mut c).await
    }

    /// Loads rows into a table: from CSV on standard input, or from a table
    /// of an SQLite file. Each batch of rows commits on its own.
    async fn import(&self, name: &str, sqlite: Option<(&str, &str)>) -> Result<(), Failure> {
        let (keyspace, table) = name
            .split_once('.')
            .ok_or("name the table as keyspace.table")?;
        let table = Table {
            keyspace: keyspace.into(),
            name: table.into(),
        };
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        Box::pin(db.refresh()).await?;
        let t = db.catalog().table(&table)?;
        let columns = t.schema.columns.clone();
        let sealed: Vec<String> = t.schema.sealed.clone();
        let (mut source, mut child, header) = match sqlite {
            None => (Csv::new(self.take_input()), None, true),
            Some((file, from)) => {
                let (out, child) = sqlite3(file, from, &columns)?;
                (Csv::new(out), Some(child), false)
            }
        };
        // The columns in the order of the fields.
        let order: Vec<Column> = if header {
            let names = source.record()?.ok_or("there is no header")?;
            let mut order = Vec::new();
            for n in names {
                let n = n.ok_or("a column in the header has no name")?;
                let c = columns
                    .iter()
                    .find(|c| c.name == n || c.name.eq_ignore_ascii_case(&n));
                order.push(c.ok_or(format!("{name} has no column {n}"))?.clone());
            }
            order
        } else {
            columns
        };
        let partition: Vec<Option<usize>> = sealed
            .iter()
            .map(|s| order.iter().position(|c| &c.name == s))
            .collect();
        let mut batches: BTreeMap<Vec<Value>, Vec<Vec<Value>>> = BTreeMap::new();
        let mut done = 0usize;
        let mut load = async |db: &mut Database<S, Node, FileBlockStore, OsEntropy>,
                              rows: Vec<Vec<Value>>|
               -> Result<(), Failure> {
            let n = rows.len();
            let (s, params) = insert(name, &order, rows)?;
            Box::pin(db.run(&self.me, &s, &params)).await?;
            done = done.saturating_add(n);
            let both = [&self.me, &self.second];
            let _ = Box::pin(db.client(domain)?.rebuild_all(both, BEHIND)).await;
            Ok(())
        };
        let read = async {
            while let Some(fields) = source.record()? {
                let at = source.line();
                if fields.len() != order.len() {
                    return Err(
                        format!("line {at}: {} fields, not {}", fields.len(), order.len()).into(),
                    );
                }
                let mut row = Vec::with_capacity(fields.len());
                for (f, c) in fields.iter().zip(&order) {
                    let v = match sqlite {
                        None => import::value(f.as_deref(), &c.ty),
                        Some(_) => import::sqlite(f.as_deref().unwrap_or_default(), &c.ty),
                    };
                    row.push(v.map_err(|e| format!("line {at}, column {}: {e}", c.name))?);
                }
                let key: Vec<Value> = partition
                    .iter()
                    .map(|p| p.and_then(|p| row.get(p)).cloned().unwrap_or(Value::Null))
                    .collect();
                let batch = batches.entry(key.clone()).or_default();
                batch.push(row);
                if batch.len() >= BATCH {
                    let rows = batches.remove(&key).unwrap_or_default();
                    load(&mut db, rows).await?;
                }
            }
            for (_, rows) in core::mem::take(&mut batches) {
                load(&mut db, rows).await?;
            }
            Ok::<_, Failure>(())
        }
        .await;
        if let Some(mut child) = child.take() {
            // It may be waiting for us to read on.
            if read.is_err() {
                let _ = child.kill();
            }
            if !child.wait()?.success() && read.is_ok() {
                return Err("sqlite3 failed".into());
            }
        }
        drop(load);
        read.map_err(|e| format!("{e} ({done} rows were imported before)"))?;
        self.say(&format!("{done} rows"))?;
        let mut c = db.detach(domain).ok_or(KvError::Missing)?;
        self.attest(&mut c).await
    }

    async fn sql(&self, given: Option<&str>) -> Result<(), Failure> {
        let c = Box::pin(self.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        if !self.online.get() {
            db.work_offline(Some(now()?));
        }
        if let Some(s) = given {
            self.execute(&mut db, s).await?;
        } else {
            let mut s = String::new();
            let mut input = self.take_input();
            let mut line = String::new();
            while input.read_line(&mut line)? > 0 {
                s.push_str(line.trim_end_matches(['\n', '\r']));
                s.push('\n');
                line.clear();
                if s.trim_end().ends_with(';') {
                    self.execute(&mut db, &s).await?;
                    s.clear();
                    // This is only for speed, and another device may have been
                    // faster.
                    let both = [&self.me, &self.second];
                    if self.online.get() {
                        let _ = Box::pin(db.client(domain)?.rebuild_all(both, BEHIND)).await;
                    }
                }
            }
            if !s.trim().is_empty() {
                self.execute(&mut db, &s).await?;
            }
        }
        self.attest(db.client(domain)?).await
    }

    async fn execute(&self, db: &mut Db, s: &str) -> Result<(), Failure> {
        match self.statement(db, s, &[]).await? {
            Ran::Read(answer) => self.print(&answer),
            Ran::Wrote(answer) => {
                if db.offline() {
                    self.warn("queued: sent when the node can be reached");
                }
                self.print(&answer)
            }
            Ran::Done => Ok(()),
        }
    }

    /// Runs one statement, with values for its parameters: a query, a
    /// write, `BEGIN`, `COMMIT`, `ROLLBACK`, or a schema statement, which
    /// takes none.
    pub(crate) async fn statement(
        &self,
        db: &mut Db,
        s: &str,
        params: &[Value],
    ) -> Result<Ran, Failure> {
        let s = s.trim().trim_end_matches(';');
        match s.to_ascii_lowercase().as_str() {
            "begin" => {
                db.begin().await?;
                return Ok(Ran::Done);
            }
            "commit" => {
                Box::pin(db.commit(&self.me)).await?;
                return Ok(Ran::Done);
            }
            "rollback" => {
                db.roll_back();
                return Ok(Ran::Done);
            }
            _ => {}
        }
        let s = kontor_sql::parse(s)?;
        match s {
            Statement::Select(_) => Ok(Ran::Read(Box::pin(db.run(&self.me, &s, params)).await?)),
            Statement::Insert(..)
            | Statement::Update(..)
            | Statement::Delete(..)
            | Statement::Returning(..) => {
                Ok(Ran::Wrote(Box::pin(db.run(&self.me, &s, params)).await?))
            }
            _ if !params.is_empty() => Err("schema statements take no parameters".into()),
            _ => {
                Box::pin(db.define(&self.me, [&self.me, &self.second], &s)).await?;
                Ok(Ran::Done)
            }
        }
    }

    /// Whether the node could be reached when the domain was opened.
    pub(crate) fn online(&self) -> bool {
        self.online.get()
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

/// An `INSERT` of `rows` into `table`, with the values as parameters.
fn insert(
    table: &str,
    columns: &[Column],
    rows: Vec<Vec<Value>>,
) -> Result<(Statement, Vec<Value>), Failure> {
    let names: Vec<String> = columns
        .iter()
        .map(|c| format!("\"{}\"", c.name.replace('"', "\"\"")))
        .collect();
    let mut sql = format!("INSERT INTO {table} ({}) VALUES ", names.join(", "));
    let mut params = Vec::new();
    for (i, row) in rows.into_iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        let mut marks = Vec::new();
        for v in row {
            params.push(v);
            marks.push(format!("${}", params.len()));
        }
        sql.push('(');
        sql.push_str(&marks.join(", "));
        sql.push(')');
    }
    Ok((kontor_sql::parse(&sql)?, params))
}

/// Runs `sqlite3` to read the `columns` of `table` in `file`, as SQL
/// literals in CSV.
#[expect(
    clippy::disallowed_types,
    reason = "the composition root runs sqlite3, so that no SQLite library is linked in"
)]
fn sqlite3(
    file: &str,
    table: &str,
    columns: &[Column],
) -> Result<(Box<dyn BufRead>, std::process::Child), Failure> {
    let quote = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let fields: Vec<String> = columns
        .iter()
        .map(|c| format!("quote({})", quote(&c.name)))
        .collect();
    let query = format!("SELECT {} FROM {}", fields.join(", "), quote(table));
    // A file whose name starts with a hyphen is not an option.
    let file = if file.starts_with('-') {
        format!("./{file}")
    } else {
        file.to_owned()
    };
    let mut child = std::process::Command::new("sqlite3")
        .args([
            "-readonly",
            "-batch",
            "-bail",
            "-csv",
            "-noheader",
            &file,
            &query,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run sqlite3: {e}"))?;
    let out = child.stdout.take().ok_or("sqlite3 has no output")?;
    Ok((Box::new(std::io::BufReader::new(out)), child))
}

/// The device's time, in milliseconds since the Unix epoch.
pub(crate) fn now() -> Result<u64, Failure> {
    let t = SystemWallClock
        .now()
        .map_err(|_| "the device's clock cannot be read")?;
    Ok(t.to_millis())
}

impl Device {
    fn say(&self, line: &str) -> Result<(), Failure> {
        Ok(writeln!(self.io.borrow_mut().out, "{line}")?)
    }

    /// Writes bytes to the output.
    fn write(&self, bytes: &[u8]) -> Result<(), Failure> {
        Ok(self.io.borrow_mut().out.write_all(bytes)?)
    }

    /// Tells the person something beside the output.
    fn warn(&self, line: &str) {
        let _ = writeln!(self.io.borrow_mut().err, "kontor: {line}");
    }

    /// The whole input.
    fn input(&self) -> Result<Vec<u8>, Failure> {
        let mut all = Vec::new();
        self.io.borrow_mut().input.read_to_end(&mut all)?;
        Ok(all)
    }

    /// The input, to read as it comes; nothing is left behind for others.
    fn take_input(&self) -> Box<dyn BufRead> {
        core::mem::replace(&mut self.io.borrow_mut().input, Box::new(std::io::empty()))
    }

    /// Prints columns separated by tabs.
    fn print(&self, a: &Answer) -> Result<(), Failure> {
        if a.columns.is_empty() {
            return self.say(&format!("{} changed", a.changed));
        }
        self.say(&a.columns.join("\t"))?;
        for r in &a.rows {
            let row: Vec<String> = r.iter().map(text).collect();
            self.say(&row.join("\t"))?;
        }
        Ok(())
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Text(s) => s.clone(),
        Value::Bytes(b) => hex(b),
        v => kontor_ir::value::to_text(v).unwrap_or_default(),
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
            d.say(&format!(
                "--client {}",
                hex(&d.key()?.identity().to_bytes())
            ))?;
            let name = d.log.verifier().name();
            d.say(&format!("--log {name}={}", hex(&d.log.to_bytes())))
        }
        (Some("init"), None) => d.init().await,
        (Some("recover"), None) => d.recover().await,
        (Some("apply"), None) => d.write(&d.apply().await?),
        (Some("add"), Some(role @ ("admin" | "member"))) => {
            let application = d.input()?;
            let admin = role == "admin";
            let role = if admin { Role::Admin } else { Role::Member };
            d.add(role, &application).await
        }
        (Some("members"), None) => d.members().await,
        (Some("remove"), Some(_)) => d.remove(rest).await,
        (Some("tend"), None) => d.tend().await,
        (Some("reseal"), None) => d.reseal().await,
        (Some("forget"), Some(_)) => match rest {
            [kind, who] => d.forget(kind, who).await,
            _ => Err("use: forget <kind> <data subject>".into()),
        },
        (Some("sql"), s) => match o.import.get("delegate") {
            None => d.sql(s).await,
            Some(at) => {
                let mut text = String::new();
                match s {
                    Some(s) => text.push_str(s),
                    None => text.push_str(str::from_utf8(&d.input()?)?),
                }
                d.ask_delegate(at, &text).await
            }
        },
        (Some("offer"), None) => d.write(&d.offer()?),
        (Some("add"), Some("delegate")) => {
            let offer = d.input()?;
            d.add_delegate(&offer).await
        }
        (Some("delegate"), Some(table)) => {
            let hours = |s: &str| s.parse::<u64>().map_err(|_| "hours: a number");
            let (back, ahead, write) = match rest {
                [_, back, ahead] => (hours(back)?, hours(ahead)?, false),
                [_, back, ahead, w] if w == "write" => (hours(back)?, hours(ahead)?, true),
                _ => return Err("use: delegate <keyspace.table> <hours back> <hours ahead> [write]".into()),
            };
            let offer = d.input()?;
            let keys = d.delegate(table, back, ahead, write, &offer).await?;
            d.write(&keys)
        }
        (Some("accept"), None) => {
            let keys = d.input()?;
            d.accept(&keys).await
        }
        (Some("serve"), None) => {
            let at = o.import.get("listen").ok_or("--listen is required")?;
            d.serve(at).await
        }
        (Some("extension"), Some(name)) => match rest {
            [_, file, grants @ ..] => d.extension(name, file, grants).await,
            _ => Err("use: extension <keyspace.name> <module.wasm> [read|write|net <to>]...".into()),
        },
        (Some("approve"), Some(name)) if rest.len() == 1 => d.approve(name).await,
        (Some("queued"), None) => d.queued().await,
        (Some("resolve"), Some(id)) => match rest {
            [_, how] => d.resolve(id, how).await,
            _ => Err("use: resolve <id> submit|discard".into()),
        },
        (Some("import"), Some(table)) if rest.len() == 1 => {
            let from = o.import.get("from").map_or(table, String::as_str);
            let sqlite = o.import.get("sqlite").map(|file| (file.as_str(), from));
            d.import(table, sqlite).await
        }
        _ => {
            Err("use: key, init, sql, import, queued, resolve, forget, reseal, tend, recover, apply, add, members, remove, offer, delegate, accept, serve, extension or approve (see --help)".into())
        }
    }
}

/// Bytes written, kept for whoever asked.
#[derive(Clone, Default)]
struct Written(Rc<RefCell<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs one of the program's commands in this thread, as `kontor <args>
/// --dir <dir>` would, with `input` for its standard input and the device's
/// secrets in `keys`. Gives what it wrote, and its warnings.
pub(crate) fn command(
    dir: PathBuf,
    args: &[String],
    input: Vec<u8>,
    keys: Option<Rc<dyn Keystore>>,
) -> Result<(Vec<u8>, String), Failure> {
    let at = dir.to_str().ok_or("the directory is not UTF-8")?;
    let words = ["kontor"]
        .into_iter()
        .chain(args.iter().map(String::as_str));
    let words = words.chain(["--dir", at]).map(String::from);
    let mut o = options(words)?.ok_or("--help is for the program")?;
    o.keys = keys.unwrap_or_else(|| Rc::new(Files(dir.clone())));
    let (out, err) = (Written::default(), Written::default());
    o.io = Rc::new(RefCell::new(Io {
        input: Box::new(std::io::Cursor::new(input)),
        out: Box::new(out.clone()),
        err: Box::new(err.clone()),
    }));
    let r = Executor::new(Fifo).run(run(o));
    r.ok().flatten().unwrap_or(Err("stalled".into()))?;
    let warnings = String::from_utf8_lossy(&err.0.borrow()).into_owned();
    Ok((out.0.take(), warnings))
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the composition root reads its arguments and reports why it stops"
)]
/// Runs the `kontor` program.
pub fn main() -> ExitCode {
    let r = options(std::env::args())
        .map_err(|e| Failure::from(format!("{e} (see --help)")))
        .and_then(|o| {
            let Some(o) = o else {
                return Ok(std::io::stdout().write_all(USAGE.as_bytes())?);
            };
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
