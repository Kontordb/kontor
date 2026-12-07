//! Tables and queries over a domain's partitions (spec doc 05).
//!
//! The statements that made the tables are rows of their own partition. An
//! admin signs which version of them counts.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::{CipherSuite, CryptoError, Label, hash};
use kontor_ext::{Limits, Module, Request, Step};
use kontor_ir::version::Versioned;
use kontor_ir::{Action, Capabilities, Ir as _, Node, RefAction, Statement, Table, Type, Value};
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_log::control::{Body, Mode, Schema};
use kontor_log::log::NodeApi;
use kontor_query::page;
use kontor_query::{
    Catalog, Change, Chunks, Place, Plan, QueryError, Row, Scan, TableInfo, Target, Udf,
};
use kontor_query::{index_entry, index_key, index_target, index_values, key, read_row, write_row};
use kontor_types::{AuthorId, DomainId, KeyspaceId, PartitionId};

use crate::client::Value as Stored;
use crate::extension::{ExtFn, Fetch, check_extension, extension_hash};
use crate::retention::{chunk, name, over, pair, period, roster, roster_entry};
use crate::{Client, Op, Signer, Txn};

mod hnsw;

/// How much of a statement is in one row. Rows have to fit into a page.
const CHUNK: usize = 1024;

/// Why a statement failed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DbError {
    /// The client or the storage node refused it. After [`KvError::Conflict`],
    /// the transaction can be tried again.
    Kv(KvError),
    /// The statement is wrong, or breaks a rule.
    Query(QueryError),
    /// There is a row with this key already.
    Duplicate,
    /// There is no partition for a row, or no access to it.
    NoPlace,
    /// A transaction can only use one partition.
    Spans,
    /// It needs a transaction, or there is one already.
    Transaction,
    /// A delegate refused it, and said why.
    Delegate(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for DbError {}

impl From<KvError> for DbError {
    fn from(e: KvError) -> Self {
        Self::Kv(e)
    }
}

impl From<QueryError> for DbError {
    fn from(e: QueryError) -> Self {
        Self::Query(e)
    }
}

/// What a statement did.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Answer {
    /// The columns' names.
    pub columns: Vec<String>,
    /// The rows.
    pub rows: Vec<Row>,
    /// How many rows it changed.
    pub changed: usize,
}

/// A statement under way. If the application drops its future before it
/// ends, as while a trigger waits for a host, the next statement undoes
/// what it left: an implicit transaction, its part of an explicit one, and
/// the triggers' depth.
struct Busy {
    /// Whether the statement began a transaction of its own.
    alone: bool,
    /// How many writes an explicit transaction had before it, if it had
    /// chosen its partition.
    before: Option<usize>,
}

/// A transaction that was begun.
enum Open {
    /// Nothing was read yet.
    Empty,
    /// In this partition.
    In(Place, Txn),
}

/// A transaction and the client it runs on.
type Entered<'a, S, N, B, E> = (&'a mut Client<S, N, B, E>, &'a mut Txn);

/// A domain's tables. Rows sealed for fewer people are in other domains, and
/// those that were not attached are left out.
pub struct Database<S: CipherSuite, N, B, E> {
    pub(crate) home: DomainId,
    clients: BTreeMap<DomainId, Client<S, N, B, E>>,
    catalog: Catalog,
    /// The statements it is made of, and where they are from.
    made: Vec<Made>,
    from: Option<Schema<S::Digest>>,
    open: Option<Open>,
    /// While offline, the device's time: writes are queued (D-12).
    offline: Option<u64>,
    /// Extensions that may run, by name, with their hash (D-35).
    modules: BTreeMap<Table, (Vec<u8>, Rc<Module>)>,
    /// Modules checked and compiled, by their hash and signature.
    compiled: BTreeMap<Vec<u8>, Rc<Module>>,
    /// What each call of an extension may use.
    limits: Limits,
    /// How triggers reach hosts.
    fetch: Option<Box<dyn Fetch>>,
    /// How many triggers are running, each in the one before.
    depth: u32,
    /// Whom the statement that runs is for.
    user: Option<AuthorId>,
    /// What it remembers as a delegate of the statements it ran (D-86).
    pub(crate) answering: crate::delegation::Answering,
    /// How many times the statement's triggers asked the host so far.
    asks: u32,
    /// The statement under way, while one is.
    busy: Option<Busy>,
}

/// A schema statement as it is stored: random bytes that hide it from the
/// storage node, which sees its hash, the place it made, and the statement.
struct Made(Vec<u8>);

impl Made {
    fn new(
        entropy: &mut impl Entropy,
        place: Option<Place>,
        s: &Statement,
    ) -> Result<Self, KvError> {
        let mut salt = [0; 32];
        entropy.fill(&mut salt).map_err(CryptoError::Entropy)?;
        let mut w = Writer::new();
        w.put(&salt).u8(u8::from(place.is_some()));
        if let Some(p) = place {
            w.put(&p.domain.to_bytes()).put(&p.partition.to_bytes());
        }
        // With its version, so that later builds read it as it was meant.
        w.bytes32(&Versioned::new(s.clone()).encode())?;
        Ok(Self(w.finish()))
    }

    fn read(&self) -> Result<(Option<Place>, &[u8]), KvError> {
        let mut r = Reader::new(&self.0);
        r.array::<32>()?;
        let place = match r.u8()? {
            0 => None,
            _ => Some(Place {
                domain: DomainId::from_bytes(r.array()?),
                partition: PartitionId::from_bytes(r.array()?),
            }),
        };
        let s = r.bytes32()?;
        r.finish()?;
        Ok((place, s))
    }

    fn apply(&self, catalog: &mut Catalog) -> Result<(), DbError> {
        let (place, s) = self.read()?;
        let s = Versioned::decode(s).map_err(QueryError::from)?.statement;
        Ok(catalog.apply(&s, place)?)
    }
}

/// The rows that `made` is stored as.
fn stored(made: &[Made]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut rows = BTreeMap::new();
    for (i, m) in (0u32..).zip(made) {
        for (j, part) in (0u32..).zip(m.0.chunks(CHUNK)) {
            let key = [i.to_be_bytes(), j.to_be_bytes()].concat();
            rows.insert(key, part.to_vec());
        }
    }
    rows
}

fn digest<S: CipherSuite>(made: &[Made]) -> S::Digest {
    let parts: Vec<&[u8]> = made.iter().map(|m| m.0.as_slice()).collect();
    hash::<S>(Label::Schema, &parts)
}

/// An index entry: where, its key, and whose it is.
/// An index entry: where, its key and value, its subject, and whether it
/// must not be there already.
type Entry = (Option<Place>, (Vec<u8>, Vec<u8>), Option<Vec<u8>>, bool);

/// Foreign keys act on rows that act on others at most this deep.
const CASCADE: u32 = 32;

/// Triggers run statements that fire triggers at most this deep.
const TRIGGERS: u32 = 8;

/// How many times the triggers a statement fires, however deep, may ask
/// the host to run a statement or reach a host: fuel counts only their own
/// instructions, and each request can cost the host far more.
pub const ASKS: u32 = 10_000;

/// Index entries written in one transaction when an index is made.
const FILL: usize = 256;

/// What a data subject is called: its kind (D-247), then its value with its
/// type, so that subjects of different kinds or types never meet.
pub fn subject(kind: &str, v: &Value) -> Vec<u8> {
    let (tag, bytes) = match v {
        Value::Null => (0, Vec::new()),
        Value::Bool(b) => (1, vec![u8::from(*b)]),
        Value::Int(n) => (2, n.to_be_bytes().to_vec()),
        Value::Text(s) => (3, s.as_bytes().to_vec()),
        Value::Bytes(b) => (4, b.clone()),
        // Equal decimals name one subject, whatever their scale.
        Value::Decimal(d) => (5, Value::Decimal(d.trim()).node().encode()),
        v => (5, v.node().encode()),
    };
    let len = u32::try_from(kind.len()).unwrap_or(u32::MAX);
    [
        &[SUBJECT][..],
        &len.to_be_bytes(),
        kind.as_bytes(),
        &[tag],
        &bytes,
    ]
    .concat()
}

/// The first byte of a subject's name; retention periods have another.
const SUBJECT: u8 = 1;

/// The data subject of a row, if its table has them.
fn whose(t: &TableInfo, row: &Row) -> Option<Vec<u8>> {
    let v = row.get(t.subject?)?;
    Some(subject(&t.subject_kind, v))
}

/// What a row is sealed for, written in `period` if its table has a
/// retention: its data subject, the period, or both.
fn sealed_for(t: &TableInfo, period: Option<u64>, row: &Row) -> Option<Vec<u8>> {
    // A time series that forgets old chunks seals each for itself.
    if let Some(c) = t.chunks.filter(|c| c.keep.is_some()) {
        return Some(chunk(t.id, c.of(row.get(c.column)?)?));
    }
    match (period, whose(t, row)) {
        (Some(n), Some(who)) => Some(pair(t.id, n, &who)),
        (Some(n), None) => Some(name(t.id, n)),
        (None, who) => who,
    }
}

/// What a chunk's pages are sealed for: what its rows are, in a table whose
/// pages hold them.
fn page_subject(t: &TableInfo, c: i64) -> Option<Vec<u8>> {
    t.chunks
        .is_some_and(|c| c.keep.is_some())
        .then(|| chunk(t.id, c))
}

/// Adds what the transaction wrote to what it read.
fn overlay(txn: &Txn, lo: &[u8], hi: Option<&[u8]>, rows: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
    let within = |k: &[u8]| hi.map_or(k == lo, |hi| lo <= k && k < hi);
    for op in &txn.ops {
        match op {
            Op::Put { key, value, .. } if within(key) => {
                rows.insert(key.clone(), value.clone());
            }
            Op::Delete { key, .. } if within(key) => {
                rows.remove(key);
            }
            _ => {}
        }
    }
}

impl<S, N, B, E> Database<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// The tables of a client's domain.
    pub fn new(home: Client<S, N, B, E>) -> Result<Self, KvError> {
        let id = home.control().domain().ok_or(KvError::Missing)?;
        let answering = crate::delegation::Answering {
            since: home.wall_now().unwrap_or(u64::MAX),
            asked: BTreeMap::new(),
        };
        Ok(Self {
            home: id,
            clients: BTreeMap::from([(id, home)]),
            catalog: Catalog::default(),
            made: Vec::new(),
            from: None,
            open: None,
            offline: None,
            modules: BTreeMap::new(),
            compiled: BTreeMap::new(),
            limits: Limits::default(),
            fetch: None,
            depth: 0,
            user: None,
            answering,
            asks: 0,
            busy: None,
        })
    }

    /// Works offline, with the device's time `now` in milliseconds since
    /// the Unix epoch, or online again with `None`. Offline, statements
    /// read what the clients kept when they last followed the logs, and
    /// each transaction that writes is queued as a tentative write
    /// ([`Client::queue`]) when it commits, for
    /// [`Client::submit_tentative`] to send; reads do not see it until then.
    pub const fn work_offline(&mut self, now: Option<u64>) {
        self.offline = now;
    }

    /// Whether it works offline.
    pub const fn offline(&self) -> bool {
        self.offline.is_some()
    }

    /// The tables as of the last statement.
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Adds the rows that are sealed for another domain.
    pub fn attach(&mut self, client: Client<S, N, B, E>) -> Result<(), KvError> {
        let id = client.control().domain().ok_or(KvError::Missing)?;
        if self.clients.contains_key(&id) {
            return Err(KvError::Exists);
        }
        self.clients.insert(id, client);
        Ok(())
    }

    /// Gives a client back. Its rows are left out from now on.
    pub fn detach(&mut self, id: DomainId) -> Option<Client<S, N, B, E>> {
        self.clients.remove(&id)
    }

    /// The client for a domain.
    pub fn client(&mut self, id: DomainId) -> Result<&mut Client<S, N, B, E>, KvError> {
        self.clients.get_mut(&id).ok_or(KvError::Missing)
    }

    /// Catches up with the log, and with changes to the tables.
    pub async fn refresh(&mut self) -> Result<(), DbError> {
        for c in self.clients.values_mut() {
            if self.offline.is_none() {
                Box::pin(c.catch_up()).await?;
            }
        }
        let home = self.home;
        let now = self.client(home)?.control().schema().copied();
        if now == self.from {
            self.bind(false);
            return Ok(());
        }
        let mut made = Vec::new();
        if let Some(s) = now {
            let rows = self
                .client(home)?
                .scan(s.partition, &[], None, Some(s.version))
                .await?;
            for (k, v) in rows {
                let Stored::Bytes(v) = v else {
                    return Err(KvError::Corrupt.into());
                };
                if k.ends_with(&[0; 4]) {
                    made.push(Made(v));
                } else {
                    made.last_mut().ok_or(KvError::Corrupt)?.0.extend(v);
                }
            }
            if digest::<S>(&made) != s.hash {
                return Err(KvError::Corrupt.into());
            }
        }
        let mut catalog = Catalog::default();
        for m in &made {
            m.apply(&mut catalog)?;
        }
        self.catalog = catalog;
        self.made = made;
        self.from = now;
        self.bind(true);
        Ok(())
    }

    /// Has the functions of extensions that may run computed by them
    /// (D-35): as many admins as re-certification needs approved each, and
    /// its author signed it. On a `fresh` catalog, or when that changes.
    fn bind(&mut self, fresh: bool) {
        let Some(c) = self.clients.get(&self.home) else {
            return;
        };
        let control = c.control();
        let mut modules = BTreeMap::new();
        for e in self.catalog.extensions() {
            let h = extension_hash::<S>(e);
            if !control.approved(&h) {
                continue;
            }
            // The signature is part of what was checked.
            let key = [h.as_ref(), &e.signature].concat();
            let m = if let Some(m) = self.compiled.get(&key) {
                Rc::clone(m)
            } else {
                if check_extension::<S>(e).is_err() {
                    continue;
                }
                let Ok(m) = Module::new(&e.module, &e.may) else {
                    continue;
                };
                let m = Rc::new(m);
                self.compiled.insert(key.clone(), Rc::clone(&m));
                m
            };
            modules.insert(e.name.clone(), (key, m));
        }
        let hashes = |m: &BTreeMap<Table, (Vec<u8>, Rc<Module>)>| -> Vec<(Table, Vec<u8>)> {
            m.iter().map(|(n, (h, _))| (n.clone(), h.clone())).collect()
        };
        if !fresh && hashes(&modules) == hashes(&self.modules) {
            return;
        }
        self.modules = modules;
        let functions: Vec<_> = self.catalog.functions().map(|f| f.def.clone()).collect();
        for f in functions {
            let imp = self.modules.get(&f.extension).map(|(_, m)| {
                let f: Rc<dyn Udf> = Rc::new(ExtFn {
                    module: Rc::clone(m),
                    export: f.export.clone(),
                    limits: self.limits,
                });
                f
            });
            self.catalog.bind(&f.name, imp);
        }
    }

    /// Sets what each call of an extension may use.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
        self.bind(true);
    }

    /// Lets triggers reach the hosts they may reach (D-39), through `fetch`.
    pub fn set_fetch(&mut self, fetch: Box<dyn Fetch>) {
        self.fetch = Some(fetch);
    }

    /// Runs a schema statement. The rebuilders check new partitions.
    pub async fn define(
        &mut self,
        admin: &Signer<S>,
        rebuilders: [&Signer<S>; 2],
        s: &Statement,
    ) -> Result<(), DbError> {
        // Only [`Database::reseal`] knows that the rows were moved.
        if matches!(s, Statement::Resealed(_)) {
            return Err(QueryError::Shape.into());
        }
        Box::pin(self.record(admin, rebuilders, s)).await
    }

    /// Moves a table that is being resealed (D-81) to its new partitions,
    /// makes it sealed as it is to be, and retires the partitions it was in.
    /// Each row is written again, under the keys of its new partition and
    /// for its new data subject, in transactions of the admin's own; the
    /// table's rows cannot change until it is done. If it stops, it can be
    /// run again. With no reseal under way, it retires what one left.
    pub async fn reseal(
        &mut self,
        admin: &Signer<S>,
        rebuilders: [&Signer<S>; 2],
        table: &Table,
    ) -> Result<(), DbError> {
        if self.open.is_some() {
            return Err(DbError::Transaction);
        }
        self.refresh().await?;
        let t = self.catalog.table(table)?.clone();
        if let Some(next) = &t.next {
            let mut moved = t.clone();
            moved.sealed.clone_from(&next.sealed);
            moved.subject = next.subject;
            moved.subject_kind.clone_from(&next.subject_kind);
            moved.places.clone_from(&next.places);
            moved.next = None;
            self.copy(admin, &t, &moved).await?;
            let done = Statement::Resealed(table.clone());
            Box::pin(self.record(admin, rebuilders, &done)).await?;
        }
        self.retire(admin, table).await
    }

    /// Moves every table that is being resealed, as [`Database::reseal`]
    /// does, and retires what reseals left. Returns the tables it did not
    /// finish, and why.
    pub async fn reseal_all(
        &mut self,
        admin: &Signer<S>,
        rebuilders: [&Signer<S>; 2],
    ) -> Result<Vec<(Table, DbError)>, DbError> {
        self.refresh().await?;
        let tables: Vec<Table> = self
            .catalog
            .tables()
            .filter(|t| t.next.is_some() || !t.former.is_empty())
            .map(|t| t.schema.table.clone())
            .collect();
        let mut failed = Vec::new();
        for t in tables {
            if let Err(e) = Box::pin(self.reseal(admin, rebuilders, &t)).await {
                failed.push((t, e));
            }
        }
        Ok(failed)
    }

    /// Writes the rows of `t` as `moved` keeps them. Nothing is written if
    /// a row has no partition there, or two rows would have one key.
    async fn copy(
        &mut self,
        admin: &Signer<S>,
        t: &TableInfo,
        moved: &TableInfo,
    ) -> Result<(), DbError> {
        let kept = match t.schema.retention {
            Some(days) => Some(period(self.client(self.home)?.time().await?, days)),
            None => None,
        };
        let lo = key(t, []);
        let hi = lo.clone().into_iter().chain([0xff]).collect::<Vec<u8>>();
        let mut rows = Vec::new();
        // Pages in a place the table stays in: their rows are written again
        // as rows, sealed anew, and then the pages go. Elsewhere the old
        // places go with their pages.
        let mut pages: BTreeMap<Place, Vec<Op>> = BTreeMap::new();
        let staying: BTreeSet<Place> = moved.places.values().copied().collect();
        for p in t.places.values() {
            if !self.clients.contains_key(&p.domain) {
                return Err(DbError::NoPlace);
            }
            let table = &t.schema.table;
            for (k, v) in self.stored(table, *p, &lo, Some(&hi), true).await? {
                rows.push(read_row(t, &k, &v)?);
            }
            if t.chunks.is_some() && staying.contains(p) {
                for k in self.raw(*p, &lo, Some(&hi), true).await?.into_keys() {
                    if let Some((chunk, true)) = page::chunk_of(t, &k) {
                        let subject = page_subject(t, chunk);
                        pages
                            .entry(*p)
                            .or_default()
                            .push(Op::Delete { key: k, subject });
                    }
                }
            }
        }
        let mut ops: BTreeMap<Place, BTreeMap<Vec<u8>, Op>> = BTreeMap::new();
        for row in &rows {
            let q = moved.place(row).ok_or(DbError::NoPlace)?;
            let subject = sealed_for(moved, kept, row);
            let mut writes = vec![write_row(moved, row)];
            for ix in &moved.indexes {
                writes.push(index_entry(&self.catalog, moved, ix, row)?);
            }
            let there = ops.entry(q).or_default();
            for (key, value) in writes {
                if there.contains_key(&key) {
                    return Err(DbError::Duplicate);
                }
                let subject = subject.clone();
                there.insert(
                    key.clone(),
                    Op::Put {
                        key,
                        value,
                        subject,
                    },
                );
            }
            if let (Some(now), Some(who), Some(sealed)) = (kept, whose(moved, row), &subject) {
                let c = self.clients.get_mut(&q.domain).ok_or(DbError::NoPlace)?;
                let key = roster_entry(t.id, now, &c.subject_tag(q.partition, sealed)?);
                let subject = Some(sealed.clone());
                let op = Op::Put {
                    key: key.clone(),
                    value: who,
                    subject,
                };
                ops.entry(q).or_default().insert(key, op);
            }
        }
        for (q, ops) in ops {
            let c = self.clients.get_mut(&q.domain).ok_or(DbError::NoPlace)?;
            let ops: Vec<Op> = ops.into_values().collect();
            for chunk in ops.chunks(FILL) {
                let mut txn = c.begin(q.partition)?;
                for op in chunk {
                    txn.write(op.clone());
                }
                Box::pin(c.commit(txn, admin)).await?;
            }
        }
        for (q, ops) in pages {
            let c = self.clients.get_mut(&q.domain).ok_or(DbError::NoPlace)?;
            for chunk in ops.chunks(FILL) {
                let mut txn = c.begin(q.partition)?;
                for op in chunk {
                    txn.write(op.clone());
                }
                Box::pin(c.commit(txn, admin)).await?;
            }
        }
        Ok(())
    }

    /// Retires the partitions a table was in before it was resealed. Those
    /// that other tables share keep theirs, and lose only its rows.
    async fn retire(&mut self, admin: &Signer<S>, table: &Table) -> Result<(), DbError> {
        let former = self.catalog.table(table)?.former.clone();
        for (p, sealing) in former {
            if self.catalog.shared(&p) {
                self.clear(admin, table, p, sealing).await?;
                continue;
            }
            let c = self.clients.get_mut(&p.domain).ok_or(DbError::NoPlace)?;
            Box::pin(c.retire(admin, p.partition)).await?;
        }
        Ok(())
    }

    /// Deletes a table's rows, index entries and roster from a partition
    /// that it shares, where it was sealed as `sealing` says.
    async fn clear(
        &mut self,
        admin: &Signer<S>,
        table: &Table,
        p: Place,
        sealing: kontor_query::Sealing,
    ) -> Result<(), DbError> {
        let mut t = self.catalog.table(table)?.clone();
        t.sealed = sealing.sealed;
        t.subject = sealing.subject;
        t.subject_kind = sealing.subject_kind;
        t.places = sealing.places;
        let kept = match t.schema.retention {
            Some(days) => Some(period(self.client(self.home)?.time().await?, days)),
            None => None,
        };
        let c = self.clients.get_mut(&p.domain).ok_or(DbError::NoPlace)?;
        let lo = key(&t, []);
        let hi = lo.clone().into_iter().chain([0xff]).collect::<Vec<u8>>();
        let mut ops = Vec::new();
        for (k, v) in c.scan(p.partition, &lo, Some(&hi), None).await? {
            let Stored::Bytes(v) = v else {
                return Err(KvError::Corrupt.into());
            };
            // A page goes with its rows' index entries.
            let (rows, subject) = match page::chunk_of(&t, &k) {
                Some((chunk, true)) => (page::unpack(&t, &v)?, page_subject(&t, chunk)),
                _ => (vec![(k.clone(), v)], None),
            };
            let mut whole = subject.clone();
            for (rk, rv) in rows {
                let row = read_row(&t, &rk, &rv)?;
                let subject = sealed_for(&t, kept, &row);
                for ix in &t.indexes {
                    let (key, _) = index_entry(&self.catalog, &t, ix, &row)?;
                    let subject = subject.clone();
                    ops.push(Op::Delete { key, subject });
                }
                if whole.is_none() && rk == k {
                    whole = subject;
                }
            }
            ops.push(Op::Delete {
                key: k,
                subject: whole,
            });
        }
        let lo = roster(t.id);
        let hi = lo.clone().into_iter().chain([0xff]).collect::<Vec<u8>>();
        for (k, who) in c.scan(p.partition, &lo, Some(&hi), None).await? {
            let Stored::Bytes(who) = who else {
                return Err(KvError::Corrupt.into());
            };
            let n = k.get(8..16).and_then(|n| n.try_into().ok());
            let n = u64::from_be_bytes(n.ok_or(KvError::Corrupt)?);
            let subject = Some(pair(t.id, n, &who));
            ops.push(Op::Delete { key: k, subject });
        }
        for chunk in ops.chunks(FILL) {
            let mut txn = c.begin(p.partition)?;
            for op in chunk {
                txn.write(op.clone());
            }
            Box::pin(c.commit(txn, admin)).await?;
        }
        Ok(())
    }

    /// Runs a schema statement, as [`Database::define`] does.
    async fn record(
        &mut self,
        admin: &Signer<S>,
        rebuilders: [&Signer<S>; 2],
        s: &Statement,
    ) -> Result<(), DbError> {
        if self.open.is_some() {
            return Err(DbError::Transaction);
        }
        self.refresh().await?;
        if !self.catalog.needed(s) {
            return Ok(());
        }
        let s = match s {
            Statement::Quietly(s) => s,
            s => s,
        };
        let domain = match s {
            Statement::CreateKeyspace(_) | Statement::CreatePartition(.., None) => Some(self.home),
            Statement::CreatePartition(.., Some(d)) => Some(DomainId::from_bytes(*d)),
            _ => None,
        };
        // Try it first: partitions cannot be removed.
        let mut place = domain.map(|domain| Place {
            domain,
            partition: PartitionId::from_bytes([0; 16]),
        });
        let mut catalog = Catalog::default();
        for m in &self.made {
            m.apply(&mut catalog)?;
        }
        catalog.apply(s, place)?;
        let home = self.home;
        if let Some(p) = &mut place {
            p.partition = self.create(p.domain, admin, rebuilders).await?;
        }
        let store = match self.from {
            Some(f) => f.partition,
            None => self.create(home, admin, rebuilders).await?,
        };
        let c = self.client(home)?;
        let new = Made::new(&mut c.local.entropy, place, s)?;
        self.made.push(new);
        let out = self.publish(admin, store).await;
        // Whatever happened, read it again.
        self.from = None;
        self.made.clear();
        out?;
        self.refresh().await?;
        if let Statement::CreateIndex(index) = s
            && let Err(e) = self.fill(admin, index).await
        {
            // Rows there have the same values, so the index cannot be
            // unique, or a value it computes fails for one of them.
            if matches!(e, DbError::Duplicate | DbError::Query(_)) {
                let name = Table {
                    keyspace: index.table.keyspace.clone(),
                    name: index.name.clone(),
                };
                Box::pin(self.record(admin, rebuilders, &Statement::DropIndex(name))).await?;
            }
            return Err(e);
        }
        Ok(())
    }

    async fn create(
        &mut self,
        domain: DomainId,
        admin: &Signer<S>,
        rebuilders: [&Signer<S>; 2],
    ) -> Result<PartitionId, KvError> {
        let c = self.client(domain)?;
        let mut id = [0; 16];
        c.local
            .entropy
            .fill(&mut id)
            .map_err(CryptoError::Entropy)?;
        let keyspace = KeyspaceId::from_bytes(id);
        Box::pin(c.create_partition(admin, keyspace, Mode::Serializable, rebuilders)).await
    }

    /// Stores the statements, and signs them.
    async fn publish(&mut self, admin: &Signer<S>, partition: PartitionId) -> Result<(), DbError> {
        let want = stored(&self.made);
        let hash = digest::<S>(&self.made);
        let home = self.home;
        let c = self.client(home)?;
        let mut txn = c.begin(partition)?;
        // Others can write there, so nothing is left of what they wrote.
        let rows = c.txn_scan(&mut txn, &[], None).await?;
        let mut same = BTreeSet::new();
        for (k, v) in rows {
            match want.get(&k) {
                Some(w) if v == Stored::Bytes(w.clone()) => {
                    same.insert(k);
                }
                Some(_) => {}
                None => txn.delete(&k),
            }
        }
        for (k, v) in want.iter().filter(|(k, _)| !same.contains(*k)) {
            txn.put(k, v);
        }
        let version = Box::pin(c.commit(txn, admin)).await?.position;
        let schema = Schema {
            partition,
            version,
            hash,
        };
        Ok(c.sign_control(admin, Body::Schema(schema)).await?)
    }

    /// Forgets the history that tables need not keep any more (D-82). What a
    /// table keeps is between one and two times its retention old, at most.
    /// [`Client::complete_shreds`] makes it final.
    pub async fn forget_history(&mut self, admin: &Signer<S>) -> Result<(), DbError> {
        if self.open.is_some() {
            return Err(DbError::Transaction);
        }
        self.refresh().await?;
        let kept: Vec<Table> = self
            .catalog
            .tables()
            .filter(|t| t.chunks.is_some_and(|c| c.keep.is_some()))
            .map(|t| t.schema.table.clone())
            .collect();
        for t in &kept {
            Box::pin(self.forget_chunks(admin, t)).await?;
        }
        let (catalog, clients) = (&self.catalog, &mut self.clients);
        for t in catalog.tables() {
            let Some(days) = t.schema.retention else {
                continue;
            };
            for place in t.places.values() {
                let Some(c) = clients.get_mut(&place.domain) else {
                    continue;
                };
                if c.control().shredder(&admin.id()).is_err() {
                    continue;
                }
                let now = c.time().await?;
                let least = c.control().policy().retention;
                let (current, until) = (period(now, days), over(now, days, least));
                if t.subject.is_none() {
                    let to = name(t.id, current);
                    for old in 0..until {
                        Box::pin(c.succeed(admin, place.partition, &name(t.id, old), &to)).await?;
                    }
                    continue;
                }
                // Each subject that wrote in a period that is over moves on.
                let p = place.partition;
                let at = |n: u64| [roster(t.id), n.to_be_bytes().to_vec()].concat();
                let ended = c.scan(p, &at(0), Some(&at(until)), None).await?;
                for (k, who) in ended {
                    let Stored::Bytes(who) = who else {
                        return Err(KvError::Corrupt.into());
                    };
                    let old = k.get(8..16).and_then(|n| n.try_into().ok());
                    let old = u64::from_be_bytes(old.ok_or(KvError::Corrupt)?);
                    let (from, to) = (pair(t.id, old, &who), pair(t.id, current, &who));
                    let tag = c.subject_tag(p, &to)?;
                    let first = Op::Put {
                        key: roster_entry(t.id, current, &tag),
                        value: who,
                        subject: Some(to.clone()),
                    };
                    let skip = Some(&roster(t.id)[..]);
                    Box::pin(c.succeed_with(admin, p, &from, &to, skip, Some(first))).await?;
                }
            }
        }
        Ok(())
    }

    /// Deletes the rows of a time series' chunks that are older than it
    /// keeps, with their index entries, and shreds the chunks.
    async fn forget_chunks(&mut self, admin: &Signer<S>, table: &Table) -> Result<(), DbError> {
        let t = self.catalog.table(table)?;
        let Some(Chunks {
            column,
            every,
            keep: Some(keep),
        }) = t.chunks
        else {
            return Ok(());
        };
        let ty = t.schema.columns.get(column).map(|c| c.ty.clone());
        let places: Vec<Place> = t.places.values().copied().collect();
        for place in places {
            let Some(c) = self.clients.get_mut(&place.domain) else {
                continue;
            };
            if c.control().shredder(&admin.id()).is_err() {
                continue;
            }
            // Log time is in milliseconds; chunks wholly before the cut go.
            let now = i64::try_from(c.time().await?.to_u64()).map_err(|_| KvError::Corrupt)?;
            let cut = now.saturating_mul(1000).saturating_sub(keep);
            let until = cut.div_euclid(every).saturating_mul(every);
            let bound = match ty {
                Some(Type::Date) => Value::Date(
                    i32::try_from(until.div_euclid(kontor_ir::value::DAY)).unwrap_or(i32::MIN),
                ),
                Some(Type::TimestampTz) => Value::TimestampTz(until),
                _ => Value::Timestamp(until),
            };
            let t = self.catalog.table(table)?;
            let (lo, hi) = (key(t, []), key(t, [&bound]));
            let found = self.stored(table, place, &lo, Some(&hi), true).await?;
            let t = self.catalog.table(table)?;
            let mut rows = Vec::new();
            let mut chunks = BTreeSet::new();
            for (k, v) in found {
                let row = read_row(t, &k, &v)?;
                let n = row.get(column).and_then(|v| t.chunks?.of(v));
                chunks.insert(n.ok_or(KvError::Corrupt)?);
                rows.push(row);
            }
            for batch in rows.chunks(FILL) {
                let changes: Vec<Change> = batch
                    .iter()
                    .map(|row| Change {
                        old: Some(row.clone()),
                        new: None,
                    })
                    .collect();
                self.open = Some(Open::Empty);
                let wrote = self.write(table, &changes).await;
                match wrote {
                    Ok(()) => self.commit(admin).await?,
                    Err(e) => {
                        self.open = None;
                        return Err(e);
                    }
                }
            }
            let id = self.catalog.table(table)?.id;
            let c = self.client(place.domain)?;
            for n in chunks {
                let name = chunk(id, n);
                if c.knows(place.partition, &name)? {
                    Box::pin(c.shred(admin, place.partition, &name)).await?;
                }
            }
        }
        Ok(())
    }

    /// Adds the rows a table has to a new vector index's graph, a few in each
    /// transaction. Rows that writers added meanwhile are there already.
    async fn fill_vectors(
        &mut self,
        admin: &Signer<S>,
        index: &kontor_ir::Index,
    ) -> Result<(), DbError> {
        /// Rows added in one transaction.
        const BATCH: usize = 64;
        /// Tries at a batch that others' writes conflict with.
        const TRIES: usize = 8;
        let t = self.catalog.table(&index.table)?.clone();
        let v = t.vectors.iter().find(|v| v.name == index.name);
        let v = v.ok_or(KvError::Corrupt)?.clone();
        let places: Vec<Place> = t.places.values().copied().collect();
        let lo = key(&t, []);
        let hi = lo.clone().into_iter().chain([0xff]).collect::<Vec<u8>>();
        for p in places {
            if !self.clients.contains_key(&p.domain) {
                continue;
            }
            let rows = self.stored(&index.table, p, &lo, Some(&hi), true).await?;
            let mut vectors = Vec::new();
            for (k, value) in &rows {
                let row = read_row(&t, k, value)?;
                vectors.extend(hnsw::indexed(&t, &v, &row));
            }
            for batch in vectors.chunks(BATCH) {
                let mut tries = 0;
                loop {
                    self.open = Some(Open::Empty);
                    let mut g = hnsw::Graph::new(&v, p, false);
                    let mut added = Ok(());
                    for (row, vector) in batch {
                        added = Box::pin(self.add_vector(&mut g, row, vector.clone())).await;
                        if added.is_err() {
                            break;
                        }
                    }
                    let done = match added.and_then(|()| self.store_graph(g)) {
                        Ok(()) => self.commit(admin).await,
                        Err(e) => Err(e),
                    };
                    self.open = None;
                    match done {
                        Err(DbError::Kv(KvError::Conflict)) if tries < TRIES => {
                            tries = tries.saturating_add(1);
                        }
                        other => break other?,
                    }
                }
            }
        }
        Ok(())
    }

    /// Erases data subject `who` of `kind` (D-247) from every table that names
    /// that kind, in every partition where `admin` may shred.
    /// [`Client::complete_shreds`] makes it final. Returns how many of its
    /// secrets were shredded: none if no such subject has rows.
    pub async fn forget(
        &mut self,
        admin: &Signer<S>,
        kind: &str,
        who: &Value,
    ) -> Result<usize, DbError> {
        if self.open.is_some() {
            return Err(DbError::Transaction);
        }
        self.refresh().await?;
        let who = subject(kind, who);
        let mut shredded = 0usize;
        let (catalog, clients) = (&self.catalog, &mut self.clients);
        for t in catalog.tables() {
            if t.subject.is_none() || t.subject_kind != kind {
                continue;
            }
            for place in t.places.values() {
                let Some(c) = clients.get_mut(&place.domain) else {
                    continue;
                };
                if c.control().shredder(&admin.id()).is_err() {
                    continue;
                }
                let p = place.partition;
                let periods = match t.schema.retention {
                    Some(days) => Some(0..=period(c.time().await?, days)),
                    None => None,
                };
                let names: Vec<Vec<u8>> = match periods {
                    Some(all) => all.map(|n| pair(t.id, n, &who)).collect(),
                    None => vec![who.clone()],
                };
                for name in names {
                    if c.knows(p, &name)? {
                        Box::pin(c.shred(admin, p, &name)).await?;
                        shredded = shredded.saturating_add(1);
                    }
                }
            }
        }
        Ok(shredded)
    }

    /// Undoes what a statement left that did not end (see [`Busy`]).
    fn settle(&mut self) {
        let Some(b) = self.busy.take() else {
            return;
        };
        self.depth = 0;
        self.user = None;
        if b.alone {
            self.open = None;
            return;
        }
        match (&mut self.open, b.before) {
            (Some(Open::In(_, txn)), Some(n)) => txn.ops.truncate(n),
            (Some(open), None) => *open = Open::Empty,
            _ => {}
        }
    }

    /// Begins a transaction, which can use one partition.
    pub async fn begin(&mut self) -> Result<(), DbError> {
        self.settle();
        if self.open.is_some() {
            return Err(DbError::Transaction);
        }
        self.refresh().await?;
        self.open = Some(Open::Empty);
        Ok(())
    }

    /// Commits it.
    pub async fn commit(&mut self, who: &Signer<S>) -> Result<(), DbError> {
        self.settle();
        self.commit_open(who).await
    }

    async fn commit_open(&mut self, who: &Signer<S>) -> Result<(), DbError> {
        match self.open.take().ok_or(DbError::Transaction)? {
            Open::In(place, txn) if !txn.ops.is_empty() => {
                let offline = self.offline;
                let c = self.client(place.domain)?;
                match offline {
                    None => _ = Box::pin(c.commit(txn, who)).await?,
                    Some(now) => _ = Box::pin(c.queue(txn, who, now)).await?,
                }
            }
            Open::In(..) | Open::Empty => {}
        }
        Ok(())
    }

    /// Ends it without changes.
    pub fn roll_back(&mut self) {
        self.settle();
        self.open = None;
    }

    /// Runs a statement in the transaction, or in one of its own.
    pub async fn run(
        &mut self,
        who: &Signer<S>,
        s: &Statement,
        params: &[Value],
    ) -> Result<Answer, DbError> {
        self.run_for(who, who.id(), s, params).await
    }

    /// The same, for `user`: who the statement takes as the current user.
    /// `who` signs what it writes. A delegate runs statements for the
    /// members who signed them (D-86).
    pub(crate) async fn run_for(
        &mut self,
        who: &Signer<S>,
        user: AuthorId,
        s: &Statement,
        params: &[Value],
    ) -> Result<Answer, DbError> {
        self.settle();
        let alone = self.open.is_none();
        if alone {
            self.refresh().await?;
        }
        let plan = Plan::new(&self.catalog, s, params, &user.to_bytes())?;
        // Reads outside of a transaction see all partitions at the same time.
        let reads = alone && plan.table().is_none();
        if alone && !reads {
            self.open = Some(Open::Empty);
        }
        let before = match &self.open {
            Some(Open::In(_, txn)) => Some(txn.ops.len()),
            _ => None,
        };
        self.busy = Some(Busy {
            alone: alone && !reads,
            before,
        });
        self.user = Some(user);
        let out = Box::pin(self.execute(&plan, reads)).await;
        self.user = None;
        if out.is_err()
            && let Some(Open::In(_, txn)) = &mut self.open
        {
            txn.ops.truncate(before.unwrap_or(0));
        }
        // Committing takes the transaction first: dropped while it commits,
        // a statement leaves none open.
        self.busy = None;
        if alone && !reads {
            if out.is_ok() {
                self.commit_open(who).await?;
            }
            self.open = None;
        }
        out
    }

    async fn execute(&mut self, plan: &Plan, reads: bool) -> Result<Answer, DbError> {
        let mut loaded = Vec::new();
        for s in &plan.scans {
            loaded.push(self.load(s, reads).await?);
        }
        let Some(table) = plan.table() else {
            return Ok(Answer {
                columns: plan.columns.clone(),
                rows: plan.rows(&loaded)?,
                changed: 0,
            });
        };
        let table = table.clone();
        let changes = plan.changes(&loaded)?;
        let written = if plan.conflict().is_some() {
            Box::pin(self.upsert(plan, &table, changes, &loaded)).await?
        } else {
            self.write(&table, &changes).await?;
            changes
        };
        Box::pin(self.foreign(&table, &written, CASCADE)).await?;
        Box::pin(self.fire(&table, &written)).await?;
        let rows = if plan.returns() {
            let rows = written.iter().map(|c| plan.returned(c, &loaded));
            rows.collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        Ok(Answer {
            columns: plan.columns.clone(),
            rows,
            changed: written.len(),
        })
    }

    /// Runs a table's triggers for what changed (D-34).
    async fn fire(&mut self, table: &Table, changes: &[Change]) -> Result<(), DbError> {
        let info = self.catalog.table(table)?;
        if info.triggers.is_empty() {
            return Ok(());
        }
        let triggers = info.triggers.clone();
        let columns: Vec<Node> = info
            .schema
            .columns
            .iter()
            .map(|c| Node::Text(c.name.clone()))
            .collect();
        let depth = self.depth;
        if depth >= TRIGGERS {
            return Err(QueryError::Depth.into());
        }
        if depth == 0 {
            self.asks = 0;
        }
        self.depth = depth.saturating_add(1);
        let out = Box::pin(self.fire_all(table, &triggers, &columns, changes)).await;
        self.depth = depth;
        out
    }

    async fn fire_all(
        &mut self,
        table: &Table,
        triggers: &[kontor_ir::Trigger],
        columns: &[Node],
        changes: &[Change],
    ) -> Result<(), DbError> {
        let failed = |e: kontor_ext::ExtError| QueryError::Extension(e.to_string());
        for g in triggers {
            let Some((_, m)) = self.modules.get(&g.extension) else {
                let why = format!(
                    "trigger {} cannot run: its extension is not approved",
                    g.name
                );
                return Err(QueryError::Extension(why).into());
            };
            let m = Rc::clone(m);
            for c in changes {
                let event = match (&c.old, &c.new) {
                    (None, Some(_)) => Action::Insert,
                    (Some(_), Some(_)) => Action::Update,
                    (Some(_), None) => Action::Delete,
                    (None, None) => continue,
                };
                if !g.on.contains(&event) {
                    continue;
                }
                let row = |r: &Option<Row>| {
                    r.as_ref().map_or(Node::Null, |r| {
                        Node::List(r.iter().map(Value::node).collect())
                    })
                };
                let args = Node::List(vec![
                    Node::Text(event.name().into()),
                    Node::List(columns.to_vec()),
                    row(&c.old),
                    row(&c.new),
                ]);
                let mut step = m
                    .start_with(&g.export, &args, self.limits)
                    .map_err(failed)?;
                loop {
                    match step {
                        Step::Done(Value::Null | Value::Bool(true)) => break,
                        Step::Done(Value::Text(why)) => {
                            return Err(QueryError::Extension(why).into());
                        }
                        Step::Done(_) => {
                            let why = "a trigger gives null, true, or why it refuses";
                            return Err(QueryError::Extension(why.into()).into());
                        }
                        Step::Asks(run, request) => {
                            self.asks = self.asks.saturating_add(1);
                            if self.asks > ASKS {
                                let why = "triggers asked the host too many times";
                                return Err(QueryError::Extension(why.into()).into());
                            }
                            let reply = Box::pin(self.ask(table, m.may(), request)).await;
                            step = run.answer(reply).map_err(failed)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Does what a trigger on `own` asks, if it may (D-39).
    async fn ask(
        &mut self,
        own: &Table,
        may: &Capabilities,
        request: Request,
    ) -> Result<Vec<u8>, String> {
        let (s, params) = match request {
            Request::Fetch(url, body) => {
                return match &self.fetch {
                    Some(f) => f.fetch(&url, &body).await,
                    None => Err("no network here".into()),
                };
            }
            Request::Run(s, params) => (s, params),
        };
        let user = self.user.ok_or("no principal")?;
        let plan = Plan::new(&self.catalog, &s, &params, &user.to_bytes());
        drop(s);
        let plan = plan.map_err(|e| e.to_string())?;
        let mut elsewhere = false;
        for scan in &plan.scans {
            let k = &scan.table.keyspace;
            if *k != own.keyspace {
                if !may.read.contains(k) {
                    return Err(format!("may not read {k}"));
                }
                elsewhere = true;
            }
        }
        if let Some(t) = plan.table()
            && !may.write.contains(&t.keyspace)
        {
            return Err(format!("may not write in {}", t.keyspace));
        }
        let before = match &self.open {
            Some(Open::In(_, txn)) => txn.ops.len(),
            _ => 0,
        };
        // A transaction is in one partition: what a trigger reads of other
        // keyspaces, it reads as of now, outside the transaction.
        let reads = elsewhere && plan.table().is_none();
        let out = Box::pin(self.execute(&plan, reads)).await;
        let a = match out {
            Ok(a) => a,
            Err(e) => {
                if let Some(Open::In(_, txn)) = &mut self.open {
                    txn.ops.truncate(before);
                }
                return Err(e.to_string());
            }
        };
        let rows = a
            .rows
            .iter()
            .map(|r| Node::List(r.iter().map(Value::node).collect()));
        let changed = i64::try_from(a.changed).unwrap_or(i64::MAX);
        Ok(Node::List(vec![
            Node::List(a.columns.into_iter().map(Node::Text).collect()),
            Node::List(rows.collect()),
            Node::Int(changed),
        ])
        .encode())
    }

    /// The value at `key` in the transaction, which is in `place` from now.
    async fn get_in(&mut self, place: Place, key: &[u8]) -> Result<Option<Vec<u8>>, DbError> {
        let (c, txn) = self.enter(place)?;
        let mut there = BTreeMap::new();
        match c.txn_get(txn, key).await? {
            Some(Stored::Bytes(v)) => {
                there.insert(key.to_vec(), v);
            }
            Some(Stored::Counter(_)) => return Err(KvError::Corrupt.into()),
            None => {}
        }
        overlay(txn, key, None, &mut there);
        Ok(there.remove(key))
    }

    /// The row of `table` at `key`, in the transaction.
    async fn row_at(
        &mut self,
        table: &Table,
        place: Place,
        key: &[u8],
    ) -> Result<Option<Row>, DbError> {
        let Some(v) = self
            .stored(table, place, key, None, false)
            .await?
            .remove(key)
        else {
            return Ok(None);
        };
        Ok(Some(read_row(self.catalog.table(table)?, key, &v)?))
    }

    /// The row with `values` in the unique index `id` of `table`, or with
    /// `None` that primary key.
    async fn row_with(
        &mut self,
        table: &Table,
        place: Place,
        via: Option<u32>,
        values: &[Value],
    ) -> Result<Option<Row>, DbError> {
        let t = self.catalog.table(table)?;
        let Some(id) = via else {
            let k = key(t, values);
            return self.row_at(table, place, &k).await;
        };
        let ix = t
            .indexes
            .iter()
            .find(|i| i.id == id)
            .ok_or(KvError::Corrupt)?;
        // The values have no nulls, so they are the entry's whole key.
        let entry = index_key(ix, values);
        let Some(target) = self.get_in(place, &entry).await? else {
            return Ok(None);
        };
        let t = self.catalog.table(table)?;
        let ix = t
            .indexes
            .iter()
            .find(|i| i.id == id)
            .ok_or(KvError::Corrupt)?;
        let k = index_target(t, ix, &entry, &target)?;
        self.row_at(table, place, &k).await
    }

    /// Writes an insert's rows one by one, as `ON CONFLICT` says.
    async fn upsert(
        &mut self,
        plan: &Plan,
        table: &Table,
        changes: Vec<Change>,
        loaded: &[Vec<Row>],
    ) -> Result<Vec<Change>, DbError> {
        let target = plan.conflict().ok_or(KvError::Corrupt)?;
        // The rows this statement wrote, which it cannot change again.
        let mut touched = BTreeSet::new();
        let mut out = Vec::new();
        for c in changes {
            let new = c.new.clone().ok_or(KvError::Corrupt)?;
            let t = self.catalog.table(table)?;
            let place = t.place(&new).ok_or(DbError::NoPlace)?;
            let mut there = None;
            if matches!(target, Target::Any | Target::Key) {
                let k = write_row(t, &new).0;
                there = self.row_at(table, place, &k).await?;
            }
            let t = self.catalog.table(table)?;
            let unique: Vec<(u32, Vec<Value>)> = t
                .indexes
                .iter()
                .filter(|ix| ix.unique && (target == Target::Any || target == Target::Index(ix.id)))
                .map(|ix| Ok((ix.id, index_values(&self.catalog, t, ix, &new)?)))
                .collect::<Result<_, QueryError>>()?;
            for (id, values) in unique {
                if there.is_some() {
                    break;
                }
                if values.contains(&Value::Null) {
                    continue;
                }
                there = self.row_with(table, place, Some(id), &values).await?;
            }
            let Some(old) = there else {
                self.write(table, core::slice::from_ref(&c)).await?;
                touched.insert(write_row(self.catalog.table(table)?, &new).0);
                out.push(c);
                continue;
            };
            let resolved = plan.resolve(&old, &new, loaded)?;
            let t = self.catalog.table(table)?;
            if touched.contains(&write_row(t, &old).0) {
                // DO NOTHING passes over it; DO UPDATE cannot change it again.
                if resolved.is_some() {
                    return Err(QueryError::Conflict.into());
                }
                continue;
            }
            if let Some(change) = resolved {
                self.write(table, core::slice::from_ref(&change)).await?;
                let t = self.catalog.table(table)?;
                let after = change.new.as_ref().ok_or(KvError::Corrupt)?;
                touched.insert(write_row(t, after).0);
                out.push(change);
            }
        }
        Ok(out)
    }

    /// The rows of `table` in `place` whose `columns` have `values`, in the
    /// transaction.
    async fn referring(
        &mut self,
        table: &Table,
        place: Place,
        columns: &[usize],
        values: &[Value],
    ) -> Result<Vec<Row>, DbError> {
        let t = self.catalog.table(table)?;
        let lo = key(t, []);
        let hi = lo.clone().into_iter().chain([0xff]).collect::<Vec<u8>>();
        let rows = self.stored(table, place, &lo, Some(&hi), false).await?;
        let t = self.catalog.table(table)?;
        let mut out = Vec::new();
        for (k, v) in &rows {
            let row = read_row(t, k, v)?;
            let cells = columns.iter().filter_map(|i| row.get(*i));
            if cells.eq(values.iter()) {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Checks foreign keys after `changes` to `table`, and does what they say
    /// to the rows that refer to changed rows.
    async fn foreign(
        &mut self,
        table: &Table,
        changes: &[Change],
        depth: u32,
    ) -> Result<(), DbError> {
        if changes.is_empty() {
            return Ok(());
        }
        let depth = depth.checked_sub(1).ok_or(QueryError::Depth)?;
        let pick = |row: &Row, at: &[usize]| -> Option<Vec<Value>> {
            let v: Vec<Value> = at.iter().filter_map(|i| row.get(*i)).cloned().collect();
            (v.len() == at.len() && !v.contains(&Value::Null)).then_some(v)
        };
        // As a child: each new value refers to a row.
        let refs = self.catalog.table(table)?.references.clone();
        for r in &refs {
            for c in changes {
                let Some(new) = &c.new else { continue };
                let Some(values) = pick(new, &r.columns) else {
                    continue;
                };
                if c.old.as_ref().and_then(|o| pick(o, &r.columns)).as_ref() == Some(&values) {
                    continue;
                }
                let place = self
                    .catalog
                    .table(table)?
                    .place(new)
                    .ok_or(DbError::NoPlace)?;
                if self
                    .row_with(&r.table, place, r.via, &values)
                    .await?
                    .is_none()
                {
                    return Err(QueryError::Foreign(table.name.clone()).into());
                }
            }
        }
        // As a parent: rows that referred to an old value.
        let children: Vec<(Table, kontor_query::RefInfo)> = self
            .catalog
            .tables()
            .flat_map(|t| {
                let refs = t.references.iter().filter(|r| r.table == *table);
                refs.map(|r| (t.schema.table.clone(), r.clone()))
            })
            .collect();
        for (child, r) in children {
            for c in changes {
                let Some(old) = &c.old else { continue };
                let Some(values) = pick(old, &r.to) else {
                    continue;
                };
                let now = c.new.as_ref().and_then(|n| pick(n, &r.to));
                if now.as_ref() == Some(&values) {
                    continue;
                }
                let place = self
                    .catalog
                    .table(table)?
                    .place(old)
                    .ok_or(DbError::NoPlace)?;
                let rows = self.referring(&child, place, &r.columns, &values).await?;
                if rows.is_empty() {
                    continue;
                }
                let action = if c.new.is_some() {
                    r.on_update
                } else {
                    r.on_delete
                };
                let set = match (action, &now) {
                    (RefAction::NoAction, _) => {
                        return Err(QueryError::Foreign(child.name.clone()).into());
                    }
                    (RefAction::Cascade, None) if c.new.is_none() => None,
                    (RefAction::Cascade, Some(now)) => Some(now.clone()),
                    // A key that became null: the rows refer to nothing.
                    (RefAction::Cascade | RefAction::SetNull, _) => {
                        Some(vec![Value::Null; r.columns.len()])
                    }
                };
                let follow: Vec<Change> = rows
                    .into_iter()
                    .map(|row| Change {
                        new: set.as_ref().map(|set| {
                            let mut new = row.clone();
                            for (i, v) in r.columns.iter().zip(set) {
                                if let Some(cell) = new.get_mut(*i) {
                                    *cell = v.clone();
                                }
                            }
                            new
                        }),
                        old: Some(row),
                    })
                    .collect();
                self.write(&child, &follow).await?;
                Box::pin(self.foreign(&child, &follow, depth)).await?;
                // The child's triggers see what the cascade did, as they
                // would a statement's changes.
                Box::pin(self.fire(&child, &follow)).await?;
            }
        }
        Ok(())
    }

    /// The transaction, which is in `place` from now on.
    fn enter(&mut self, place: Place) -> Result<Entered<'_, S, N, B, E>, DbError> {
        let c = self.clients.get_mut(&place.domain);
        let c = c.ok_or(DbError::NoPlace)?;
        let open = self.open.as_mut().ok_or(DbError::Transaction)?;
        if matches!(open, Open::Empty) {
            *open = Open::In(place, c.begin(place.partition)?);
        }
        match open {
            Open::In(p, txn) if *p == place => Ok((c, txn)),
            _ => Err(DbError::Spans),
        }
    }

    /// What is stored in `p` in `[lo, hi)`, or at `lo` when `hi` is none:
    /// as it is now if `reads`, else in the transaction.
    async fn raw(
        &mut self,
        p: Place,
        lo: &[u8],
        hi: Option<&[u8]>,
        reads: bool,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, DbError> {
        let found = if reads {
            let c = self.client(p.domain)?;
            match hi {
                Some(_) => c.scan(p.partition, lo, hi, None).await?,
                None => {
                    let v = c.get(p.partition, lo, None).await?;
                    v.map(|v| (lo.to_vec(), v)).into_iter().collect()
                }
            }
        } else {
            let (c, txn) = self.enter(p)?;
            match hi {
                Some(_) => c.txn_scan(txn, lo, hi).await?,
                None => {
                    let v = c.txn_get(txn, lo).await?;
                    v.map(|v| (lo.to_vec(), v)).into_iter().collect()
                }
            }
        };
        let mut rows = BTreeMap::new();
        for (k, v) in found {
            let Stored::Bytes(v) = v else {
                return Err(KvError::Corrupt.into());
            };
            rows.insert(k, v);
        }
        if !reads {
            overlay(self.enter(p)?.1, lo, hi, &mut rows);
        }
        Ok(rows)
    }

    /// The pages of a chunk of a time series, in the transaction.
    async fn chunk_pages(
        &mut self,
        table: &Table,
        p: Place,
        chunk: i64,
        reads: bool,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, DbError> {
        let t = self.catalog.table(table)?;
        let Some(lo) = page::pages(t, chunk) else {
            return Ok(BTreeMap::new());
        };
        let hi: Vec<u8> = lo.iter().copied().chain([0xff; 3]).collect();
        self.raw(p, &lo, Some(&hi), reads).await
    }

    /// The rows of `table` stored in `p` in `[lo, hi)`, or at `lo` when `hi`
    /// is none, as [`raw`](Self::raw) reads them; those in a time series'
    /// pages too.
    async fn stored(
        &mut self,
        table: &Table,
        p: Place,
        lo: &[u8],
        hi: Option<&[u8]>,
        reads: bool,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, DbError> {
        let t = self.catalog.table(table)?;
        if t.chunks.is_none() {
            return self.raw(p, lo, hi, reads).await;
        }
        // The pages of the chunks at the ends, which sort after some of
        // their rows: outside the range, or after its end.
        let ends: BTreeSet<i64> = [Some(lo), hi]
            .into_iter()
            .flatten()
            .filter_map(|k| Some(page::chunk_of(t, k)?.0))
            .collect();
        let mut found = self.raw(p, lo, hi, reads).await?;
        for c in ends {
            found.extend(self.chunk_pages(table, p, c, reads).await?);
        }
        let t = self.catalog.table(table)?;
        let within = |k: &[u8]| match hi {
            Some(hi) => lo <= k && k < hi,
            None => k == lo,
        };
        let mut out = BTreeMap::new();
        let mut paged = Vec::new();
        for (k, v) in found {
            match page::chunk_of(t, &k) {
                Some((_, true)) => paged.extend(page::unpack(t, &v)?),
                _ if within(&k) => {
                    out.insert(k, v);
                }
                _ => {}
            }
        }
        // A row is in a page or not, never both; if it were, the loose one
        // would be the newer.
        for (k, v) in paged {
            if within(&k) {
                out.entry(k).or_insert(v);
            }
        }
        Ok(out)
    }

    async fn load(&mut self, s: &Scan, reads: bool) -> Result<Vec<Row>, DbError> {
        let t = self.catalog.table(&s.table)?;
        let matches = |values: &Row| {
            let known = s.sealed.iter().zip(values);
            let mut known = known.filter_map(|(want, v)| Some((want.as_ref()?, v)));
            known.all(|(want, v)| want == v)
        };
        let places: Vec<Place> = t
            .places
            .iter()
            .filter(|(values, p)| matches(values) && self.clients.contains_key(&p.domain))
            .map(|(_, p)| *p)
            .collect();
        let via = match s.via {
            Some(id) => Some(
                t.indexes
                    .iter()
                    .position(|i| i.id == id)
                    .ok_or(KvError::Corrupt)?,
            ),
            None => None,
        };
        let mut out = Vec::new();
        if let Some(near) = &s.near {
            let v = t.vectors.iter().find(|v| v.id == near.index);
            let v = v.ok_or(KvError::Corrupt)?.clone();
            let prefix = t.id.to_be_bytes();
            for p in places {
                let mut g = hnsw::Graph::new(&v, p, reads);
                let rows = Box::pin(self.nearest(&mut g, near.to.get(), near.count)).await?;
                for rest in rows {
                    let key: Vec<u8> = prefix.iter().copied().chain(rest).collect();
                    let found = self.stored(&s.table, p, &key, None, reads).await?;
                    let t = self.catalog.table(&s.table)?;
                    for (k, v) in &found {
                        out.push(read_row(t, k, v)?);
                    }
                }
            }
            return Ok(out);
        }
        for p in places {
            let hi = s.hi.as_deref();
            if let Some(ix) = via {
                out.extend(self.load_via(s, p, ix, reads).await?);
                continue;
            }
            let rows = self.stored(&s.table, p, &s.lo, hi, reads).await?;
            let t = self.catalog.table(&s.table)?;
            for (k, v) in &rows {
                out.push(read_row(t, k, v)?);
            }
        }
        Ok(out)
    }

    /// The rows that an index's entries in a range lead to. A row is read
    /// again, so the plan checks what it has now: an entry is only a hint.
    async fn load_via(
        &mut self,
        s: &Scan,
        p: Place,
        ix: usize,
        reads: bool,
    ) -> Result<Vec<Row>, DbError> {
        let hi = s.hi.as_deref().ok_or(KvError::Corrupt)?;
        let bytes = |v: Stored| match v {
            Stored::Bytes(v) => Ok(v),
            Stored::Counter(_) => Err(KvError::Corrupt),
        };
        let entries: BTreeMap<Vec<u8>, Vec<u8>> = if reads {
            let c = self.client(p.domain)?;
            let found = c.scan(p.partition, &s.lo, Some(hi), None).await?;
            let found = found.into_iter().map(|(k, v)| Ok((k, bytes(v)?)));
            found.collect::<Result<_, KvError>>()?
        } else {
            let (c, txn) = self.enter(p)?;
            let found = c.txn_scan(txn, &s.lo, Some(hi)).await?;
            let found = found.into_iter().map(|(k, v)| Ok((k, bytes(v)?)));
            let mut rows = found.collect::<Result<BTreeMap<_, _>, KvError>>()?;
            overlay(txn, &s.lo, Some(hi), &mut rows);
            rows
        };
        let mut keys = BTreeSet::new();
        {
            let t = self.catalog.table(&s.table)?;
            let index = t.indexes.get(ix).ok_or(KvError::Corrupt)?;
            for (e, v) in &entries {
                keys.insert(index_target(t, index, e, v)?);
            }
        }
        let mut out = Vec::new();
        for key in keys {
            let found = self.stored(&s.table, p, &key, None, reads).await?;
            // None if the row went since: honest clients remove entries with
            // rows.
            if let Some(v) = found.get(&key) {
                let t = self.catalog.table(&s.table)?;
                out.push(read_row(t, &key, v)?);
            }
        }
        Ok(out)
    }

    /// Adds entries for the rows a new index is over. Later writes keep them.
    async fn fill(&mut self, admin: &Signer<S>, index: &kontor_ir::Index) -> Result<(), DbError> {
        if index.using.is_some() {
            return Box::pin(self.fill_vectors(admin, index)).await;
        }
        let t = self.catalog.table(&index.table)?;
        let places: Vec<Place> = t.places.values().copied().collect();
        let lo = key(t, []);
        let hi = lo.clone().into_iter().chain([0xff]).collect::<Vec<u8>>();
        let kept = t.schema.retention;
        for p in places {
            let Some(c) = self.clients.get_mut(&p.domain) else {
                continue;
            };
            let now = match kept {
                Some(days) => Some(period(c.time().await?, days)),
                None => None,
            };
            let rows = self.stored(&index.table, p, &lo, Some(&hi), true).await?;
            let Some(c) = self.clients.get_mut(&p.domain) else {
                continue;
            };
            let t = self.catalog.table(&index.table)?;
            let ix = t.indexes.iter().find(|i| i.name == index.name);
            let ix = ix.ok_or(KvError::Corrupt)?;
            let mut ops = Vec::new();
            let mut seen = BTreeSet::new();
            for (k, v) in rows {
                let row = read_row(t, &k, &v)?;
                let sealed = sealed_for(t, now, &row);
                if let (Some(now), Some(who), Some(sealed)) = (now, whose(t, &row), &sealed) {
                    let tag = c.subject_tag(p.partition, sealed)?;
                    ops.push(Op::Put {
                        key: roster_entry(t.id, now, &tag),
                        value: who,
                        subject: Some(sealed.clone()),
                    });
                }
                let (key, value) = index_entry(&self.catalog, t, ix, &row)?;
                // Only a unique index's entries without nulls collide.
                if !seen.insert(key.clone()) {
                    return Err(DbError::Duplicate);
                }
                ops.push(Op::Put {
                    key,
                    value,
                    subject: sealed,
                });
            }
            for chunk in ops.chunks(FILL) {
                let mut txn = c.begin(p.partition)?;
                for op in chunk {
                    txn.write(op.clone());
                }
                Box::pin(c.commit(txn, admin)).await?;
            }
        }
        Ok(())
    }

    /// Takes rows out of the pages of a chunk that hold them, in the
    /// transaction.
    async fn unpage(
        &mut self,
        table: &Table,
        place: Place,
        chunk: i64,
        keys: &BTreeSet<Vec<u8>>,
    ) -> Result<(), DbError> {
        let pages = self.chunk_pages(table, place, chunk, false).await?;
        let t = self.catalog.table(table)?;
        let subject = page_subject(t, chunk);
        let mut ops = Vec::new();
        for (k, v) in pages {
            let rows = page::unpack(t, &v)?;
            let left: Vec<page::Stored> = rows
                .iter()
                .filter(|(r, _)| !keys.contains(r))
                .cloned()
                .collect();
            if left.len() == rows.len() {
                continue;
            }
            match page::pack(t, &left) {
                Some(packed) if !left.is_empty() => ops.push(Op::Put {
                    key: k,
                    value: packed,
                    subject: subject.clone(),
                }),
                packed => {
                    ops.push(Op::Delete {
                        key: k,
                        subject: subject.clone(),
                    });
                    // What cannot be packed again stays loose.
                    if packed.is_none() {
                        for (key, value) in left {
                            let subject = subject.clone();
                            ops.push(Op::Put {
                                key,
                                value,
                                subject,
                            });
                        }
                    }
                }
            }
        }
        let txn = self.enter(place)?.1;
        for op in ops {
            txn.write(op);
        }
        Ok(())
    }

    /// Packs the rows of a time series' closed chunks into compressed
    /// column pages, where its rows are sealed for nothing or for their
    /// chunk. A chunk is closed when the node's time is past it; for an
    /// integer time, when a later chunk has rows. Rows that change later
    /// leave their pages.
    pub async fn compress(&mut self, admin: &Signer<S>) -> Result<(), DbError> {
        if self.open.is_some() {
            return Err(DbError::Transaction);
        }
        self.refresh().await?;
        let tables: Vec<Table> = self
            .catalog
            .tables()
            .filter(|t| {
                // Not while a reseal may change how rows are sealed.
                t.chunks.is_some()
                    && t.subject.is_none()
                    && t.schema.retention.is_none()
                    && t.writable().is_ok()
            })
            .map(|t| t.schema.table.clone())
            .collect();
        for table in &tables {
            Box::pin(self.compress_table(admin, table)).await?;
        }
        Ok(())
    }

    async fn compress_table(&mut self, admin: &Signer<S>, table: &Table) -> Result<(), DbError> {
        let t = self.catalog.table(table)?;
        let Some(chunks) = t.chunks else {
            return Ok(());
        };
        let timed = !matches!(
            t.schema.columns.get(chunks.column).map(|c| &c.ty),
            Some(Type::SmallInt | Type::Int)
        );
        let places: Vec<Place> = t.places.values().copied().collect();
        let (lo, hi) = (
            key(t, []),
            key(t, []).into_iter().chain([0xff]).collect::<Vec<u8>>(),
        );
        for place in places {
            if !self.clients.contains_key(&place.domain) {
                continue;
            }
            let found = self.raw(place, &lo, Some(&hi), true).await?;
            let t = self.catalog.table(table)?;
            // Loose rows and the next page's number, by chunk.
            let mut loose: BTreeMap<i64, Vec<page::Stored>> = BTreeMap::new();
            let mut next: BTreeMap<i64, u16> = BTreeMap::new();
            for (k, v) in found {
                match page::chunk_of(t, &k) {
                    Some((c, true)) => {
                        let n = page::page_number(&k).ok_or(KvError::Corrupt)?;
                        let after = n.checked_add(1).ok_or(KvError::TooLarge)?;
                        let e = next.entry(c).or_default();
                        *e = (*e).max(after);
                    }
                    Some((c, false)) => loose.entry(c).or_default().push((k, v)),
                    None => return Err(KvError::Corrupt.into()),
                }
            }
            let open = if timed {
                let c = self.client(place.domain)?;
                let now = i64::try_from(c.time().await?.to_u64()).map_err(|_| KvError::Corrupt)?;
                now.saturating_mul(1000).div_euclid(chunks.every)
            } else {
                loose
                    .keys()
                    .chain(next.keys())
                    .copied()
                    .max()
                    .unwrap_or(i64::MIN)
            };
            for (chunk, rows) in loose.range(..open) {
                let t = self.catalog.table(table)?;
                let subject = page_subject(t, *chunk);
                let mut n = next.get(chunk).copied().unwrap_or(0);
                for batch in rows.chunks(page::PAGE_ROWS) {
                    let t = self.catalog.table(table)?;
                    let Some(k) = page::page_key(t, *chunk, n) else {
                        break;
                    };
                    let c = self.client(place.domain)?;
                    let mut txn = c.begin(place.partition)?;
                    // The page holds the rows as the transaction reads them,
                    // so the commit fails if one changes before it.
                    let (Some((first, _)), Some((last, _))) = (batch.first(), batch.last()) else {
                        break;
                    };
                    let end: Vec<u8> = last.iter().copied().chain([0]).collect();
                    let there = c.txn_scan(&mut txn, first, Some(&end)).await?;
                    let t = self.catalog.table(table)?;
                    let mut fresh: Vec<page::Stored> = Vec::new();
                    for (k, v) in there {
                        if page::chunk_of(t, &k).is_some_and(|(_, p)| !p) {
                            let Stored::Bytes(v) = v else {
                                return Err(KvError::Corrupt.into());
                            };
                            fresh.push((k, v));
                        }
                    }
                    let same = fresh.len() == batch.len()
                        && fresh.iter().zip(batch).all(|((a, _), (b, _))| a == b);
                    let packed = page::pack(t, &fresh);
                    let (true, Some(packed)) = (same, packed) else {
                        break;
                    };
                    let c = self.client(place.domain)?;
                    for (key, _) in &fresh {
                        txn.write(Op::Delete {
                            key: key.clone(),
                            subject: subject.clone(),
                        });
                    }
                    txn.write(Op::Put {
                        key: k,
                        value: packed,
                        subject: subject.clone(),
                    });
                    match Box::pin(c.commit(txn, admin)).await {
                        Ok(_) => n = n.checked_add(1).ok_or(KvError::TooLarge)?,
                        // Someone wrote to the chunk: the next upkeep packs it.
                        Err(KvError::Conflict) => break,
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
        Ok(())
    }

    async fn write(&mut self, table: &Table, changes: &[Change]) -> Result<(), DbError> {
        self.catalog.table(table)?.writable()?;
        let kept = match self.catalog.table(table)?.schema.retention {
            Some(days) => {
                let now = self.client(self.home)?.time().await?;
                Some(period(now, days))
            }
            None => None,
        };
        let t = self.catalog.table(table)?;
        let subject = |row: &Row| sealed_for(t, kept, row);
        // Which subjects wrote in this period, where.
        let mut rostered = BTreeSet::new();
        if let Some(now) = kept {
            for row in changes.iter().flat_map(|c| c.old.iter().chain(&c.new)) {
                if let (Some(who), Some(sealed)) = (whose(t, row), subject(row)) {
                    rostered.insert((t.place(row), t.id, now, who, sealed));
                }
            }
        }
        let mut deletes = Vec::new();
        let mut puts = Vec::new();
        for c in changes {
            let old = c
                .old
                .as_ref()
                .map(|old| (t.place(old), write_row(t, old).0));
            let new = c.new.as_ref().map(|new| (t.place(new), write_row(t, new)));
            let stays = match (&old, &new) {
                (Some((p, k)), Some((q, (l, _)))) => p == q && k == l,
                _ => false,
            };
            if let (Some((place, key)), Some(row), false) = (old, &c.old, stays) {
                let subject = subject(row);
                deletes.push((place, Op::Delete { key, subject }));
            }
            if let (Some((place, (key, value))), Some(row)) = (new, &c.new) {
                let subject = subject(row);
                let op = Op::Put {
                    key: key.clone(),
                    value,
                    subject,
                };
                puts.push((place, key, stays, op));
            }
        }
        // Index entries, which go with their rows.
        for c in changes {
            let entries = |row: &Option<Row>| -> Result<Vec<Entry>, QueryError> {
                let Some(row) = row else {
                    return Ok(Vec::new());
                };
                let ix = t.indexes.iter();
                ix.map(|ix| {
                    let (key, value) = index_entry(&self.catalog, t, ix, row)?;
                    let collides = !value.is_empty();
                    Ok((t.place(row), (key, value), subject(row), collides))
                })
                .collect()
            };
            let (old, new) = (entries(&c.old)?, entries(&c.new)?);
            for (place, (key, value), subject, _) in &old {
                if !new
                    .iter()
                    .any(|(p, (k, v), s, _)| p == place && k == key && v == value && s == subject)
                {
                    let op = Op::Delete {
                        key: key.clone(),
                        subject: subject.clone(),
                    };
                    deletes.push((*place, op));
                }
            }
            for (place, (key, value), subject, collides) in new {
                if !old.iter().any(|(p, (k, v), s, _)| {
                    *p == place && *k == key && *v == value && *s == subject
                }) {
                    let op = Op::Put {
                        key: key.clone(),
                        value,
                        subject,
                    };
                    puts.push((place, key, !collides, op));
                }
            }
        }
        // Rows in a time series' pages leave them before they change.
        let mut paged: BTreeMap<(Place, i64), BTreeSet<Vec<u8>>> = BTreeMap::new();
        if t.chunks.is_some() {
            for old in changes.iter().filter_map(|c| c.old.as_ref()) {
                let place = t.place(old).ok_or(DbError::NoPlace)?;
                let key = write_row(t, old).0;
                if let Some((chunk, false)) = page::chunk_of(t, &key) {
                    paged.entry((place, chunk)).or_default().insert(key);
                }
            }
        }
        let row_prefix = t.id.to_be_bytes();
        for ((place, chunk), keys) in paged {
            Box::pin(self.unpage(table, place, chunk, &keys)).await?;
        }
        for (place, op) in deletes {
            self.enter(place.ok_or(DbError::NoPlace)?)?.1.write(op);
        }
        for (place, key, stays, op) in puts {
            let place = place.ok_or(DbError::NoPlace)?;
            if !stays {
                let there = if key.starts_with(&row_prefix) {
                    self.stored(table, place, &key, None, false).await?
                } else {
                    self.raw(place, &key, None, false).await?
                };
                if !there.is_empty() {
                    return Err(DbError::Duplicate);
                }
            }
            self.enter(place)?.1.write(op);
        }
        for (place, table, now, who, sealed) in rostered {
            let place = place.ok_or(DbError::NoPlace)?;
            let (c, txn) = self.enter(place)?;
            let tag = c.subject_tag(place.partition, &sealed)?;
            txn.write(Op::Put {
                key: roster_entry(table, now, &tag),
                value: who,
                subject: Some(sealed),
            });
        }
        Box::pin(self.write_vectors(table, changes)).await
    }

    /// Changes the graphs of a table's vector indexes as its rows change.
    async fn write_vectors(&mut self, table: &Table, changes: &[Change]) -> Result<(), DbError> {
        let t = self.catalog.table(table)?.clone();
        for v in &t.vectors {
            let mut graphs: BTreeMap<Place, hnsw::Graph> = BTreeMap::new();
            for c in changes {
                let side = |row: &Option<Row>| {
                    let row = row.as_ref()?;
                    Some((t.place(row)?, hnsw::indexed(&t, v, row)?))
                };
                let (old, new) = (side(&c.old), side(&c.new));
                if old == new {
                    continue;
                }
                if let Some((place, (key, _))) = old {
                    let g = graphs
                        .entry(place)
                        .or_insert_with(|| hnsw::Graph::new(v, place, false));
                    let mut g = core::mem::replace(g, hnsw::Graph::new(v, place, false));
                    let done = Box::pin(self.remove_vector(&mut g, &key)).await;
                    graphs.insert(place, g);
                    done?;
                }
                if let Some((place, (key, vector))) = new {
                    let g = graphs
                        .entry(place)
                        .or_insert_with(|| hnsw::Graph::new(v, place, false));
                    let mut g = core::mem::replace(g, hnsw::Graph::new(v, place, false));
                    let done = Box::pin(self.add_vector(&mut g, &key, vector)).await;
                    graphs.insert(place, g);
                    done?;
                }
            }
            for (_, g) in graphs {
                self.store_graph(g)?;
            }
        }
        Ok(())
    }
}
