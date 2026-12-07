//! Extensions (D-34, D-35, D-39; spec doc 05 §4).
//!
//! An extension is a WebAssembly module. It runs in an interpreter that is
//! the same on every platform, with no clock, no randomness and no access to
//! anything but its arguments, unless it was granted more (D-39): then it
//! asks the host, which checks the grant, and runs the call again where it
//! stopped. Each call has its own instance, fuel and memory: nothing an
//! extension computes outlives the call.
//!
//! # The interface
//!
//! An export that takes and gives only `i64` and `f64` is called with
//! numbers: integers as `i64`, floats as `f64`. A null argument gives null
//! without calling it. Any other export takes `(i32 pointer, i32 length)`
//! and gives an `i64` whose high half is a pointer and low half a length:
//! the arguments, then the result, in the IR's binary form (`ir.cddl`): a
//! list of values, and a value. The module exports `memory`, and
//! `kontor_alloc(i32 length) -> i32 pointer` for the arguments.
//!
//! What it may ask, it imports from `kontor`:
//!
//! - `run(i32 pointer, i32 length) -> i32` runs `[statement, [values]]`
//!   as the principal the extension runs for. The host refuses keyspaces
//!   it was not granted.
//! - `fetch(i32 pointer, i32 length) -> i32` sends `[url, body]` to a
//!   host it was granted, and gets the answer's body.
//! - `take(i32 pointer)` copies the last answer to the pointer.
//!
//! `run` and `fetch` give the answer's length, or for a failure `-1 -
//! length` of a message that `take` copies.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use kontor_ir::value::Float;
use kontor_ir::{Capabilities, Ir as _, Node, Statement, Value};
use wasmi::{
    Caller, Config, Engine, Extern, Instance, Linker, Memory, ResumableCall, ResumableCallHostTrap,
    Store, StoreLimits, StoreLimitsBuilder, Val, ValType,
};

#[cfg(test)]
mod tests;

/// What one call may use.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Fuel: about one unit for each instruction it runs.
    pub fuel: u64,
    /// Bytes of memory.
    pub memory: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: 100_000_000,
            memory: 16 << 20,
        }
    }
}

/// Why an extension gave no value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ExtError {
    /// The module is not valid WebAssembly, or imports what it may not.
    Invalid(String),
    /// It has no such export, or one of another type.
    Export(String),
    /// It ran out of fuel.
    Fuel,
    /// It trapped, or broke the interface.
    Failed(String),
    /// It asked for what it was not granted.
    Denied(String),
}

impl fmt::Display for ExtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid extension: {s}"),
            Self::Export(s) => write!(f, "no export {s} of a type that can be called"),
            Self::Fuel => f.write_str("the extension ran out of fuel"),
            Self::Failed(s) => write!(f, "the extension failed: {s}"),
            Self::Denied(s) => write!(f, "the extension may not {s}"),
        }
    }
}

impl core::error::Error for ExtError {}

fn failed(e: impl fmt::Display) -> ExtError {
    ExtError::Failed(e.to_string())
}

/// A module, checked and compiled.
pub struct Module {
    engine: Engine,
    module: wasmi::Module,
    may: Capabilities,
}

/// What an extension asks of its host.
#[derive(Clone, PartialEq, Debug)]
pub enum Request {
    /// To run a statement with these parameters.
    Run(Box<Statement>, Vec<Value>),
    /// To send a body to a URL on a host it was granted.
    Fetch(String, Vec<u8>),
}

/// Where a call is.
pub enum Step {
    /// It gave this value.
    Done(Value),
    /// It waits for an answer.
    Asks(Box<Run>, Request),
}

/// A call that waits for an answer.
pub struct Run {
    store: Store<Host>,
    instance: Instance,
    call: ResumableCallHostTrap,
    /// For an export called with numbers, whether its result is a float.
    float: Option<bool>,
}

struct Host {
    limits: StoreLimits,
    may: Capabilities,
    request: Option<Request>,
    answer: Option<Vec<u8>>,
    denied: Option<String>,
}

/// The host error that stops a call until its request is answered.
#[derive(Debug)]
struct Suspend;

impl fmt::Display for Suspend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("waits for its host")
    }
}

impl wasmi::errors::HostError for Suspend {}

/// The host of an `https` URL, without its port or path: only a URL every
/// parser reads the same way. The scheme must be `https://` itself, so
/// that no parser takes another host from `https:host` or `https:/host`;
/// the authority is a name of letters, digits, dots and hyphens, with an
/// optional port, and nothing else (no user, no percent signs, no
/// backslashes, which some parsers read as slashes).
fn host_of(url: &str) -> Option<&str> {
    let scheme = url.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") || url.contains('\\') {
        return None;
    }
    let rest = url.get(8..)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end)?;
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let name = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    let digits = |p: &str| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
    (!host.is_empty() && host.bytes().all(name) && port.is_none_or(digits)).then_some(host)
}

fn offset(n: i32) -> usize {
    usize::try_from(u32::from_ne_bytes(n.to_ne_bytes())).unwrap_or(usize::MAX)
}

fn memory(caller: &Caller<'_, Host>) -> Result<Memory, wasmi::Error> {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => Ok(m),
        _ => Err(wasmi::Error::new("no memory exported")),
    }
}

/// Reads a request in place, from the guest's memory: a length beyond it is
/// refused before anything is allocated.
fn read_request(caller: &Caller<'_, Host>, ptr: i32, len: i32) -> Result<Node, wasmi::Error> {
    let memory = memory(caller)?;
    let (ptr, len) = (offset(ptr), offset(len));
    let bytes = ptr
        .checked_add(len)
        .and_then(|end| memory.data(caller).get(ptr..end))
        .ok_or_else(|| wasmi::Error::new("a request beyond the module's memory"))?;
    Node::decode(bytes).map_err(|_| wasmi::Error::new("a request that is not CBOR"))
}

fn deny(caller: &mut Caller<'_, Host>, what: String) -> wasmi::Error {
    caller.data_mut().denied = Some(what);
    wasmi::Error::new("denied")
}

fn linker(engine: &Engine) -> Result<Linker<Host>, ExtError> {
    let mut l = Linker::new(engine);
    l.func_wrap(
        "kontor",
        "run",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> Result<i32, wasmi::Error> {
            let n = read_request(&caller, ptr, len)?;
            let Node::List(parts) = n else {
                return Err(wasmi::Error::new("run takes [statement, [values]]"));
            };
            let [s, Node::List(params)] = parts.as_slice() else {
                return Err(wasmi::Error::new("run takes [statement, [values]]"));
            };
            let bad = |_| wasmi::Error::new("run takes [statement, [values]]");
            let s = Statement::read(s).map_err(bad)?;
            let params = params.iter().map(Value::read).collect::<Result<_, _>>();
            let params = params.map_err(bad)?;
            caller.data_mut().request = Some(Request::Run(Box::new(s), params));
            Err(wasmi::Error::host(Suspend))
        },
    )
    .map_err(failed)?;
    l.func_wrap(
        "kontor",
        "fetch",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> Result<i32, wasmi::Error> {
            let n = read_request(&caller, ptr, len)?;
            let Node::List(parts) = n else {
                return Err(wasmi::Error::new("fetch takes [url, body]"));
            };
            let [Node::Text(url), Node::Bytes(body)] = parts.as_slice() else {
                return Err(wasmi::Error::new("fetch takes [url, body]"));
            };
            let host = host_of(url).map(str::to_ascii_lowercase);
            let granted = |h: &String| {
                caller
                    .data()
                    .may
                    .net
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(h))
            };
            if !host.as_ref().is_some_and(granted) {
                return Err(deny(&mut caller, alloc::format!("reach {url}")));
            }
            let request = Request::Fetch(url.clone(), body.clone());
            caller.data_mut().request = Some(request);
            Err(wasmi::Error::host(Suspend))
        },
    )
    .map_err(failed)?;
    l.func_wrap(
        "kontor",
        "take",
        |mut caller: Caller<'_, Host>, ptr: i32| -> Result<(), wasmi::Error> {
            let answer = caller.data_mut().answer.take().unwrap_or_default();
            memory(&caller)?
                .write(&mut caller, offset(ptr), &answer)
                .map_err(|e| wasmi::Error::new(e.to_string()))
        },
    )
    .map_err(failed)?;
    Ok(l)
}

/// What a call is given.
enum Input<'a> {
    /// Arguments of a function.
    Values(&'a [Value]),
    /// Arguments in the IR's binary form.
    Node(&'a Node),
}

/// How an export is called.
enum Abi {
    /// With numbers: whether each argument is a float, and whether the
    /// result is.
    Numbers(Vec<bool>, bool),
    /// With the IR's binary form in memory.
    Bytes,
}

fn abi(params: &[ValType], results: &[ValType]) -> Option<Abi> {
    let float = |t: &ValType| match t {
        ValType::I64 => Some(false),
        ValType::F64 => Some(true),
        _ => None,
    };
    match (params, results) {
        ([ValType::I32, ValType::I32], [ValType::I64]) => Some(Abi::Bytes),
        (_, [r]) => {
            let params = params.iter().map(float).collect::<Option<Vec<_>>>()?;
            Some(Abi::Numbers(params, float(r)?))
        }
        _ => None,
    }
}

impl Module {
    /// Checks and compiles a module that may do what `may` grants.
    ///
    /// # Errors
    ///
    /// [`ExtError::Invalid`] if it is not valid, or imports anything but
    /// what the interface has, or `fetch` without a host to reach.
    pub fn new(bytes: &[u8], may: &Capabilities) -> Result<Self, ExtError> {
        let mut config = Config::default();
        // Translated before any call, so that no call's fuel depends on the
        // calls before it (lazy translation charges the first).
        config
            .consume_fuel(true)
            .set_max_recursion_depth(1024)
            .compilation_mode(wasmi::CompilationMode::Eager);
        let engine = Engine::new(&config);
        let module =
            wasmi::Module::new(&engine, bytes).map_err(|e| ExtError::Invalid(e.to_string()))?;
        for import in module.imports() {
            let allowed = import.module() == "kontor"
                && match import.name() {
                    "run" | "take" => true,
                    "fetch" => !may.net.is_empty(),
                    _ => false,
                };
            if !allowed {
                let name = alloc::format!("imports {}.{}", import.module(), import.name());
                return Err(ExtError::Invalid(name));
            }
        }
        Ok(Self {
            engine,
            module,
            may: may.clone(),
        })
    }

    /// What it may do.
    pub const fn may(&self) -> &Capabilities {
        &self.may
    }

    /// Calls an export that asks nothing of its host: a function in a
    /// query.
    ///
    /// # Errors
    ///
    /// Why it gave no value; [`ExtError::Denied`] if it asks its host.
    pub fn call(&self, export: &str, args: &[Value], limits: Limits) -> Result<Value, ExtError> {
        match self.start(export, args, limits)? {
            Step::Done(v) => Ok(v),
            Step::Asks(..) => Err(ExtError::Denied("ask its host here".into())),
        }
    }

    /// Starts a call.
    ///
    /// # Errors
    ///
    /// Why it gave no value.
    pub fn start(&self, export: &str, args: &[Value], limits: Limits) -> Result<Step, ExtError> {
        self.begin(export, Input::Values(args), limits)
    }

    /// Starts a call of an export that takes the IR's binary form, with
    /// `args` as its arguments: a trigger's.
    ///
    /// # Errors
    ///
    /// Why it gave no value.
    pub fn start_with(&self, export: &str, args: &Node, limits: Limits) -> Result<Step, ExtError> {
        self.begin(export, Input::Node(args), limits)
    }

    fn begin(&self, export: &str, input: Input<'_>, limits: Limits) -> Result<Step, ExtError> {
        let host = Host {
            limits: StoreLimitsBuilder::new()
                .memory_size(limits.memory)
                .instances(1)
                .memories(1)
                .tables(4)
                .table_elements(1 << 16)
                // Past the limit a call fails, rather than see -1: limits
                // may differ between clients, results must not (P-54).
                .trap_on_grow_failure(true)
                .build(),
            may: self.may.clone(),
            request: None,
            answer: None,
            denied: None,
        };
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limits);
        store.set_fuel(limits.fuel).map_err(failed)?;
        let instance = linker(&self.engine)?
            .instantiate_and_start(&mut store, &self.module)
            .map_err(failed)?;
        let missing = || ExtError::Export(export.into());
        let f = instance.get_func(&store, export).ok_or_else(missing)?;
        let ty = f.ty(&store);
        let abi = abi(ty.params(), ty.results()).ok_or_else(missing)?;
        let mut out = [Val::I64(0)];
        let inputs = match (&abi, input) {
            (Abi::Numbers(..), Input::Node(_)) => return Err(missing()),
            (Abi::Numbers(floats, _), Input::Values(args)) => {
                if floats.len() != args.len() {
                    return Err(missing());
                }
                let mut inputs = Vec::new();
                for (v, float) in args.iter().zip(floats) {
                    inputs.push(match (v, float) {
                        (Value::Null, _) => return Ok(Step::Done(Value::Null)),
                        (Value::Int(n), false) => Val::I64(*n),
                        (Value::Float(x), true) => Val::F64(x.get().into()),
                        (Value::Int(n), true) => Val::F64(i64_to_f64(*n).into()),
                        _ => return Err(ExtError::Failed("an argument of another type".into())),
                    });
                }
                inputs
            }
            (Abi::Bytes, input) => {
                let bytes = match input {
                    Input::Values(args) => Node::List(args.iter().map(Value::node).collect()),
                    Input::Node(n) => n.clone(),
                }
                .encode();
                let ptr = Self::give(&mut store, instance, &bytes)?;
                let len = i32::try_from(bytes.len()).map_err(failed)?;
                vec![Val::I32(ptr), Val::I32(len)]
            }
        };
        let call = f.call_resumable(&mut store, &inputs, &mut out);
        let float = match abi {
            Abi::Numbers(_, float) => Some(float),
            Abi::Bytes => None,
        };
        Run::settle(store, instance, call, out, float)
    }

    /// Copies `bytes` into the instance's memory.
    fn give(store: &mut Store<Host>, instance: Instance, bytes: &[u8]) -> Result<i32, ExtError> {
        let alloc = instance
            .get_typed_func::<i32, i32>(&*store, "kontor_alloc")
            .map_err(|_| ExtError::Export("kontor_alloc".into()))?;
        let len = i32::try_from(bytes.len()).map_err(failed)?;
        let ptr = alloc
            .call(&mut *store, len)
            .map_err(|e| trapped(store, &e))?;
        let memory = instance
            .get_memory(&*store, "memory")
            .ok_or_else(|| ExtError::Export("memory".into()))?;
        memory.write(store, offset(ptr), bytes).map_err(failed)?;
        Ok(ptr)
    }
}

fn i64_to_f64(n: i64) -> f64 {
    // Exact for every integer a float can hold, rounded otherwise.
    #[expect(
        clippy::as_conversions,
        reason = "int to float conversion has no lossless form"
    )]
    let x = n as f64;
    x
}

/// Why a call stopped with an error.
fn trapped(store: &Store<Host>, e: &wasmi::Error) -> ExtError {
    if let Some(what) = &store.data().denied {
        return ExtError::Denied(what.clone());
    }
    if matches!(e.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel)) {
        return ExtError::Fuel;
    }
    failed(e)
}

impl Run {
    fn settle(
        mut store: Store<Host>,
        instance: Instance,
        call: Result<ResumableCall, wasmi::Error>,
        out: [Val; 1],
        float: Option<bool>,
    ) -> Result<Step, ExtError> {
        match call {
            Err(e) => Err(trapped(&store, &e)),
            Ok(ResumableCall::OutOfFuel(_)) => Err(ExtError::Fuel),
            Ok(ResumableCall::HostTrap(call)) => {
                if call.host_error().downcast_ref::<Suspend>().is_none() {
                    return Err(trapped(&store, call.host_error()));
                }
                let request = store.data_mut().request.take();
                let request = request.ok_or_else(|| ExtError::Failed("no request".into()))?;
                let run = Self {
                    store,
                    instance,
                    call,
                    float,
                };
                Ok(Step::Asks(Box::new(run), request))
            }
            Ok(ResumableCall::Finished) => Self::result(&mut store, instance, out, float),
        }
    }

    fn result(
        store: &mut Store<Host>,
        instance: Instance,
        out: [Val; 1],
        float: Option<bool>,
    ) -> Result<Step, ExtError> {
        let [out] = out;
        let v = match (float, out) {
            (Some(false), Val::I64(n)) => Value::Int(n),
            (Some(true), Val::F64(x)) => Value::Float(Float::new(x.into())),
            (None, Val::I64(packed)) => {
                let b = packed.to_be_bytes();
                let (hi, lo) = b.split_at(4);
                let ptr = u32::from_be_bytes(hi.try_into().map_err(failed)?);
                let len = u32::from_be_bytes(lo.try_into().map_err(failed)?);
                let memory = instance
                    .get_memory(&*store, "memory")
                    .ok_or_else(|| ExtError::Export("memory".into()))?;
                let len = usize::try_from(len).map_err(failed)?;
                let ptr = usize::try_from(ptr).map_err(failed)?;
                // In place: a length beyond the memory is refused before
                // anything is allocated.
                let bytes = ptr
                    .checked_add(len)
                    .and_then(|end| memory.data(&*store).get(ptr..end))
                    .ok_or_else(|| failed("a result beyond the module's memory"))?;
                let n = Node::decode(bytes).map_err(|_| failed("a result that is not CBOR"))?;
                Value::read(&n).map_err(|_| failed("a result that is not a value"))?
            }
            _ => return Err(failed("a result of another type")),
        };
        Ok(Step::Done(v))
    }

    /// Answers its request: with the answer's bytes, or why there is none.
    ///
    /// # Errors
    ///
    /// Why it gave no value.
    pub fn answer(mut self, reply: Result<Vec<u8>, String>) -> Result<Step, ExtError> {
        let (bytes, ok) = match reply {
            Ok(b) => (b, true),
            Err(why) => (why.into_bytes(), false),
        };
        let len = i32::try_from(bytes.len()).map_err(failed)?;
        let given = if ok {
            len
        } else {
            len.checked_add(1)
                .and_then(i32::checked_neg)
                .ok_or_else(|| failed("too long"))?
        };
        self.store.data_mut().answer = Some(bytes);
        let mut out = [Val::I64(0)];
        let call = self
            .call
            .resume(&mut self.store, &[Val::I32(given)], &mut out);
        Self::settle(self.store, self.instance, call, out, self.float)
    }
}
