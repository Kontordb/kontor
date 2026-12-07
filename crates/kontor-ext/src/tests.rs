use alloc::boxed::Box;
use alloc::string::String;
use alloc::{format, vec};

use kontor_ir::{Capabilities, Ir as _, Node, Statement, Table, Value};

use crate::{ExtError, Limits, Module, Request, Step};

fn module(wat: &str, may: &Capabilities) -> Result<Module, ExtError> {
    Module::new(&wat::parse_str(wat).unwrap(), may)
}

fn pure(wat: &str) -> Module {
    module(wat, &Capabilities::default()).unwrap()
}

/// Bytes as a WAT string.
fn quoted(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

const ALLOC: &str = r#"
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 4096))
  (func (export "kontor_alloc") (param i32) (result i32)
    (local $at i32)
    global.get $next
    local.set $at
    global.get $next
    local.get 0
    i32.add
    global.set $next
    local.get $at)
"#;

#[test]
fn numbers_go_in_and_out() {
    let m = pure(
        r#"(module
          (func (export "add") (param i64 i64) (result i64)
            local.get 0 local.get 1 i64.add)
          (func (export "half") (param f64) (result f64)
            local.get 0 f64.const 2 f64.div))"#,
    );
    let l = Limits::default();
    let add = m.call("add", &[Value::Int(2), Value::Int(3)], l);
    assert_eq!(add, Ok(Value::Int(5)));
    // Null in, null out, without a call.
    assert_eq!(
        m.call("add", &[Value::Null, Value::Int(3)], l),
        Ok(Value::Null)
    );
    let half = m.call("half", &[Value::Int(3)], l).unwrap();
    assert_eq!(half, Value::Float(kontor_ir::value::Float::new(1.5)));
    assert!(matches!(
        m.call("add", &[Value::Int(1)], l),
        Err(ExtError::Export(_))
    ));
    assert!(matches!(m.call("none", &[], l), Err(ExtError::Export(_))));
    let text = m.call("add", &[Value::Text("a".into()), Value::Int(1)], l);
    assert!(matches!(text, Err(ExtError::Failed(_))));
}

#[test]
fn values_go_in_and_out_as_cbor() {
    // The arguments are a list of one value, whose head is one byte: the
    // value is what follows it.
    let m = pure(&format!(
        r#"(module {ALLOC}
          (func (export "same") (param i32 i32) (result i64)
            local.get 0 i32.const 1 i32.add i64.extend_i32_u i64.const 32 i64.shl
            local.get 1 i32.const 1 i32.sub i64.extend_i32_u
            i64.or))"#
    ));
    let l = Limits::default();
    for v in [
        Value::Text("grüße".into()),
        Value::Bytes(vec![1, 2, 3]),
        Value::Bool(true),
        Value::Int(-7),
    ] {
        assert_eq!(m.call("same", core::slice::from_ref(&v), l), Ok(v));
    }
    // A result that is not a value fails.
    let two = m.call("same", &[Value::Int(1), Value::Int(2)], l);
    assert!(matches!(two, Err(ExtError::Failed(_))), "{two:?}");
}

#[test]
fn fuel_runs_out() {
    let m = pure(
        r#"(module (func (export "spin") (param i64) (result i64)
          (loop $l br $l) i64.const 0))"#,
    );
    let l = Limits {
        fuel: 1_000_000,
        ..Limits::default()
    };
    assert_eq!(m.call("spin", &[Value::Int(0)], l), Err(ExtError::Fuel));
}

#[test]
fn memory_is_limited() {
    let wat = r#"(module (memory 300)
        (func (export "grow") (param i64) (result i64)
          i32.const 1000 memory.grow i64.extend_i32_s))"#;
    let m = pure(wat);
    // 300 pages are more than 16 MiB.
    let small = m.call("grow", &[Value::Int(0)], Limits::default());
    assert!(matches!(small, Err(ExtError::Failed(_))), "{small:?}");
    let big = Limits {
        memory: 32 << 20,
        ..Limits::default()
    };
    // Growing past the limit fails the call, rather than give -1, which a
    // module could compute with: every client must compute the same, and
    // their limits may differ.
    let r = m.call("grow", &[Value::Int(0)], big);
    assert!(matches!(r, Err(ExtError::Failed(_))), "{r:?}");
}

/// The least fuel a call of `export` needs on the module `m` gives.
fn least_fuel<'a>(m: impl Fn() -> &'a Module, export: &str) -> u64 {
    let (mut lo, mut hi) = (1u64, 1u64 << 20);
    while lo < hi {
        let mid = lo.midpoint(hi);
        let limits = Limits {
            fuel: mid,
            ..Limits::default()
        };
        if m().call(export, &[Value::Int(3)], limits).is_ok() {
            hi = mid;
        } else {
            lo = mid.saturating_add(1);
        }
    }
    lo
}

/// A call needs the same fuel whether or not it is the module's first:
/// whether it fails cannot depend on what ran before on this client.
#[test]
fn fuel_does_not_depend_on_earlier_calls() {
    let wat = r#"(module
        (func (export "f") (param i64) (result i64)
          local.get 0 i64.const 2 i64.mul i64.const 1 i64.add)
        (func (export "g") (param i64) (result i64)
          local.get 0 i64.const 3 i64.mul))"#;
    // Each try on a module nothing ran on yet.
    let fresh: alloc::vec::Vec<Module> = (0..40).map(|_| pure(wat)).collect();
    let mut tries = fresh.iter();
    let tries = core::cell::RefCell::new(&mut tries);
    let first = least_fuel(|| tries.borrow_mut().next().unwrap(), "f");
    let warm = pure(wat);
    warm.call("g", &[Value::Int(1)], Limits::default()).unwrap();
    warm.call("f", &[Value::Int(1)], Limits::default()).unwrap();
    assert_eq!(least_fuel(|| &warm, "f"), first);
}

#[test]
fn imports_are_only_the_interface() {
    let wasi = r#"(module (import "wasi_snapshot_preview1" "fd_write"
        (func (param i32 i32 i32 i32) (result i32))))"#;
    let e = module(wasi, &Capabilities::default()).err();
    assert!(matches!(e, Some(ExtError::Invalid(_))));
    let fetch = r#"(module (import "kontor" "fetch" (func (param i32 i32) (result i32))))"#;
    let e = module(fetch, &Capabilities::default()).err();
    assert!(matches!(e, Some(ExtError::Invalid(_))));
    let net = Capabilities {
        net: vec!["api.example.com".into()],
        ..Capabilities::default()
    };
    assert!(module(fetch, &net).is_ok());
    let invalid = Module::new(b"\0asm\x01\0\0\0\x05", &net).err();
    assert!(matches!(invalid, Some(ExtError::Invalid(_))));
}

/// A module that sends the request at 0 to `kontor.<import>`, copies the
/// answer to 8192 and gives it as its value.
fn asking(import: &str, request: &[u8]) -> String {
    format!(
        r#"(module
          (import "kontor" "{import}" (func $ask (param i32 i32) (result i32)))
          (import "kontor" "take" (func $take (param i32)))
          {ALLOC}
          (data (i32.const 0) "{}")
          (func (export "go") (param i32 i32) (result i64)
            (local $n i32)
            i32.const 0 i32.const {} call $ask
            local.tee $n
            i32.const 0 i32.lt_s
            if unreachable end
            i32.const 8192 call $take
            i64.const 8192 i64.const 32 i64.shl
            local.get $n i64.extend_i32_u
            i64.or))"#,
        quoted(request),
        request.len()
    )
}

#[test]
fn a_call_waits_for_its_host() {
    let s = Statement::DropTable(Table {
        keyspace: "app".into(),
        name: "notes".into(),
    });
    let request = Node::List(vec![s.node(), Node::List(vec![Value::Int(4).node()])]);
    let m = pure(&asking("run", &request.encode()));
    let l = Limits::default();
    let Ok(Step::Asks(run, asked)) = m.start("go", &[], l) else {
        panic!("no request");
    };
    assert_eq!(asked, Request::Run(Box::new(s), vec![Value::Int(4)]));
    let answer = Value::Text("done".into()).node().encode();
    let Ok(Step::Done(v)) = run.answer(Ok(answer)) else {
        panic!("not done");
    };
    assert_eq!(v, Value::Text("done".into()));
    // A refusal reaches the extension, which traps here.
    let Ok(Step::Asks(run, _)) = m.start("go", &[], l) else {
        panic!("no request");
    };
    assert!(matches!(
        run.answer(Err("no".into())),
        Err(ExtError::Failed(_))
    ));
    // A function in a query cannot ask.
    assert!(matches!(m.call("go", &[], l), Err(ExtError::Denied(_))));
}

#[test]
fn only_granted_hosts_are_reached() {
    let may = Capabilities {
        net: vec!["api.example.com".into()],
        ..Capabilities::default()
    };
    let ask = |url: &str| {
        let r = Node::List(vec![Node::Text(url.into()), Node::Bytes(b"q".to_vec())]);
        let m = module(&asking("fetch", &r.encode()), &may).unwrap();
        m.start("go", &[], Limits::default())
    };
    for url in [
        "https://api.example.com/v1",
        "https://API.example.com:8443/v1?x",
    ] {
        let Ok(Step::Asks(_, Request::Fetch(u, body))) = ask(url) else {
            panic!("{url} refused");
        };
        assert_eq!((u.as_str(), body), (url, b"q".to_vec()));
    }
    for url in [
        "https://example.com/",
        "https://api.example.com.evil.org/",
        "https://api.example.com@evil.org/",
        "api.example.com",
        // Read by WHATWG parsers, as browsers and most libraries are, as
        // URLs of evil.org.
        "https:evil.org/x://api.example.com",
        "https:/evil.org/x://api.example.com",
        "https:\\evil.org\\x://api.example.com",
        "https://evil.org\\@api.example.com/",
        "https://api.example.com%2eevil.org/",
        // Not https.
        "http://api.example.com/v1",
        "ftp://api.example.com/v1",
        "https://api.example.com:/v1",
        "https://api.example.com:80:80/v1",
    ] {
        assert!(
            matches!(ask(url), Err(ExtError::Denied(_))),
            "{url} reached"
        );
    }
}

#[test]
fn bad_requests_fail() {
    let m = pure(&asking("run", b"\x01"));
    assert!(matches!(
        m.start("go", &[], Limits::default()),
        Err(ExtError::Failed(_))
    ));
}

/// A length a module gives, for its result or a request, is checked
/// against its memory before anything is allocated: four gibibytes are
/// refused, not allocated (which on 32-bit hosts would abort).
#[test]
fn lengths_beyond_memory_are_refused() {
    let result = format!(
        r#"(module {ALLOC}
        (func (export "f") (param i32 i32) (result i64) i64.const 0xffffffff))"#
    );
    let r = pure(&result).start("f", &[Value::Text("x".into())], Limits::default());
    assert!(matches!(r, Err(ExtError::Failed(_))), "{:?}", r.err());
    let may = Capabilities {
        net: vec!["api.example.com".into()],
        ..Capabilities::default()
    };
    for import in ["run", "fetch"] {
        let request = format!(
            r#"(module
              (import "kontor" "{import}" (func $ask (param i32 i32) (result i32)))
              {ALLOC}
              (func (export "go") (param i32 i32) (result i64)
                i32.const 16 i32.const -1 call $ask i64.extend_i32_s))"#
        );
        let r = module(&request, &may)
            .unwrap()
            .start("go", &[], Limits::default());
        assert!(
            matches!(r, Err(ExtError::Failed(_))),
            "{import}: {:?}",
            r.err()
        );
    }
}
