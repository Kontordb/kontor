//! Queries have one binary form, and a text form that means the same.
#![no_main]

use kontor_ir::version::Versioned;
use kontor_ir::{Node, Statement};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(n) = Node::decode(data) {
        assert_eq!(n.encode(), data);
        assert_eq!(Node::parse(&n.to_string()), Ok(n));
    }
    if let Ok(s) = Statement::decode(data) {
        assert_eq!(s.encode(), data);
        assert_eq!(Statement::parse(&s.to_string()), Ok(s));
    }
    if let Ok(v) = Versioned::decode(data) {
        assert_eq!(v.encode(), data);
        assert_eq!(Versioned::parse(&v.to_string()), Ok(v));
    }
    if let Ok(text) = str::from_utf8(data)
        && let Ok(n) = Node::parse(text)
    {
        assert_eq!(Node::parse(&n.to_string()), Ok(n));
    }
});
