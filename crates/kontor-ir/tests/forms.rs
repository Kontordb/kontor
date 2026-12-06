//! Every statement has one binary form, and a text form that means the same
//! (D-84, D-87).

use kontor_ir::{IrError, Node, Statement};

const STATEMENTS: &[&str] = &[
    "(select (scan billing.orders orders) (filter (> amount 100)) (project (id id) (n (+ amount -1))))",
    "(select (values (a |b c|) (1 \"x\\\"y\\\\\") (null #00ff)) (distinct) (limit null 2))",
    "(select (scan a.b b) (join left (select (scan a.c c)) (= b.id c.id)) (group ((r region)) (n count) (s sum (param 1))) (sort (n desc) (r asc)) (limit 5 0))",
    "(select (from (select (scan a.b b)) t) (filter (and (exists (select (scan a.c c))) (within id (select (scan a.c c))))) (union (select (values ()))))",
    "(insert a.b (id name) (select (values (|1| |2|) (1 \"n\"))))",
    "(update a.b ((name (concat name \"!\"))) (= id 1))",
    "(delete a.b true)",
    "(create-keyspace a)",
    "(create-table a.b ((id uuid) (name text nullable)) (key id) (check (<> name \"\")) (sealed name) (subject id))",
    "(create-table a.b ((id int)) (key id) (check) (sealed) (subject))",
    "(drop-table a.b)",
    "(create-partition a.b (\"eu\"))",
    "(create-partition a.b (1) #000102030405060708090a0b0c0d0e0f)",
    "(create-policy own a.b select (= owner (current-principal)) advisory)",
];

#[test]
fn both_forms_keep_everything() {
    for text in STATEMENTS {
        let s = Statement::parse(text).unwrap();
        assert_eq!(&s.to_string(), text);
        let bytes = s.encode();
        assert_eq!(Statement::decode(&bytes).unwrap(), s);
        for n in 0..bytes.len() {
            assert!(Statement::decode(bytes.get(..n).unwrap()).is_err());
        }
    }
    for s in [
        "(select (scan t t))",
        "(drop-table a.b.c)",
        "(select (limit -1 0))",
    ] {
        assert_eq!(Statement::parse(s), Err(IrError::Shape));
    }
}

#[test]
fn numbers_are_encoded_as_in_rfc_8949() {
    for (n, hex) in [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (1000, "1903e8"),
        (1_000_000, "1a000f4240"),
        (i64::MAX, "1b7fffffffffffffff"),
        (-1, "20"),
        (-1000, "3903e7"),
        (i64::MIN, "3b7fffffffffffffff"),
    ] {
        let want = Node::parse(&format!("#{hex}")).unwrap();
        assert_eq!(Node::Bytes(Node::Int(n).encode()), want);
        assert_eq!(Node::decode(&Node::Int(n).encode()), Ok(Node::Int(n)));
        assert_eq!(Node::parse(&n.to_string()), Ok(Node::Int(n)));
    }
}

#[test]
fn other_forms_are_refused() {
    for bytes in [
        &[0x18, 0x17][..],                  // 23 in two bytes
        &[0x19, 0, 0xff],                   // 255 in three
        &[0x78, 1, b'a'],                   // a long length
        &[0x9f, 0xff],                      // a list without its length
        &[0xa0],                            // a map
        &[0xf7],                            // undefined
        &[0xf8, 0x14],                      // false in two bytes
        &[0xc1, 0x61, b'a'],                // another tag
        &[0xd8, 0x27, 0],                   // a name that is a number
        &[0x61, 0xff],                      // not UTF-8
        &[0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0], // too small
        &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[0, 0],
        &[0x81; 1000],
    ] {
        assert_eq!(Node::decode(bytes), Err(IrError::Binary));
    }
    for text in [
        "(",
        ")",
        "1 2",
        "#0",
        "\"a",
        "99999999999999999999",
        "1a",
        "",
    ] {
        assert_eq!(Node::parse(text), Err(IrError::Text), "{text}");
    }
    assert!(Node::parse(&"(".repeat(100_000)).is_err());
}

#[test]
fn statements_carry_their_version() {
    use kontor_ir::version::{READS, VERSION, Versioned, agree};
    let s = Statement::parse("(select (scan billing.orders o) (filter (> amount 100)))").unwrap();
    let v = Versioned::new(s.clone());
    let text = v.to_string();
    assert_eq!(
        text,
        "(kontor-ir 1 (select (scan billing.orders o) (filter (> amount 100))))"
    );
    assert_eq!(Versioned::parse(&text), Ok(v.clone()));
    assert_eq!(Versioned::decode(&v.encode()), Ok(v.clone()));
    // Not the envelope, a version from the future, one too old, or one in a
    // form that is not the only one.
    assert_eq!(Versioned::decode(&s.encode()), Err(IrError::Shape));
    let newer = text.replace("kontor-ir 1", "kontor-ir 2");
    assert_eq!(Versioned::parse(&newer), Err(IrError::Newer));
    let older = text.replace("kontor-ir 1", "kontor-ir 0");
    assert_eq!(Versioned::parse(&older), Err(IrError::Older));
    let mut long = v.encode();
    // The version as a one-byte argument (0x18 0x01) instead of 0x01.
    let at = long.iter().position(|b| *b == 0x01).unwrap();
    long.splice(at..=at, [0x18, 0x01]);
    assert_eq!(Versioned::decode(&long), Err(IrError::Binary));

    // Agreeing with peers.
    assert_eq!(READS, 1..=VERSION);
    assert_eq!(agree(&(1..=1)), Some(1));
    assert_eq!(agree(&(1..=7)), Some(VERSION));
    assert_eq!(agree(&(0..=0)), None);
    assert_eq!(agree(&(5..=9)), None);
    assert_eq!(Versioned::for_peer(s.clone(), &(1..=4)), Ok(v));
    assert_eq!(Versioned::for_peer(s, &(0..=0)), Err(IrError::Unsupported));
}
