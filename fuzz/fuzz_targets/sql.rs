//! SQL that parses means one statement, in each of its forms; and every value
//! that text reads as prints back as text that reads as the same value.
#![no_main]

use kontor_ir::value::{parse, to_text};
use kontor_ir::{Statement, Type};
use libfuzzer_sys::fuzz_target;

const TYPES: &[Type] = &[
    Type::Bool,
    Type::SmallInt,
    Type::Int,
    Type::Decimal(None),
    Type::Decimal(Some((5, 2))),
    Type::Float,
    Type::Text,
    Type::Varchar(3),
    Type::Char(3),
    Type::Bytes,
    Type::Uuid,
    Type::Date,
    Type::Time,
    Type::Timestamp,
    Type::TimestampTz,
    Type::Interval,
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = str::from_utf8(data) else {
        return;
    };
    if let Ok(s) = kontor_sql::parse(text) {
        assert_eq!(Statement::decode(&s.encode()), Ok(s.clone()));
        assert_eq!(Statement::parse(&s.to_string()), Ok(s));
    }
    for ty in TYPES.iter().cloned().chain(TYPES.iter().map(|t| Type::Array(Box::new(t.clone())))) {
        if let Ok(v) = parse(text, &ty) {
            let printed = to_text(&v).unwrap_or_default();
            assert_eq!(parse(&printed, &ty), Ok(v), "{ty}: {text:?} printed as {printed:?}");
        }
    }
});
