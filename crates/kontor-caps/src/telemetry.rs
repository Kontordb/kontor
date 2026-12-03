//! Structured telemetry (spec doc 11 §2.6, D-73).

/// A field value. Only plain data: secret types cannot be formatted or
/// converted into one, so they cannot be logged by accident (spec doc 08
/// §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// An unsigned integer.
    U64(u64),
    /// A signed integer.
    I64(i64),
    /// A flag.
    Bool(bool),
    /// Text.
    Str(&'a str),
}

/// A named field of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
    /// Field name.
    pub name: &'static str,
    /// Field value.
    pub value: Value<'a>,
}

/// A structured event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    /// Event name, such as `"page.scrub.mismatch"`.
    pub name: &'static str,
    /// Typed fields.
    pub fields: &'a [Field<'a>],
}

/// Receives events. There is no global logger (D-73).
///
/// ```
/// use kontor_caps::{Event, Field, Telemetry, Value};
///
/// fn report_bitrot<T: Telemetry>(telemetry: &T, segment: u64) {
///     telemetry.emit(&Event {
///         name: "page.scrub.mismatch",
///         fields: &[Field { name: "segment", value: Value::U64(segment) }],
///     });
/// }
/// ```
pub trait Telemetry {
    /// Records `event`.
    fn emit(&self, event: &Event<'_>);
}

/// Telemetry that drops every event.
#[derive(Debug)]
pub struct Discard;

impl Telemetry for Discard {
    fn emit(&self, _event: &Event<'_>) {}
}
