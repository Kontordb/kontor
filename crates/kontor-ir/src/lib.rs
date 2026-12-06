//! Queries as Kontor's front-ends produce them and its clients run them (spec
//! doc 05 §2, D-60): IR version 1.
//!
//! A query is a tree, written in lists headed by a name. `ir.cddl` in this
//! crate describes them. Each tree has one binary form, deterministic CBOR
//! (D-84), and a text form that converts to it losslessly (D-87). Statements
//! travel with their version ([`version::Versioned`], D-85); [`build`]
//! makes them in Rust.
//!
//! ```text
//! (select
//!   (scan billing.orders orders)
//!   (filter (> amount 100))
//!   (project (id id) (amount amount)))
//! ```

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub mod build;
pub mod json;
pub mod path;
mod tree;
pub mod value;
pub mod version;
pub use json::Json;
pub use tree::Node;
pub use value::{Decimal, Float, Interval, Vector};

/// Why something is not a query.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IrError {
    /// The binary form is malformed, or not the only one for its tree.
    Binary,
    /// The text form is malformed.
    Text,
    /// The tree does not describe a query.
    Shape,
    /// It is in a version newer than this build reads.
    Newer,
    /// It is in a version older than this build still reads.
    Older,
    /// The peer's version cannot express it, or there is no version both
    /// read.
    Unsupported,
}

impl fmt::Display for IrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for IrError {}

/// A value.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Value {
    /// None, or unknown.
    Null,
    /// A truth value.
    Bool(bool),
    /// A number.
    Int(i64),
    /// Text.
    Text(String),
    /// Bytes, or a UUID.
    Bytes(Vec<u8>),
    /// An exact decimal number.
    Decimal(Decimal),
    /// A 64-bit floating-point number.
    Float(Float),
    /// A date: days since 1970-01-01.
    Date(i32),
    /// A time of day: microseconds since midnight.
    Time(i64),
    /// A date and time without a time zone: microseconds since 1970-01-01.
    Timestamp(i64),
    /// An instant: microseconds since 1970-01-01 00:00 UTC.
    TimestampTz(i64),
    /// A length of time.
    Interval(Interval),
    /// Values of one type, in order.
    Array(Vec<Self>),
    /// A JSON value.
    Json(Json),
    /// A vector of 32-bit floats.
    Vector(value::Vector),
}

/// Defines an enum whose variants have names in queries.
macro_rules! named {
    ($(#[$doc:meta])* $t:ident { $($(#[$d:meta])* $v:ident = $s:literal,)* }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $t { $($(#[$d])* $v,)* }

        impl $t {
            /// Every one.
            pub const ALL: &[Self] = &[$(Self::$v),*];

            /// Its name in queries.
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $s),* }
            }

            fn named(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|x| x.name() == s)
            }
        }
    };
}

/// A column's type.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Type {
    /// True or false.
    Bool,
    /// A number from -32768 to 32767.
    SmallInt,
    /// A 64-bit signed number.
    Int,
    /// An exact decimal, with its precision and scale if they are limited.
    Decimal(Option<(u8, u8)>),
    /// A 64-bit floating-point number.
    Float,
    /// Text.
    Text,
    /// Text of at most so many characters.
    Varchar(u32),
    /// Text of so many characters, padded with spaces.
    Char(u32),
    /// Bytes.
    Bytes,
    /// A UUID: 16 bytes.
    Uuid,
    /// A date.
    Date,
    /// A time of day.
    Time,
    /// A date and time without a time zone.
    Timestamp,
    /// An instant, shown in UTC.
    TimestampTz,
    /// A length of time.
    Interval,
    /// Arrays of values of a type.
    Array(Box<Self>),
    /// JSON values.
    Json,
    /// Vectors of 32-bit floats, of so many dimensions if it says.
    Vector(Option<u32>),
}

/// Names of the types without parameters.
const TYPES: &[(&str, Type)] = &[
    ("bool", Type::Bool),
    ("smallint", Type::SmallInt),
    ("int", Type::Int),
    ("decimal", Type::Decimal(None)),
    ("float", Type::Float),
    ("text", Type::Text),
    ("bytes", Type::Bytes),
    ("uuid", Type::Uuid),
    ("date", Type::Date),
    ("time", Type::Time),
    ("timestamp", Type::Timestamp),
    ("timestamptz", Type::TimestampTz),
    ("interval", Type::Interval),
    ("json", Type::Json),
    ("vector", Type::Vector(None)),
];

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decimal(Some((p, s))) => write!(f, "decimal({p}, {s})"),
            Self::Varchar(n) => write!(f, "varchar({n})"),
            Self::Char(n) => write!(f, "char({n})"),
            Self::Array(t) => write!(f, "{t}[]"),
            Self::Vector(Some(n)) => write!(f, "vector({n})"),
            t => {
                let name = TYPES.iter().find(|(_, x)| x == t).map_or("?", |(n, _)| n);
                f.write_str(name)
            }
        }
    }
}

named! {
    /// A function or an operator.
    Op {
        /// Equal.
        Eq = "=",
        /// Not equal.
        Ne = "<>",
        /// Less.
        Lt = "<",
        /// Less or equal.
        Le = "<=",
        /// Greater.
        Gt = ">",
        /// Greater or equal.
        Ge = ">=",
        /// Sum of two numbers.
        Add = "+",
        /// Difference, or a number negated.
        Sub = "-",
        /// Product.
        Mul = "*",
        /// Quotient, towards zero.
        Div = "/",
        /// Remainder, with the sign of the first number.
        Rem = "%",
        /// Both, or all.
        And = "and",
        /// Either, or any.
        Or = "or",
        /// The opposite.
        Not = "not",
        /// Whether a value is null.
        IsNull = "is-null",
        /// Whether a value is one of the others.
        In = "in",
        /// Joined text.
        Concat = "concat",
        /// Whether text matches a pattern with `%` and `_`, and an optional
        /// character that makes the next one plain.
        Like = "like",
        /// The same, ignoring case.
        ILike = "ilike",
        /// Whether two values differ, where null is a value.
        Distinct = "is-distinct",
        /// Lower case, for ASCII.
        Lower = "lower",
        /// Upper case, for ASCII.
        Upper = "upper",
        /// Characters in text, or bytes.
        Length = "length",
        /// A number without its sign.
        Abs = "abs",
        /// The first value that is not null.
        Coalesce = "coalesce",
        /// Pairs of a condition and a result, then the result otherwise.
        Case = "case",
        /// Who runs the query, as bytes.
        Principal = "current-principal",
        /// A number, unchanged.
        Plus = "plus",
        /// An array of the values.
        MakeArray = "make-array",
        /// An array's element, counted from 1, or null outside it.
        Element = "element",
        /// Characters from a place, counted from 1, and how many: all without the third argument.
        Substring = "substring",
        /// Where the second text first occurs in the first, from 1, or 0.
        Position = "position",
        /// Text without the characters of the second argument (a space by default) at either end.
        Btrim = "btrim",
        /// The same, at the start.
        Ltrim = "ltrim",
        /// The same, at the end.
        Rtrim = "rtrim",
        /// Text with every occurrence of the second replaced by the third.
        Replace = "replace",
        /// The first n characters, or all but the last -n.
        Left = "left",
        /// The last n characters, or all but the first -n.
        Right = "right",
        /// Text made n characters long: cut, or filled at the start with the third (a space by default).
        Lpad = "lpad",
        /// The same, filled at the end.
        Rpad = "rpad",
        /// Text repeated n times.
        Repeat = "repeat",
        /// Text backwards.
        Reverse = "reverse",
        /// The texts of the values that are not null, joined.
        ConcatArgs = "concat-args",
        /// The same, with the first value between them.
        ConcatWs = "concat-ws",
        /// The nth field of text split at the second, from 1; from the end when negative.
        SplitPart = "split-part",
        /// Whether text starts with the second.
        StartsWith = "starts-with",
        /// Bytes in text's UTF-8 form, or in bytes.
        OctetLength = "octet-length",
        /// The character with this code.
        Chr = "chr",
        /// The code of the first character, or 0.
        Ascii = "ascii",
        /// Text with the first letter of each word in upper case and the rest in lower case, for ASCII.
        Initcap = "initcap",
        /// A number rounded, to a number of places after the point: halves away from zero, or to even for floats.
        Round = "round",
        /// A number cut towards zero, to a number of places.
        Trunc = "trunc",
        /// The least whole number not less.
        Ceil = "ceil",
        /// The greatest whole number not greater.
        Floor = "floor",
        /// -1, 0 or 1.
        Sign = "sign",
        /// The whole quotient, towards zero.
        IntDiv = "div",
        /// A number to a power, as a float.
        Power = "power",
        /// The square root, as a float.
        Sqrt = "sqrt",
        /// The cube root, as a float.
        Cbrt = "cbrt",
        /// e to a power, as a float.
        Exp = "exp",
        /// The natural logarithm, as a float.
        Ln = "ln",
        /// The logarithm to base 10, or to the first argument's base, as a float.
        Log = "log",
        /// π.
        Pi = "pi",
        /// Radians in degrees.
        Degrees = "degrees",
        /// Degrees in radians.
        Radians = "radians",
        /// The sine.
        Sin = "sin",
        /// The cosine.
        Cos = "cos",
        /// The tangent.
        Tan = "tan",
        /// The arcsine.
        Asin = "asin",
        /// The arccosine.
        Acos = "acos",
        /// The arctangent.
        Atan = "atan",
        /// The arctangent of y / x, in the right quadrant.
        Atan2 = "atan2",
        /// Null if the two are equal, or else the first.
        NullIf = "nullif",
        /// The greatest of the values that are not null.
        Greatest = "greatest",
        /// The least of the values that are not null.
        Least = "least",
        /// A field, named by the first argument, of a date, time or interval, as a decimal.
        Extract = "extract",
        /// The same, as a float.
        DatePart = "date-part",
        /// A time cut down to the start of a field named by the first argument.
        DateTrunc = "date-trunc",
        /// The start of the bin of a stride (an interval without months) that
        /// a time is in, of the bins from an origin (PostgreSQL's `date_bin`).
        DateBin = "date-bin",
        /// The start of the bucket of a width that a time or an integer is
        /// in, of the buckets from an origin or offset: TimescaleDB's
        /// `time_bucket`, whose origin is 2000-01-03, a Monday, or for
        /// widths in months 2000-01-01.
        TimeBucket = "time-bucket",
        /// The Euclidean distance between two vectors (pgvector's `<->`).
        L2Distance = "l2-distance",
        /// One minus the cosine of the angle between two vectors (`<=>`).
        CosineDistance = "cosine-distance",
        /// The inner product of two vectors, negated (`<#>`).
        NegativeInnerProduct = "negative-inner-product",
        /// The inner product of two vectors.
        InnerProduct = "inner-product",
        /// The taxicab distance between two vectors (`<+>`).
        L1Distance = "l1-distance",
        /// How many dimensions a vector has.
        VectorDims = "vector-dims",
        /// A vector's Euclidean length.
        VectorNorm = "vector-norm",
        /// A vector scaled to length 1, or a vector of zeros as it is.
        L2Normalize = "l2-normalize",
        /// The date of a year, month and day.
        MakeDate = "make-date",
        /// The time of an hour, minute and second.
        MakeTime = "make-time",
        /// The timestamp of a year, month, day, hour, minute and second.
        MakeTimestamp = "make-timestamp",
        /// The number of elements in a dimension, which must be 1, or null when empty.
        ArrayLength = "array-length",
        /// The number of elements.
        Cardinality = "cardinality",
        /// An array with a value added at the end.
        ArrayAppend = "array-append",
        /// An array with a value added at the start: the value comes first.
        ArrayPrepend = "array-prepend",
        /// Two arrays joined.
        ArrayCat = "array-cat",
        /// Where a value first is in an array, from 1, or null.
        ArrayPosition = "array-position",
        /// An array without the elements equal to a value.
        ArrayRemove = "array-remove",
        /// The elements' texts with the second argument between them; nulls are left out, or shown as the third.
        ArrayToString = "array-to-string",
        /// Bytes as text, in `hex` or `base64`.
        Encode = "encode",
        /// Text in `hex` or `base64` as bytes.
        Decode = "decode",
        /// Whether a value is JSON of a kind (`value`, `scalar`, `array` or
        /// `object`), with each key once in its objects if the third
        /// argument is true.
        IsJson = "is-json",
        /// JSON text as JSON; with the second argument true, each key once.
        JsonParse = "json-parse",
        /// A value as a JSON scalar.
        JsonScalar = "json-scalar",
        /// JSON as text.
        JsonSerialize = "json-serialize",
        /// An object of keys and values, after two truth values: whether
        /// members whose value is null are left out, and whether keys must
        /// differ.
        JsonObject = "json-object",
        /// An array of the values, after whether nulls are left out.
        JsonArray = "json-array",
        /// An object's member or an array's item (PostgreSQL's `->`).
        JsonField = "json-field",
        /// The same as text (PostgreSQL's `->>`).
        JsonFieldText = "json-field-text",
    }
}

impl Op {
    /// How many arguments it takes, least and most.
    pub const fn arity(self) -> (usize, usize) {
        const ANY: usize = usize::MAX;
        match self {
            Self::Principal | Self::Pi => (0, 0),
            Self::Not
            | Self::IsNull
            | Self::Lower
            | Self::Upper
            | Self::Length
            | Self::Abs
            | Self::Plus
            | Self::Reverse
            | Self::OctetLength
            | Self::Chr
            | Self::Ascii
            | Self::Initcap
            | Self::Ceil
            | Self::Floor
            | Self::Sign
            | Self::Sqrt
            | Self::Cbrt
            | Self::Exp
            | Self::Ln
            | Self::Degrees
            | Self::Radians
            | Self::Sin
            | Self::Cos
            | Self::Tan
            | Self::Asin
            | Self::Acos
            | Self::Atan
            | Self::Cardinality => (1, 1),
            Self::Sub | Self::Round | Self::Trunc | Self::Log => (1, 2),
            Self::Btrim | Self::Ltrim | Self::Rtrim => (1, 2),
            Self::Like | Self::ILike | Self::Substring | Self::Lpad | Self::Rpad => (2, 3),
            Self::ArrayToString => (2, 3),
            Self::Replace | Self::SplitPart | Self::MakeDate | Self::MakeTime => (3, 3),
            Self::L2Distance
            | Self::CosineDistance
            | Self::NegativeInnerProduct
            | Self::InnerProduct
            | Self::L1Distance => (2, 2),
            Self::VectorDims | Self::VectorNorm | Self::L2Normalize => (1, 1),
            Self::DateBin => (3, 3),
            Self::TimeBucket => (2, 3),
            Self::MakeTimestamp => (6, 6),
            Self::IsJson => (3, 3),
            Self::JsonParse | Self::JsonField | Self::JsonFieldText => (2, 2),
            Self::JsonScalar | Self::JsonSerialize => (1, 1),
            Self::JsonObject => (2, ANY),
            Self::JsonArray => (1, ANY),
            Self::And | Self::Or | Self::MakeArray => (0, ANY),
            Self::Coalesce | Self::Greatest | Self::Least => (1, ANY),
            Self::In | Self::Case => (1, ANY),
            Self::ConcatArgs => (1, ANY),
            Self::ConcatWs => (2, ANY),
            _ => (2, 2),
        }
    }
}

named! {
    /// What a group of rows has in common, or what a window of rows gives
    /// each of them.
    Fold {
        /// Rows, or values that are not null.
        Count = "count",
        /// The sum.
        Sum = "sum",
        /// The least.
        Min = "min",
        /// The greatest.
        Max = "max",
        /// The mean.
        Avg = "avg",
        /// Whether all are true.
        BoolAnd = "bool-and",
        /// Whether any is true.
        BoolOr = "bool-or",
        /// The texts, with the second argument between them.
        StringAgg = "string-agg",
        /// The values, nulls too, as an array.
        ArrayAgg = "array-agg",
        /// The values as a JSON array; nulls are left out if the second
        /// argument is true.
        JsonArrayAgg = "json-array-agg",
        /// Keys and values as a JSON object; members whose value is null
        /// are left out if the third argument is true, and keys must differ
        /// if the fourth is.
        JsonObjectAgg = "json-object-agg",
        /// The variance of a sample.
        VarSamp = "var-samp",
        /// The variance of a population.
        VarPop = "var-pop",
        /// The standard deviation of a sample.
        StddevSamp = "stddev-samp",
        /// The standard deviation of a population.
        StddevPop = "stddev-pop",
        /// The row's place in its partition, from 1.
        RowNumber = "row-number",
        /// The place of the first row equal to it in order, with gaps.
        Rank = "rank",
        /// The same, without gaps.
        DenseRank = "dense-rank",
        /// (rank - 1) / (rows - 1), or 0 for one row.
        PercentRank = "percent-rank",
        /// The share of rows before it or equal to it in order.
        CumeDist = "cume-dist",
        /// Which of n buckets of nearly equal size the row is in, from 1.
        Ntile = "ntile",
        /// A value of the row so many before, or a default.
        Lag = "lag",
        /// A value of the row so many after, or a default.
        Lead = "lead",
        /// The value for the first row of the frame.
        FirstValue = "first-value",
        /// The value for the last row of the frame.
        LastValue = "last-value",
        /// The value for the nth row of the frame, from 1.
        NthValue = "nth-value",
        /// In a row that gap filling added (the second argument is true),
        /// the first argument's value in the row before that it did not;
        /// in others, the value (TimescaleDB's `locf`).
        Locf = "locf",
        /// In a row that gap filling added, the first argument's value on
        /// the line between those of the rows around it that it did not, by
        /// the third argument, their bucket; in others, the value
        /// (TimescaleDB's `interpolate`).
        Interpolate = "interpolate",
    }
}

impl Fold {
    /// Whether it works only over a window, not in a group.
    pub const fn window_only(self) -> bool {
        matches!(
            self,
            Self::RowNumber
                | Self::Rank
                | Self::DenseRank
                | Self::PercentRank
                | Self::CumeDist
                | Self::Ntile
                | Self::Lag
                | Self::Lead
                | Self::FirstValue
                | Self::LastValue
                | Self::NthValue
                | Self::Locf
                | Self::Interpolate
        )
    }

    /// How many arguments it takes, least and most. `count` takes none for
    /// `count(*)`.
    pub const fn arity(self) -> (usize, usize) {
        match self {
            Self::Count => (0, 1),
            Self::StringAgg | Self::NthValue | Self::JsonArrayAgg => (2, 2),
            Self::JsonObjectAgg => (4, 4),
            Self::RowNumber | Self::Rank | Self::DenseRank | Self::PercentRank | Self::CumeDist => {
                (0, 0)
            }
            Self::Lag | Self::Lead => (1, 3),
            Self::Locf | Self::Interpolate => (3, 3),
            _ => (1, 1),
        }
    }
}

/// An aggregate over a group's rows, or a window's.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Aggregate {
    /// What it computes.
    pub fold: Fold,
    /// Its arguments, evaluated for each row.
    pub args: Vec<Expr>,
    /// Whether each different combination of arguments counts once.
    pub distinct: bool,
    /// Only rows for which this is true count.
    pub filter: Option<Expr>,
    /// The order in which rows are taken, which `string_agg` and
    /// `array_agg` show.
    pub order: Vec<Order>,
}

impl Aggregate {
    /// One of `fold` over `args`, of every row.
    pub const fn plain(fold: Fold, args: Vec<Expr>) -> Self {
        Self {
            fold,
            args,
            distinct: false,
            filter: None,
            order: Vec::new(),
        }
    }

    /// Its form after its name: the fold, or a list of the fold and what
    /// changes it, and then the arguments.
    fn nodes(&self) -> Vec<Node> {
        let head = if self.distinct || self.filter.is_some() || !self.order.is_empty() {
            let mut h = vec![Node::name(self.fold.name())];
            if self.distinct {
                h.push(Node::name("distinct"));
            }
            if let Some(f) = &self.filter {
                h.push(call("filter", [f.node()]));
            }
            if !self.order.is_empty() {
                h.push(call("sort", self.order.iter().map(Order::node)));
            }
            list(h)
        } else {
            Node::name(self.fold.name())
        };
        core::iter::once(head).chain(nodes(&self.args)).collect()
    }

    fn read(head: &Node, args: &[Node]) -> Result<Self, IrError> {
        let mut a = Self::plain(Fold::Count, all(args)?);
        match head {
            Node::Name(_) => a.fold = one_of(head, Fold::named)?,
            Node::List(h) => {
                let (fold, rest) = h.split_first().ok_or(IrError::Shape)?;
                a.fold = one_of(fold, Fold::named)?;
                let mut rest = rest;
                if let [Node::Name(d), more @ ..] = rest
                    && d == "distinct"
                {
                    a.distinct = true;
                    rest = more;
                }
                if let [f, more @ ..] = rest
                    && let Ok(("filter", [e])) = self::head(f)
                {
                    a.filter = Some(Expr::read(e)?);
                    rest = more;
                }
                if let [o, more @ ..] = rest
                    && let Ok(("sort", by)) = self::head(o)
                {
                    a.order = by.iter().map(Order::read).collect::<Result<_, _>>()?;
                    if a.order.is_empty() {
                        return Err(IrError::Shape);
                    }
                    rest = more;
                }
                // One form for each: the plain one when nothing changes it.
                if !rest.is_empty() || (!a.distinct && a.filter.is_none() && a.order.is_empty()) {
                    return Err(IrError::Shape);
                }
            }
            _ => return Err(IrError::Shape),
        }
        let (least, most) = a.fold.arity();
        if a.args.len() < least || a.args.len() > most {
            return Err(IrError::Shape);
        }
        Ok(a)
    }
}

/// A window function: an aggregate, or one of the window-only folds, over
/// rows of the same partition near each row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Window {
    /// What it computes. Only `filter` may change it.
    pub call: Aggregate,
    /// Rows with equal values of these are in the same partition.
    pub partition: Vec<Expr>,
    /// The order of rows in a partition.
    pub order: Vec<Order>,
    /// Which rows an aggregate covers. By default the rows from the first to
    /// the last equal to the row in order.
    pub frame: Option<Frame>,
}

named! {
    /// What a frame's offsets count.
    Unit {
        /// Rows.
        Rows = "rows",
        /// Distance in the value of the one ordering expression.
        Range = "range",
        /// Groups of rows equal in order.
        Groups = "groups",
    }
}

/// The rows of a partition that a window aggregate covers for a row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Frame {
    /// What its offsets count.
    pub unit: Unit,
    /// Where it starts.
    pub start: Bound,
    /// Where it ends.
    pub end: Bound,
}

/// One end of a frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Bound {
    /// The partition's first row.
    UnboundedPreceding,
    /// So far before.
    Preceding(Expr),
    /// The row, and in `RANGE` and `GROUPS` the rows equal to it in order.
    Current,
    /// So far after.
    Following(Expr),
    /// The partition's last row.
    UnboundedFollowing,
}

impl Bound {
    fn node(&self) -> Node {
        match self {
            Self::UnboundedPreceding => Node::name("unbounded-preceding"),
            Self::Preceding(e) => call("preceding", [e.node()]),
            Self::Current => Node::name("current-row"),
            Self::Following(e) => call("following", [e.node()]),
            Self::UnboundedFollowing => Node::name("unbounded-following"),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match n {
            Node::Name(s) if s == "unbounded-preceding" => Self::UnboundedPreceding,
            Node::Name(s) if s == "current-row" => Self::Current,
            Node::Name(s) if s == "unbounded-following" => Self::UnboundedFollowing,
            n => match head(n)? {
                ("preceding", [e]) => Self::Preceding(Expr::read(e)?),
                ("following", [e]) => Self::Following(Expr::read(e)?),
                _ => return Err(IrError::Shape),
            },
        })
    }

    /// Its place, for checking that a frame does not end before it starts.
    const fn rank(&self) -> u8 {
        match self {
            Self::UnboundedPreceding => 0,
            Self::Preceding(_) => 1,
            Self::Current => 2,
            Self::Following(_) => 3,
            Self::UnboundedFollowing => 4,
        }
    }
}

impl Frame {
    /// Whether it can be a frame: it does not start at the end or end at the
    /// start, nor start later than it ends.
    pub const fn valid(&self) -> bool {
        !matches!(self.start, Bound::UnboundedFollowing)
            && !matches!(self.end, Bound::UnboundedPreceding)
            && self.start.rank() <= self.end.rank()
    }
}

impl Window {
    fn node(&self, name: &String) -> Node {
        let mut l = vec![name.node(), list(self.call.nodes())];
        l.push(call("partition", nodes(&self.partition)));
        l.push(call("sort", self.order.iter().map(Order::node)));
        if let Some(f) = &self.frame {
            l.push(call(f.unit.name(), [f.start.node(), f.end.node()]));
        }
        list(l)
    }

    fn read(n: &Node) -> Result<(String, Self), IrError> {
        let (name, c, partition, order, frame) = match items(n)? {
            [name, c, p, o] => (name, c, p, o, None),
            [name, c, p, o, f] => (name, c, p, o, Some(f)),
            _ => return Err(IrError::Shape),
        };
        let (head, args) = items(c)?.split_first().ok_or(IrError::Shape)?;
        let call = Aggregate::read(head, args)?;
        let partition = match self::head(partition)? {
            ("partition", p) => all(p)?,
            _ => return Err(IrError::Shape),
        };
        let order = match self::head(order)? {
            ("sort", o) => o.iter().map(Order::read).collect::<Result<_, _>>()?,
            _ => return Err(IrError::Shape),
        };
        let frame = match frame {
            None => None,
            Some(f) => match items(f)? {
                [unit, start, end] => {
                    let f = Frame {
                        unit: one_of(unit, Unit::named)?,
                        start: Bound::read(start)?,
                        end: Bound::read(end)?,
                    };
                    if !f.valid() {
                        return Err(IrError::Shape);
                    }
                    Some(f)
                }
                _ => return Err(IrError::Shape),
            },
        };
        if call.distinct || !call.order.is_empty() {
            return Err(IrError::Shape);
        }
        let w = Self {
            call,
            partition,
            order,
            frame,
        };
        Ok((String::read(name)?, w))
    }
}

impl Order {
    fn node(&self) -> Node {
        let order = if self.descending { "desc" } else { "asc" };
        let nulls = match (self.descending, self.nulls_first) {
            (false, false) => Some("nulls-last"),
            (true, true) => Some("nulls-first"),
            _ => None,
        };
        list(
            [self.by.node(), Node::name(order)]
                .into_iter()
                .chain(nulls.map(Node::name)),
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let order = |n: &Node| {
            one_of(n, |s| match s {
                "asc" => Some(false),
                "desc" => Some(true),
                _ => None,
            })
        };
        let nulls = |n: &Node| {
            one_of(n, |s| match s {
                "nulls-first" => Some(true),
                "nulls-last" => Some(false),
                _ => None,
            })
        };
        let (e, descending, nulls_first) = match items(n)? {
            [e, o] => {
                let d = order(o)?;
                (e, d, !d)
            }
            [e, o, n] => {
                let (d, first) = (order(o)?, nulls(n)?);
                // Only the form that is not the default.
                if first == !d {
                    return Err(IrError::Shape);
                }
                (e, d, first)
            }
            _ => return Err(IrError::Shape),
        };
        Ok(Self {
            by: Expr::read(e)?,
            descending,
            nulls_first,
        })
    }
}

named! {
    /// How tables are joined.
    Join {
        /// Pairs that match.
        Inner = "inner",
        /// Those, and the left rows without one.
        Left = "left",
        /// Those, and the right rows without one.
        Right = "right",
        /// Those, and the rows of both sides without one.
        Full = "full",
    }
}

named! {
    /// What a policy is for.
    Action {
        /// Everything.
        All = "all",
        /// Reading.
        Select = "select",
        /// Adding rows.
        Insert = "insert",
        /// Changing rows.
        Update = "update",
        /// Removing rows.
        Delete = "delete",
    }
}

named! {
    /// Who enforces a policy (D-79).
    Enforced {
        /// Clients, if they are honest.
        Advisory = "advisory",
        /// A delegate.
        Delegated = "delegated",
    }
}

/// Something that gives a value for each row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Expr {
    /// A value.
    Value(Value),
    /// A parameter, from 1.
    Param(u32),
    /// A column, as `name` or `table.name`.
    Column(String),
    /// A function of others.
    Call(Op, Vec<Self>),
    /// The only value of a query's only row, or null without one.
    Scalar(Box<Query>),
    /// Whether a query has rows.
    Exists(Box<Query>),
    /// Whether a value is in a query's only column.
    Within(Box<Self>, Box<Query>),
    /// A value converted to a type.
    Cast(Box<Self>, Type),
    /// `JSON_EXISTS`, `JSON_VALUE` or `JSON_QUERY`.
    Json(Box<JsonQuery>),
    /// A function that an extension computes, by its name.
    Function(Table, Vec<Self>),
}

/// A SQL/JSON query function: what it applies a path to, and what it gives.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct JsonQuery {
    /// The JSON, or text that is JSON.
    pub of: Expr,
    /// The variables the path uses, with their values.
    pub passing: Vec<Named>,
    /// The function, its path and its result.
    pub spec: JsonSpec,
}

/// What a SQL/JSON query function or a column of `JSON_TABLE` finds, and
/// what it gives.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct JsonSpec {
    /// Which function.
    pub kind: JsonKind,
    /// The path.
    pub path: path::Path,
    /// The type of the result: `bool` for `JSON_EXISTS`.
    pub returning: Type,
    /// What it gives when the path finds nothing. `JSON_EXISTS` never uses
    /// it.
    pub empty: OnFail,
    /// What it gives on an error.
    pub error: OnFail,
}

/// `JSON_TABLE`: rows made from JSON. In a query it follows the rows it
/// may refer to, and pairs each of them with the rows it makes from it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct JsonTable {
    /// The JSON, or text that is JSON.
    pub of: Expr,
    /// The path to the items that become rows.
    pub path: path::Path,
    /// The variables the paths use, with their values.
    pub passing: Vec<Named>,
    /// Whether an error in `path` is an error (`ERROR ON ERROR`), rather
    /// than no rows.
    pub error: bool,
    /// The columns.
    pub columns: Vec<TableColumn>,
}

/// A column of `JSON_TABLE`, or a group of them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TableColumn {
    /// The row's number, from 1 (`FOR ORDINALITY`).
    Ordinality(String),
    /// A value found in the row's item.
    Column(String, JsonSpec),
    /// Columns for each item a path finds in the row's item (`NESTED`).
    Nested(path::Path, Vec<TableColumn>),
}

impl TableColumn {
    /// The names of the columns it makes, in order.
    pub fn names(&self) -> Vec<&str> {
        match self {
            Self::Ordinality(n) | Self::Column(n, _) => vec![n.as_str()],
            Self::Nested(_, cs) => cs.iter().flat_map(Self::names).collect(),
        }
    }
}

/// Which SQL/JSON query function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JsonKind {
    /// `JSON_EXISTS`: whether the path finds anything.
    Exists,
    /// `JSON_VALUE`: the one scalar the path finds.
    Value,
    /// `JSON_QUERY`: the JSON the path finds.
    Query {
        /// Whether the items found are put in an array.
        wrapper: Wrapper,
        /// Whether a string is given without its quotes.
        omit_quotes: bool,
    },
}

/// When `JSON_QUERY` puts what it finds in an array.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrapper {
    /// Never.
    Without,
    /// Unless it finds exactly one item.
    Conditional,
    /// Always.
    Unconditional,
}

/// What a SQL/JSON query function gives when its path finds nothing or
/// fails.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum OnFail {
    /// The error.
    Error,
    /// Null.
    Null,
    /// The value of an expression.
    Default(Expr),
    /// `[]`.
    EmptyArray,
    /// `{}`.
    EmptyObject,
    /// True, for `JSON_EXISTS`.
    True,
    /// False, for `JSON_EXISTS`.
    False,
    /// Null, for `JSON_EXISTS`.
    Unknown,
}

/// An expression and the name of its result.
pub type Named = (String, Expr);

/// How rows are sorted by one value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Order {
    /// The value.
    pub by: Expr,
    /// Largest first.
    pub descending: bool,
    /// Nulls before other values. By default they come first when ascending
    /// and last when descending, since null is the least value.
    pub nulls_first: bool,
}

/// A query that refers to its own rows (`WITH RECURSIVE`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Recursive {
    /// The name its step uses for the rows found in the last round.
    pub name: String,
    /// The names of its columns.
    pub columns: Vec<String>,
    /// The first rows.
    pub base: Query,
    /// Rows made from the last round's, until a round adds none.
    pub step: Query,
    /// Whether rows that were found already are kept again (`UNION ALL`).
    pub all: bool,
}

/// A step of a query. Each works on the rows of the one before.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Step {
    /// A table's rows, under a name. Only first.
    Scan(Table, String),
    /// Rows of values, with the columns' names. Only first.
    Values(Vec<String>, Vec<Vec<Expr>>),
    /// Another query's rows, under a name. Only first.
    From(Box<Query>, String),
    /// Pairs with another query's rows.
    Join(Join, Box<Query>, Expr),
    /// Rows for which this is true.
    Filter(Expr),
    /// One row for each group with equal keys: the keys, then the
    /// aggregates. Without keys there is always one group.
    Group(Vec<Named>, Vec<(String, Aggregate)>),
    /// Each row, followed by the results of window functions for it.
    Window(Vec<(String, Window)>),
    /// One row of these values for each row.
    Project(Vec<Named>),
    /// Every different row once.
    Distinct,
    /// In order of these.
    Sort(Vec<Order>),
    /// At most so many rows, after skipping some.
    Limit(Option<u64>, u64),
    /// Followed by another query's rows.
    Union(Box<Query>),
    /// Pairs with another query's rows where the columns with these names
    /// are equal; each of those columns appears once (`USING`).
    JoinUsing(Join, Box<Query>, Vec<String>),
    /// The same, for every column name the two sides share (`NATURAL`).
    JoinNatural(Join, Box<Query>),
    /// The rows that are also another query's, each once unless `ALL`: then
    /// as often as in both.
    Intersect(Box<Query>, bool),
    /// The rows that are not another query's, each once unless `ALL`: then
    /// as often as more here than there.
    Except(Box<Query>, bool),
    /// Gives the first columns these names.
    Rename(Vec<String>),
    /// Adds a row for each bucket, from the bucket `start` is in to before
    /// `finish`, that the rows of a partition do not have, after grouping
    /// (TimescaleDB's `time_bucket_gapfill`). Its column has the buckets of
    /// `width`; the partitions are those of the other columns named, and
    /// columns not named are null in the rows it adds. Each row gets one
    /// more column, `$gap`, which says whether it added the row.
    GapFill(Box<GapFill>),
    /// The rows of `GRAPH_TABLE`, under a name. Only first.
    Graph(Box<GraphTable>, String),
    /// Pairs each row with the rows `JSON_TABLE` makes from it, under a
    /// name; with `true`, a row it makes none from is kept, with nulls
    /// (`LEFT JOIN ... ON TRUE`). First, it makes rows from nothing.
    JsonTable(Box<JsonTable>, String, bool),
    /// A recursive query's rows, under a name. Only first.
    Recursive(Box<Recursive>, String),
    /// The rows that the recursive query of the first name found in its last
    /// round, under the second. Only first, and only in its step.
    Work(String, String),
}

/// What gap filling fills.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GapFill {
    /// The column of the buckets.
    pub bucket: String,
    /// The columns that say which partition a row is in.
    pub partition: Vec<String>,
    /// The width of a bucket: an interval or an integer.
    pub width: Expr,
    /// A time in the first bucket.
    pub start: Expr,
    /// The end of the last bucket's range, which it is not in.
    pub finish: Expr,
}

/// A query: its steps, in order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Query(pub Vec<Step>);

/// A table's name.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Table {
    /// The keyspace it is in (D-77).
    pub keyspace: String,
    /// Its name there.
    pub name: String,
}

/// A column of a table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Column {
    /// Its name.
    pub name: String,
    /// Its type.
    pub ty: Type,
    /// Whether it can be null.
    pub nullable: bool,
    /// Its value when an insert gives none: an expression without columns.
    pub default: Option<Expr>,
}

named! {
    /// What a foreign key does to the rows that refer to a row that is
    /// deleted, or whose key changes.
    RefAction {
        /// Refuses the change, as `RESTRICT` does too.
        NoAction = "no-action",
        /// Deletes them, or changes their key with it.
        Cascade = "cascade",
        /// Sets their referring columns to null.
        SetNull = "set-null",
    }
}

/// A foreign key: columns whose values must be a row's key in another table,
/// unless one of them is null.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Reference {
    /// The columns that refer.
    pub columns: Vec<String>,
    /// The table they refer to.
    pub table: Table,
    /// Its columns: its primary key, or the columns of a unique constraint.
    /// Empty for its primary key.
    pub to: Vec<String>,
    /// What deleting a row that is referred to does.
    pub on_delete: RefAction,
    /// What changing such a row's key does.
    pub on_update: RefAction,
}

/// What an insert does with a row whose key, or unique columns, another row
/// has already.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Conflict {
    /// The columns of the primary key or a unique constraint that conflict;
    /// empty for any of them.
    pub target: Vec<String>,
    /// Changes to the row that is there, where the condition holds; `None`
    /// to do nothing. The new row is the table `excluded`.
    pub update: Option<(Vec<Named>, Expr)>,
}

/// A view: a query with a table's name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct View {
    /// Its name.
    pub table: Table,
    /// Names for its columns, or none to use the query's.
    pub columns: Vec<String>,
    /// The query.
    pub query: Query,
}

/// A property graph over tables (SQL/PGQ): rows of some tables are its
/// vertices, rows of others its edges.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Graph {
    /// Its name.
    pub name: Table,
    /// The tables whose rows are vertices.
    pub vertices: Vec<ElementTable>,
    /// The tables whose rows are edges, each with its ends.
    pub edges: Vec<ElementTable>,
}

/// A table whose rows are a graph's vertices or edges.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ElementTable {
    /// The table.
    pub table: Table,
    /// Its name in the graph.
    pub alias: String,
    /// The columns that tell its rows apart; none for the primary key.
    pub key: Vec<String>,
    /// Its labels, each with the properties it gives.
    pub labels: Vec<Label>,
    /// For an edge, the vertices it goes from and to.
    pub ends: Option<(End, End)>,
}

/// Where an edge starts or ends: its columns, the vertex table they refer
/// to by its name in the graph, and the columns there they equal.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct End {
    /// The edge table's columns.
    pub columns: Vec<String>,
    /// The vertex table, by its name in the graph.
    pub vertex: String,
    /// Its columns, which are its key.
    pub references: Vec<String>,
}

/// A label of an element table, and the properties it gives.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Label {
    /// Its name.
    pub name: String,
    /// Its properties, or `None` for all of the table's columns.
    pub properties: Option<Vec<Named>>,
}

/// `GRAPH_TABLE`: rows, one for each way a pattern matches a graph.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GraphTable {
    /// The graph.
    pub graph: Table,
    /// The path patterns, which match together; a name in more than one is
    /// the same element.
    pub paths: Vec<PathPattern>,
    /// What has to be true of a match.
    pub filter: Expr,
    /// The columns, over the properties of the pattern's elements.
    pub columns: Vec<Named>,
}

/// A path pattern: vertices and edges, in turn, from a vertex to a vertex.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PathPattern {
    /// Which paths it matches.
    pub mode: PathMode,
    /// A vertex, then an edge and a vertex for each step.
    pub elements: Vec<ElementPattern>,
}

/// A quantified edge pattern matches at most so many edges in a row.
pub const MAX_REPEAT: u32 = 16;

/// Which paths a pattern matches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathMode {
    /// Any.
    Walk,
    /// Those without an edge twice.
    Trail,
    /// Those without a vertex twice.
    Acyclic,
    /// Those without a vertex twice, but that the first may be the last.
    Simple,
}

/// A vertex or an edge in a pattern.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ElementPattern {
    /// The name the element has in the pattern, if any.
    pub name: Option<String>,
    /// The labels it has to have.
    pub label: LabelExpr,
    /// What has to be true of it.
    pub filter: Expr,
    /// For an edge: which way it goes, and how many times in a row it is
    /// matched, at least and at most.
    pub edge: Option<(Direction, u32, u32)>,
}

/// Which way an edge goes in a pattern, from left to right.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    /// `->`.
    Right,
    /// `<-`.
    Left,
    /// `-`: either way.
    Any,
}

/// Which labels an element has to have.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LabelExpr {
    /// Any, or none (`%`, or no label expression).
    Any,
    /// This one.
    Label(String),
    /// Not this.
    Not(Box<Self>),
    /// Both.
    And(Box<Self>, Box<Self>),
    /// Either.
    Or(Box<Self>, Box<Self>),
}

impl LabelExpr {
    /// Whether an element with these labels has them.
    pub fn matches(&self, labels: &[&str]) -> bool {
        match self {
            Self::Any => true,
            Self::Label(l) => labels.iter().any(|x| x.eq_ignore_ascii_case(l)),
            Self::Not(e) => !e.matches(labels),
            Self::And(a, b) => a.matches(labels) && b.matches(labels),
            Self::Or(a, b) => a.matches(labels) || b.matches(labels),
        }
    }
}

/// A change to a table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Alter {
    /// Adds a column. Rows there are get its default.
    AddColumn(Column),
    /// Removes a column that nothing else needs.
    DropColumn(String),
    /// Renames a column.
    RenameColumn(String, String),
    /// Renames the table, within its keyspace.
    RenameTo(String),
    /// Sets or removes a column's default.
    SetDefault(String, Option<Expr>),
    /// Lets a column be null.
    DropNotNull(String),
}

/// How a table is to be sealed from now on (D-81).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Seal {
    /// By these columns' values, or by none: one partition for the table.
    By(Vec<String>),
    /// By the data subject that a column names, of a kind; or by none.
    Subject(Option<(String, Option<String>)>),
}

/// A new table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Schema {
    /// Its name.
    pub table: Table,
    /// Its columns.
    pub columns: Vec<Column>,
    /// The columns that identify a row.
    pub key: Vec<String>,
    /// What is true of every row, or unknown.
    pub checks: Vec<Expr>,
    /// Columns whose values each have their own partition (D-46).
    pub sealed: Vec<String>,
    /// The column that names the data subject, whose rows can be erased (D-18).
    pub subject: Option<String>,
    /// What kind of subject it names. Tables that name the same kind share
    /// subjects; without one, the table has a kind of its own (D-247).
    pub subject_kind: Option<String>,
    /// Days that its history is kept, if not forever (D-82).
    pub retention: Option<u32>,
    /// Whether its rows are a time series, in chunks of time.
    pub time: Option<TimeSeries>,
    /// Lists of columns whose values no two rows share, but for nulls.
    pub unique: Vec<Vec<String>>,
    /// Foreign keys.
    pub references: Vec<Reference>,
}

/// How a table's rows are kept as a time series.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeSeries {
    /// The column of the time: the first of the key, a date, a timestamp or
    /// an integer.
    pub column: String,
    /// How long a chunk is: an interval without months, or an integer for an
    /// integer column.
    pub every: Value,
    /// How long rows are kept, by their time, if not forever: an interval
    /// without months. Chunks wholly older are forgotten.
    pub keep: Option<Value>,
}

impl Ir for TimeSeries {
    fn node(&self) -> Node {
        let parts = [self.column.node(), self.every.node()];
        call(
            "time-series",
            parts.into_iter().chain(self.keep.as_ref().map(Ir::node)),
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let (column, every, keep) = match head(n)? {
            ("time-series", [c, e]) => (c, e, None),
            ("time-series", [c, e, k]) => (c, e, Some(Value::read(k)?)),
            _ => return Err(IrError::Shape),
        };
        Ok(Self {
            column: String::read(column)?,
            every: Value::read(every)?,
            keep,
        })
    }
}

/// A rule about rows that keys do not enforce (D-79).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Policy {
    /// Its name.
    pub name: String,
    /// The table it is about.
    pub table: Table,
    /// What it is for.
    pub action: Action,
    /// Which rows it allows. Those that no policy allows are left out.
    pub using: Expr,
    /// Who enforces it.
    pub enforced: Enforced,
}

/// What an extension may do besides compute (D-39). Each part is a grant;
/// none means pure computation.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Capabilities {
    /// Keyspaces it may read besides its trigger's own, with the keys of
    /// the principal it runs for.
    pub read: Vec<String>,
    /// Keyspaces it may write in, as the principal it runs for.
    pub write: Vec<String>,
    /// Hosts it may reach over the network.
    pub net: Vec<String>,
}

/// A WebAssembly module that functions and triggers run (D-34). Its author
/// signs it, and an admin approves it in the domain's log (D-35).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Extension {
    /// Its name.
    pub name: Table,
    /// The module.
    pub module: Vec<u8>,
    /// Its author's verifying key.
    pub author: Vec<u8>,
    /// The author's signature over the rest.
    pub signature: Vec<u8>,
    /// What it may do.
    pub may: Capabilities,
}

/// A function that an extension computes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Function {
    /// Its name.
    pub name: Table,
    /// The types of its arguments.
    pub params: Vec<Type>,
    /// The type of its result.
    pub returns: Type,
    /// The extension.
    pub extension: Table,
    /// The function the extension exports.
    pub export: String,
}

/// An extension's function that runs after rows of a table change.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Trigger {
    /// Its name, one of the table's.
    pub name: String,
    /// The table.
    pub table: Table,
    /// The changes it runs after: inserts, updates and deletes.
    pub on: Vec<Action>,
    /// The extension.
    pub extension: Table,
    /// The function the extension exports.
    pub export: String,
}

/// An index over columns of a table, or values computed from them, for
/// finding its rows by their values.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Index {
    /// Its name.
    pub name: String,
    /// The table.
    pub table: Table,
    /// What it sorts by, in order: columns, or expressions over the row's
    /// columns, such as a path into JSON.
    pub keys: Vec<Expr>,
    /// Whether no two rows have the same values there, but for nulls.
    pub unique: bool,
    /// A graph for finding near vectors, instead of an order of values.
    pub using: Option<Hnsw>,
}

/// How near two vectors are, as an index of them measures it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Metric {
    /// Euclidean distance, `<->`.
    L2,
    /// The inner product, negated, `<#>`.
    InnerProduct,
    /// Cosine distance, `<=>`.
    Cosine,
    /// Taxicab distance, `<+>`.
    L1,
}

impl Metric {
    /// Each metric, with pgvector's name for its operator class.
    pub const ALL: [(Self, &'static str); 4] = [
        (Self::L2, "vector_l2_ops"),
        (Self::InnerProduct, "vector_ip_ops"),
        (Self::Cosine, "vector_cosine_ops"),
        (Self::L1, "vector_l1_ops"),
    ];

    /// The operator that measures it.
    pub const fn op(self) -> Op {
        match self {
            Self::L2 => Op::L2Distance,
            Self::InnerProduct => Op::NegativeInnerProduct,
            Self::Cosine => Op::CosineDistance,
            Self::L1 => Op::L1Distance,
        }
    }

    /// pgvector's name for its operator class.
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(m, _)| *m == self)
            .map_or("", |(_, n)| n)
    }

    /// The metric of an operator class's name.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, n)| *n == name).map(|(m, _)| *m)
    }
}

/// A hierarchical navigable small world graph of a vector column: each
/// vector links to `m` near ones on each of its levels, twice that on the
/// lowest, found among `ef_construction` candidates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hnsw {
    /// How near is measured.
    pub metric: Metric,
    /// Links on each level but the lowest: 2 to 100.
    pub m: u16,
    /// Candidates looked at when a vector is added: 4 to 1000, and at least
    /// twice `m`.
    pub ef_construction: u16,
}

impl Hnsw {
    /// pgvector's defaults.
    pub const fn new(metric: Metric) -> Self {
        Self {
            metric,
            m: 16,
            ef_construction: 64,
        }
    }

    /// Whether its sizes are in range.
    pub fn valid(&self) -> bool {
        (2..=100).contains(&self.m)
            && (4..=1000).contains(&self.ef_construction)
            && u32::from(self.ef_construction) >= u32::from(self.m).saturating_mul(2)
    }
}

impl Ir for Hnsw {
    fn node(&self) -> Node {
        call(
            "hnsw",
            [
                Node::name(self.metric.name()),
                Node::Int(self.m.into()),
                Node::Int(self.ef_construction.into()),
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match head(n)? {
            ("hnsw", [Node::Name(metric), Node::Int(m), Node::Int(ef)]) => {
                let h = Self {
                    metric: Metric::named(metric).ok_or(IrError::Shape)?,
                    m: u16::try_from(*m).map_err(|_| IrError::Shape)?,
                    ef_construction: u16::try_from(*ef).map_err(|_| IrError::Shape)?,
                };
                if h.valid() {
                    Ok(h)
                } else {
                    Err(IrError::Shape)
                }
            }
            _ => Err(IrError::Shape),
        }
    }
}

/// Something to run.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Statement {
    /// Reads rows.
    Select(Query),
    /// Adds rows: the columns, and a query for their values. No columns and
    /// rows with values are all columns in order; rows without values are
    /// rows of defaults.
    Insert(Table, Vec<String>, Query, Option<Conflict>),
    /// Changes columns of the rows for which the last part is true.
    Update(Table, Vec<Named>, Expr),
    /// Removes the rows for which this is true.
    Delete(Table, Expr),
    /// Creates a keyspace.
    CreateKeyspace(String),
    /// Creates a table.
    CreateTable(Schema),
    /// Removes a table and its rows.
    DropTable(Table),
    /// Creates a partition for rows whose sealed columns have these values. Its
    /// keys belong to the last part, a domain, or to the table's domain.
    CreatePartition(Table, Vec<Value>, Option<[u8; 16]>),
    /// Creates a policy.
    CreatePolicy(Policy),
    /// Creates an index.
    CreateIndex(Index),
    /// A change of rows, and what it gives back of each row it changed:
    /// the row after, or for a delete before.
    Returning(Box<Statement>, Vec<Named>),
    /// Creates a view.
    CreateView(View),
    /// Removes a view.
    DropView(Table),
    /// Creates a property graph.
    CreateGraph(Graph),
    /// Removes a property graph.
    DropGraph(Table),
    /// Removes an empty keyspace.
    DropKeyspace(String),
    /// Removes an index: its keyspace and name.
    DropIndex(Table),
    /// Removes a policy from a table.
    DropPolicy(String, Table),
    /// Changes a table.
    AlterTable(Table, Alter),
    /// A schema statement that does nothing if what it would create is
    /// there, or what it would remove is not: `IF [NOT] EXISTS`.
    Quietly(Box<Statement>),
    /// Starts to reseal a table (D-81). Its rows stay where they are, and
    /// cannot change, until they are moved and it is [`Statement::Resealed`].
    Seal(Table, Seal),
    /// Ends resealing a table: its rows were moved, and it is sealed as
    /// it was to be.
    Resealed(Table),
    /// Adds an extension (D-34).
    CreateExtension(Extension),
    /// Removes an extension that no function or trigger uses.
    DropExtension(Table),
    /// Creates a function that an extension computes.
    CreateFunction(Function),
    /// Removes a function that nothing uses.
    DropFunction(Table),
    /// Creates a trigger.
    CreateTrigger(Trigger),
    /// Removes a trigger from a table.
    DropTrigger(String, Table),
}

impl Statement {
    /// The binary form.
    pub fn encode(&self) -> Vec<u8> {
        self.node().encode()
    }

    /// Reads the binary form.
    pub fn decode(bytes: &[u8]) -> Result<Self, IrError> {
        Self::read(&Node::decode(bytes)?)
    }

    /// Reads the text form.
    pub fn parse(text: &str) -> Result<Self, IrError> {
        Self::read(&Node::parse(text)?)
    }
}

/// The text form.
impl fmt::Display for Statement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.node(), f)
    }
}

/// Converts to a tree and back. There is one tree for each value.
pub trait Ir: Sized {
    /// As a tree.
    fn node(&self) -> Node;
    /// From a tree.
    fn read(n: &Node) -> Result<Self, IrError>;
}

fn call(head: &str, args: impl IntoIterator<Item = Node>) -> Node {
    Node::List(core::iter::once(Node::name(head)).chain(args).collect())
}

fn list(items: impl IntoIterator<Item = Node>) -> Node {
    Node::List(items.into_iter().collect())
}

fn items(n: &Node) -> Result<&[Node], IrError> {
    match n {
        Node::List(l) => Ok(l),
        _ => Err(IrError::Shape),
    }
}

fn head(n: &Node) -> Result<(&str, &[Node]), IrError> {
    match items(n)? {
        [Node::Name(h), args @ ..] => Ok((h, args)),
        _ => Err(IrError::Shape),
    }
}

fn all<T: Ir>(l: &[Node]) -> Result<Vec<T>, IrError> {
    l.iter().map(T::read).collect()
}

fn nodes<T: Ir>(l: &[T]) -> Vec<Node> {
    l.iter().map(T::node).collect()
}

/// `ALL` or not.
const fn every(all: bool) -> &'static str {
    if all { "all" } else { "distinct" }
}

fn every_named(s: &str) -> Option<bool> {
    match s {
        "all" => Some(true),
        "distinct" => Some(false),
        _ => None,
    }
}

fn one_of<T>(n: &Node, f: impl Fn(&str) -> Option<T>) -> Result<T, IrError> {
    match n {
        Node::Name(s) => f(s).ok_or(IrError::Shape),
        _ => Err(IrError::Shape),
    }
}

impl Ir for String {
    fn node(&self) -> Node {
        Node::Name(self.clone())
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        one_of(n, |s| Some(s.into()))
    }
}

impl Ir for Table {
    fn node(&self) -> Node {
        let mut s = self.keyspace.clone();
        s.push('.');
        s.push_str(&self.name);
        Node::Name(s)
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        one_of(n, |s| {
            let (keyspace, name) = s.split_once('.')?;
            (!keyspace.is_empty() && !name.is_empty() && !name.contains('.')).then(|| Self {
                keyspace: keyspace.into(),
                name: name.into(),
            })
        })
    }
}

impl Ir for Value {
    fn node(&self) -> Node {
        let text = |head: &str, s: String| call(head, [Node::Text(s)]);
        match self {
            Self::Null => Node::Null,
            Self::Bool(b) => Node::Bool(*b),
            Self::Int(n) => Node::Int(*n),
            Self::Text(s) => Node::Text(s.clone()),
            Self::Bytes(b) => Node::Bytes(b.clone()),
            Self::Decimal(d) => text("decimal", d.to_string()),
            Self::Float(x) => text("float", x.to_string()),
            Self::Date(d) => text("date", value::format_date(*d)),
            Self::Time(t) => text("time", value::format_time(*t)),
            Self::Timestamp(t) => text("timestamp", value::format_timestamp(*t)),
            Self::TimestampTz(t) => text("timestamptz", value::format_timestamp(*t)),
            Self::Interval(i) => call(
                "interval",
                [
                    Node::Int(i.months.into()),
                    Node::Int(i.days.into()),
                    Node::Int(i.micros),
                ],
            ),
            Self::Array(a) => call("array", nodes(a)),
            Self::Json(j) => text("json", j.to_string()),
            Self::Vector(v) => text("vector", v.to_string()),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match n {
            Node::Null => Self::Null,
            Node::Bool(b) => Self::Bool(*b),
            Node::Int(n) => Self::Int(*n),
            Node::Text(s) => Self::Text(s.clone()),
            Node::Bytes(b) => Self::Bytes(b.clone()),
            Node::Name(_) => return Err(IrError::Shape),
            Node::List(_) => {
                let v = match head(n)? {
                    ("decimal", [Node::Text(s)]) => Decimal::parse(s).map(Self::Decimal),
                    ("float", [Node::Text(s)]) => Float::parse(s).map(Self::Float),
                    ("date", [Node::Text(s)]) => value::parse_date(s).map(Self::Date),
                    ("time", [Node::Text(s)]) => value::parse_time(s).map(Self::Time),
                    ("timestamp", [Node::Text(s)]) => {
                        value::parse_timestamp(s, false).map(Self::Timestamp)
                    }
                    ("timestamptz", [Node::Text(s)]) => {
                        value::parse_timestamp(s, false).map(Self::TimestampTz)
                    }
                    ("interval", [Node::Int(m), Node::Int(d), Node::Int(us)]) => {
                        let part = |n: &i64| i32::try_from(*n).ok();
                        part(m).zip(part(d)).map(|(months, days)| {
                            Self::Interval(Interval {
                                months,
                                days,
                                micros: *us,
                            })
                        })
                    }
                    ("array", items) => return all(items).map(Self::Array),
                    ("json", [Node::Text(s)]) => Json::parse(s).ok().map(Self::Json),
                    ("vector", [Node::Text(s)]) => value::Vector::parse(s).map(Self::Vector),
                    _ => None,
                };
                // Each value has one form: 1.50 is not 1.5.
                return v.filter(|v| v.node() == *n).ok_or(IrError::Shape);
            }
        })
    }
}

/// Heads of lists that are values.
const VALUES: &[&str] = &[
    "decimal",
    "float",
    "date",
    "time",
    "timestamp",
    "timestamptz",
    "interval",
    "array",
    "json",
    "vector",
];

impl Ir for Type {
    fn node(&self) -> Node {
        let int = |n: u32| Node::Int(n.into());
        match self {
            Self::Decimal(Some((p, s))) => call("decimal", [int((*p).into()), int((*s).into())]),
            Self::Varchar(n) => call("varchar", [int(*n)]),
            Self::Char(n) => call("char", [int(*n)]),
            Self::Array(t) => call("array", [t.node()]),
            Self::Vector(Some(n)) => call("vector", [int(*n)]),
            t => Node::name(TYPES.iter().find(|(_, x)| x == t).map_or("?", |(n, _)| n)),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let small = |n: &i64| {
            u8::try_from(*n)
                .ok()
                .filter(|n| (1..=value::PRECISION).contains(n))
        };
        let length = |n: &i64| {
            u32::try_from(*n)
                .ok()
                .filter(|n| *n > 0)
                .ok_or(IrError::Shape)
        };
        Ok(match n {
            Node::Name(s) => TYPES
                .iter()
                .find(|(name, _)| name == s)
                .map(|(_, t)| t.clone())
                .ok_or(IrError::Shape)?,
            _ => match head(n)? {
                ("decimal", [Node::Int(p), Node::Int(s)]) => {
                    let p = small(p).ok_or(IrError::Shape)?;
                    let s = u8::try_from(*s)
                        .ok()
                        .filter(|s| *s <= p)
                        .ok_or(IrError::Shape)?;
                    Self::Decimal(Some((p, s)))
                }
                ("varchar", [Node::Int(n)]) => Self::Varchar(length(n)?),
                ("char", [Node::Int(n)]) => Self::Char(length(n)?),
                ("array", [t]) => Self::Array(Box::new(Self::read(t)?)),
                ("vector", [Node::Int(n)]) => {
                    let n = length(n)?;
                    if usize::try_from(n).map_or(true, |n| n > value::MAX_DIMS) {
                        return Err(IrError::Shape);
                    }
                    Self::Vector(Some(n))
                }
                _ => return Err(IrError::Shape),
            },
        })
    }
}

impl Ir for Expr {
    fn node(&self) -> Node {
        match self {
            Self::Value(v) => v.node(),
            Self::Param(n) => call("param", [Node::Int(i64::from(*n))]),
            Self::Column(s) => s.node(),
            Self::Call(op, args) => call(op.name(), nodes(args)),
            Self::Scalar(q) => call("scalar", [q.node()]),
            Self::Exists(q) => call("exists", [q.node()]),
            Self::Within(e, q) => call("within", [e.node(), q.node()]),
            Self::Cast(e, t) => call("cast", [e.node(), t.node()]),
            Self::Json(j) => j.node(),
            Self::Function(f, args) => call("function", [f.node(), list(nodes(args))]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match n {
            Node::Name(s) => return Ok(Self::Column(s.clone())),
            Node::List(l) if !matches!(l.first(), Some(Node::Name(h)) if VALUES.contains(&h.as_str())) =>
                {}
            _ => return Value::read(n).map(Self::Value),
        }
        Ok(match head(n)? {
            ("param", [Node::Int(n)]) => {
                Self::Param(u32::try_from(*n).map_err(|_| IrError::Shape)?)
            }
            ("scalar", [q]) => Self::Scalar(Box::new(Query::read(q)?)),
            ("exists", [q]) => Self::Exists(Box::new(Query::read(q)?)),
            ("within", [e, q]) => Self::Within(Box::new(Self::read(e)?), Box::new(Query::read(q)?)),
            ("cast", [e, t]) => Self::Cast(Box::new(Self::read(e)?), Type::read(t)?),
            ("json-exists" | "json-value" | "json-query", _) => {
                Self::Json(Box::new(JsonQuery::read(n)?))
            }
            ("function", [f, args]) => Self::Function(Table::read(f)?, all(items(args)?)?),
            (op, args) => Self::Call(Op::named(op).ok_or(IrError::Shape)?, all(args)?),
        })
    }
}

impl Ir for OnFail {
    fn node(&self) -> Node {
        match self {
            Self::Error => Node::name("error"),
            Self::Null => Node::Null,
            Self::Default(e) => call("default", [e.node()]),
            Self::EmptyArray => Node::name("empty-array"),
            Self::EmptyObject => Node::name("empty-object"),
            Self::True => Node::Bool(true),
            Self::False => Node::Bool(false),
            Self::Unknown => Node::name("unknown"),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match n {
            Node::Null => Self::Null,
            Node::Bool(true) => Self::True,
            Node::Bool(false) => Self::False,
            Node::Name(s) => match s.as_str() {
                "error" => Self::Error,
                "empty-array" => Self::EmptyArray,
                "empty-object" => Self::EmptyObject,
                "unknown" => Self::Unknown,
                _ => return Err(IrError::Shape),
            },
            n => match head(n)? {
                ("default", [e]) => Self::Default(Expr::read(e)?),
                _ => return Err(IrError::Shape),
            },
        })
    }
}

impl JsonSpec {
    const fn head(&self) -> &'static str {
        match self.kind {
            JsonKind::Exists => "json-exists",
            JsonKind::Value => "json-value",
            JsonKind::Query { .. } => "json-query",
        }
    }

    /// Its path, then the rest of its form.
    fn nodes(&self) -> (Node, Vec<Node>) {
        let mut l = vec![self.returning.node()];
        if let JsonKind::Query {
            wrapper,
            omit_quotes,
        } = self.kind
        {
            l.push(Node::name(match wrapper {
                Wrapper::Without => "without",
                Wrapper::Conditional => "conditional",
                Wrapper::Unconditional => "unconditional",
            }));
            l.push(Node::name(if omit_quotes { "omit" } else { "keep" }));
        }
        if self.kind != JsonKind::Exists {
            l.push(self.empty.node());
        }
        l.push(self.error.node());
        (Node::Text(self.path.to_string()), l)
    }

    fn read(head: &str, p: &Node, rest: &[Node]) -> Result<Self, IrError> {
        let path = match p {
            Node::Text(s) => path::Path::parse(s).map_err(|_| IrError::Shape)?,
            _ => return Err(IrError::Shape),
        };
        let (kind, ty, empty, error) = match (head, rest) {
            ("json-exists", [ty, error]) => (JsonKind::Exists, ty, None, error),
            ("json-value", [ty, empty, error]) => (JsonKind::Value, ty, Some(empty), error),
            ("json-query", [ty, wrapper, quotes, empty, error]) => {
                let wrapper = one_of(wrapper, |s| match s {
                    "without" => Some(Wrapper::Without),
                    "conditional" => Some(Wrapper::Conditional),
                    "unconditional" => Some(Wrapper::Unconditional),
                    _ => None,
                })?;
                let omit_quotes = one_of(quotes, |s| match s {
                    "omit" => Some(true),
                    "keep" => Some(false),
                    _ => None,
                })?;
                let kind = JsonKind::Query {
                    wrapper,
                    omit_quotes,
                };
                (kind, ty, Some(empty), error)
            }
            _ => return Err(IrError::Shape),
        };
        Ok(Self {
            kind,
            path,
            returning: Type::read(ty)?,
            empty: empty.map_or(Ok(OnFail::Null), OnFail::read)?,
            error: OnFail::read(error)?,
        })
    }
}

fn passing(n: &Node) -> Result<Vec<Named>, IrError> {
    match head(n)? {
        ("passing", l) => all(l),
        _ => Err(IrError::Shape),
    }
}

impl Ir for JsonQuery {
    fn node(&self) -> Node {
        let (path, rest) = self.spec.nodes();
        let mut l = vec![self.of.node(), path, call("passing", nodes(&self.passing))];
        l.extend(rest);
        call(self.spec.head(), l)
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match head(n)? {
            (h, [of, p, vars, rest @ ..]) => Ok(Self {
                of: Expr::read(of)?,
                passing: passing(vars)?,
                spec: JsonSpec::read(h, p, rest)?,
            }),
            _ => Err(IrError::Shape),
        }
    }
}

impl Ir for TableColumn {
    fn node(&self) -> Node {
        match self {
            Self::Ordinality(name) => call("ordinality", [name.node()]),
            Self::Column(name, spec) => {
                let (path, rest) = spec.nodes();
                let mut l = vec![name.node(), Node::name(spec.head()), path];
                l.extend(rest);
                call("column", l)
            }
            Self::Nested(path, columns) => {
                let mut l = vec![Node::Text(path.to_string())];
                l.extend(nodes(columns));
                call("nested", l)
            }
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match head(n)? {
            ("ordinality", [name]) => Self::Ordinality(String::read(name)?),
            ("column", [name, Node::Name(h), p, rest @ ..]) => {
                Self::Column(String::read(name)?, JsonSpec::read(h, p, rest)?)
            }
            ("nested", [Node::Text(p), columns @ ..]) => Self::Nested(
                path::Path::parse(p).map_err(|_| IrError::Shape)?,
                all(columns)?,
            ),
            _ => return Err(IrError::Shape),
        })
    }
}

impl Ir for JsonTable {
    fn node(&self) -> Node {
        let mut l = vec![
            self.of.node(),
            Node::Text(self.path.to_string()),
            call("passing", nodes(&self.passing)),
            Node::name(if self.error { "error" } else { "empty" }),
        ];
        l.extend(nodes(&self.columns));
        list(l)
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match items(n)? {
            [of, Node::Text(p), vars, error, columns @ ..] => Ok(Self {
                of: Expr::read(of)?,
                path: path::Path::parse(p).map_err(|_| IrError::Shape)?,
                passing: passing(vars)?,
                error: one_of(error, |s| match s {
                    "error" => Some(true),
                    "empty" => Some(false),
                    _ => None,
                })?,
                columns: all(columns)?,
            }),
            _ => Err(IrError::Shape),
        }
    }
}

fn names(l: &[String]) -> Node {
    list(nodes(l))
}

fn read_names(n: &Node) -> Result<Vec<String>, IrError> {
    all(items(n)?)
}

fn count(n: &Node) -> Result<u32, IrError> {
    match n {
        Node::Int(i) => u32::try_from(*i).map_err(|_| IrError::Shape),
        _ => Err(IrError::Shape),
    }
}

impl Ir for Label {
    fn node(&self) -> Node {
        match &self.properties {
            None => call("label", [self.name.node(), Node::name("all")]),
            Some(p) => call("label", [self.name.node(), call("properties", nodes(p))]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("label", [name, p]) = head(n)? else {
            return Err(IrError::Shape);
        };
        let properties = match p {
            Node::Name(a) if a == "all" => None,
            _ => match head(p)? {
                ("properties", l) => Some(all(l)?),
                _ => return Err(IrError::Shape),
            },
        };
        Ok(Self {
            name: String::read(name)?,
            properties,
        })
    }
}

impl Ir for End {
    fn node(&self) -> Node {
        list([
            names(&self.columns),
            self.vertex.node(),
            names(&self.references),
        ])
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let [columns, vertex, references] = items(n)? else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            columns: read_names(columns)?,
            vertex: String::read(vertex)?,
            references: read_names(references)?,
        })
    }
}

impl Ir for ElementTable {
    fn node(&self) -> Node {
        let ends = self
            .ends
            .as_ref()
            .map_or(Node::Null, |(a, b)| list([a.node(), b.node()]));
        call(
            "element",
            [
                self.table.node(),
                self.alias.node(),
                names(&self.key),
                list(nodes(&self.labels)),
                ends,
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("element", [table, alias, key, labels, ends]) = head(n)? else {
            return Err(IrError::Shape);
        };
        let ends = match ends {
            Node::Null => None,
            _ => match items(ends)? {
                [a, b] => Some((End::read(a)?, End::read(b)?)),
                _ => return Err(IrError::Shape),
            },
        };
        Ok(Self {
            table: Table::read(table)?,
            alias: String::read(alias)?,
            key: read_names(key)?,
            labels: all(items(labels)?)?,
            ends,
        })
    }
}

impl Ir for Graph {
    fn node(&self) -> Node {
        call(
            "create-graph",
            [
                self.name.node(),
                list(nodes(&self.vertices)),
                list(nodes(&self.edges)),
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-graph", [name, vertices, edges]) = head(n)? else {
            return Err(IrError::Shape);
        };
        let vertices: Vec<ElementTable> = all(items(vertices)?)?;
        let edges: Vec<ElementTable> = all(items(edges)?)?;
        if vertices.is_empty()
            || vertices
                .iter()
                .any(|v| v.ends.is_some() || v.labels.is_empty())
            || edges
                .iter()
                .any(|e| e.ends.is_none() || e.labels.is_empty())
        {
            return Err(IrError::Shape);
        }
        Ok(Self {
            name: Table::read(name)?,
            vertices,
            edges,
        })
    }
}

impl LabelExpr {
    fn node(&self) -> Node {
        match self {
            Self::Any => Node::Null,
            Self::Label(l) => call("is", [l.node()]),
            Self::Not(e) => call("not", [e.node()]),
            Self::And(a, b) => call("and", [a.node(), b.node()]),
            Self::Or(a, b) => call("or", [a.node(), b.node()]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        if *n == Node::Null {
            return Ok(Self::Any);
        }
        let boxed = |n: &Node| Self::read(n).map(Box::new);
        Ok(match head(n)? {
            ("is", [l]) => Self::Label(String::read(l)?),
            ("not", [e]) => Self::Not(boxed(e)?),
            ("and", [a, b]) => Self::And(boxed(a)?, boxed(b)?),
            ("or", [a, b]) => Self::Or(boxed(a)?, boxed(b)?),
            _ => return Err(IrError::Shape),
        })
    }
}

impl PathMode {
    /// Its name in the IR.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Walk => "walk",
            Self::Trail => "trail",
            Self::Acyclic => "acyclic",
            Self::Simple => "simple",
        }
    }

    fn named(s: &str) -> Option<Self> {
        [Self::Walk, Self::Trail, Self::Acyclic, Self::Simple]
            .into_iter()
            .find(|m| m.name() == s)
    }
}

impl Direction {
    /// Its name in the IR.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Left => "left",
            Self::Any => "any",
        }
    }

    fn named(s: &str) -> Option<Self> {
        [Self::Right, Self::Left, Self::Any]
            .into_iter()
            .find(|m| m.name() == s)
    }
}

impl Ir for ElementPattern {
    fn node(&self) -> Node {
        let name = self.name.as_ref().map_or(Node::Null, String::node);
        let mut l = vec![name, self.label.node(), self.filter.node()];
        match self.edge {
            None => call("vertex", l),
            Some((d, lo, hi)) => {
                l.extend([
                    Node::name(d.name()),
                    Node::Int(lo.into()),
                    Node::Int(hi.into()),
                ]);
                call("edge", l)
            }
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let (name, label, filter, edge) = match head(n)? {
            ("vertex", [name, label, filter]) => (name, label, filter, None),
            ("edge", [name, label, filter, d, lo, hi]) => {
                let (lo, hi) = (count(lo)?, count(hi)?);
                if lo > hi || hi == 0 || hi > MAX_REPEAT {
                    return Err(IrError::Shape);
                }
                (
                    name,
                    label,
                    filter,
                    Some((one_of(d, Direction::named)?, lo, hi)),
                )
            }
            _ => return Err(IrError::Shape),
        };
        Ok(Self {
            name: match name {
                Node::Null => None,
                n => Some(String::read(n)?),
            },
            label: LabelExpr::read(label)?,
            filter: Expr::read(filter)?,
            edge,
        })
    }
}

impl Ir for PathPattern {
    fn node(&self) -> Node {
        call(
            "path",
            core::iter::once(Node::name(self.mode.name())).chain(nodes(&self.elements)),
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("path", [mode, elements @ ..]) = head(n)? else {
            return Err(IrError::Shape);
        };
        let elements: Vec<ElementPattern> = all(elements)?;
        // A vertex, then an edge and a vertex, in turn.
        let alternates = elements
            .iter()
            .enumerate()
            .all(|(i, e)| e.edge.is_some() == (i % 2 == 1));
        if elements.len().is_multiple_of(2) || !alternates {
            return Err(IrError::Shape);
        }
        Ok(Self {
            mode: one_of(mode, PathMode::named)?,
            elements,
        })
    }
}

impl Ir for GraphTable {
    fn node(&self) -> Node {
        list([
            self.graph.node(),
            list(nodes(&self.paths)),
            self.filter.node(),
            list(nodes(&self.columns)),
        ])
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let [graph, paths, filter, columns] = items(n)? else {
            return Err(IrError::Shape);
        };
        let paths: Vec<PathPattern> = all(items(paths)?)?;
        let columns: Vec<Named> = all(items(columns)?)?;
        if paths.is_empty() || columns.is_empty() {
            return Err(IrError::Shape);
        }
        Ok(Self {
            graph: Table::read(graph)?,
            paths,
            filter: Expr::read(filter)?,
            columns,
        })
    }
}

impl Ir for Named {
    fn node(&self) -> Node {
        list([self.0.node(), self.1.node()])
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match items(n)? {
            [name, e] => Ok((String::read(name)?, Expr::read(e)?)),
            _ => Err(IrError::Shape),
        }
    }
}

impl Ir for Query {
    fn node(&self) -> Node {
        call("select", nodes(&self.0))
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match head(n)? {
            ("select", steps) => Ok(Self(all(steps)?)),
            _ => Err(IrError::Shape),
        }
    }
}

impl Ir for Step {
    fn node(&self) -> Node {
        let int = |n: u64| Node::Int(i64::try_from(n).unwrap_or(i64::MAX));
        match self {
            Self::Scan(t, name) => call("scan", [t.node(), name.node()]),
            Self::Values(names, rows) => {
                let rows = rows.iter().map(|r| list(nodes(r)));
                call("values", core::iter::once(list(nodes(names))).chain(rows))
            }
            Self::From(q, name) => call("from", [q.node(), name.node()]),
            Self::Join(kind, q, on) => call("join", [Node::name(kind.name()), q.node(), on.node()]),
            Self::Filter(e) => call("filter", [e.node()]),
            Self::Group(keys, folds) => {
                let folds = folds
                    .iter()
                    .map(|(name, a)| list(core::iter::once(name.node()).chain(a.nodes())));
                call("group", core::iter::once(list(nodes(keys))).chain(folds))
            }
            Self::Window(w) => call("window", w.iter().map(|(name, w)| w.node(name))),
            Self::GapFill(f) => call(
                "gap-fill",
                [
                    f.bucket.node(),
                    list(nodes(&f.partition)),
                    f.width.node(),
                    f.start.node(),
                    f.finish.node(),
                ],
            ),
            Self::Project(items) => call("project", nodes(items)),
            Self::Distinct => call("distinct", []),
            Self::Sort(by) => call("sort", by.iter().map(Order::node)),
            Self::Limit(n, skip) => call("limit", [n.map_or(Node::Null, int), int(*skip)]),
            Self::Union(q) => call("union", [q.node()]),
            Self::JoinUsing(kind, q, columns) => call(
                "join-using",
                [Node::name(kind.name()), q.node(), list(nodes(columns))],
            ),
            Self::JoinNatural(kind, q) => call("join-natural", [Node::name(kind.name()), q.node()]),
            Self::Intersect(q, all) => call("intersect", [q.node(), Node::name(every(*all))]),
            Self::Except(q, all) => call("except", [q.node(), Node::name(every(*all))]),
            Self::Rename(names) => call("rename", nodes(names)),
            Self::Graph(t, name) => call("graph-table", [name.node(), t.node()]),
            Self::JsonTable(t, name, left) => {
                let mut l = vec![
                    name.node(),
                    Node::name(if *left { "left" } else { "inner" }),
                ];
                if let Node::List(items) = t.node() {
                    l.extend(items);
                }
                call("json-table", l)
            }
            Self::Recursive(r, name) => call(
                "recursive",
                [
                    r.name.node(),
                    list(nodes(&r.columns)),
                    Node::name(every(r.all)),
                    r.base.node(),
                    r.step.node(),
                    name.node(),
                ],
            ),
            Self::Work(of, name) => call("work", [of.node(), name.node()]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let query = |q: &Node| Query::read(q).map(Box::new);
        let int = |n: &Node| match n {
            Node::Int(n) => u64::try_from(*n).map_err(|_| IrError::Shape),
            _ => Err(IrError::Shape),
        };
        Ok(match head(n)? {
            ("scan", [t, name]) => Self::Scan(Table::read(t)?, String::read(name)?),
            ("values", [names, rows @ ..]) => {
                let rows = rows.iter().map(|r| all(items(r)?));
                Self::Values(all(items(names)?)?, rows.collect::<Result<_, _>>()?)
            }
            ("from", [q, name]) => Self::From(query(q)?, String::read(name)?),
            ("join", [kind, q, on]) => {
                Self::Join(one_of(kind, Join::named)?, query(q)?, Expr::read(on)?)
            }
            ("filter", [e]) => Self::Filter(Expr::read(e)?),
            ("group", [keys, folds @ ..]) => {
                let folds = folds.iter().map(|f| match items(f)? {
                    [name, head, args @ ..] => {
                        let a = Aggregate::read(head, args)?;
                        if a.fold.window_only() {
                            return Err(IrError::Shape);
                        }
                        Ok((String::read(name)?, a))
                    }
                    _ => Err(IrError::Shape),
                });
                Self::Group(all(items(keys)?)?, folds.collect::<Result<_, _>>()?)
            }
            ("window", w) => Self::Window(w.iter().map(Window::read).collect::<Result<_, _>>()?),
            ("gap-fill", [bucket, partition, width, start, finish]) => {
                Self::GapFill(Box::new(GapFill {
                    bucket: String::read(bucket)?,
                    partition: all(items(partition)?)?,
                    width: Expr::read(width)?,
                    start: Expr::read(start)?,
                    finish: Expr::read(finish)?,
                }))
            }
            ("project", list) => Self::Project(all(list)?),
            ("distinct", []) => Self::Distinct,
            ("sort", by) => Self::Sort(by.iter().map(Order::read).collect::<Result<_, _>>()?),
            ("limit", [Node::Null, skip]) => Self::Limit(None, int(skip)?),
            ("limit", [n, skip]) => Self::Limit(Some(int(n)?), int(skip)?),
            ("union", [q]) => Self::Union(query(q)?),
            ("join-using", [kind, q, columns]) => {
                Self::JoinUsing(one_of(kind, Join::named)?, query(q)?, all(items(columns)?)?)
            }
            ("join-natural", [kind, q]) => Self::JoinNatural(one_of(kind, Join::named)?, query(q)?),
            ("intersect", [q, a]) => Self::Intersect(query(q)?, one_of(a, every_named)?),
            ("except", [q, a]) => Self::Except(query(q)?, one_of(a, every_named)?),
            ("rename", names) => Self::Rename(all(names)?),
            ("graph-table", [name, t]) => {
                Self::Graph(Box::new(GraphTable::read(t)?), String::read(name)?)
            }
            ("json-table", [name, left, table @ ..]) => Self::JsonTable(
                Box::new(JsonTable::read(&list(table.iter().cloned()))?),
                String::read(name)?,
                one_of(left, |s| match s {
                    "left" => Some(true),
                    "inner" => Some(false),
                    _ => None,
                })?,
            ),
            ("recursive", [name, columns, a, base, step, alias]) => Self::Recursive(
                Box::new(Recursive {
                    name: String::read(name)?,
                    columns: all(items(columns)?)?,
                    all: one_of(a, every_named)?,
                    base: Query::read(base)?,
                    step: Query::read(step)?,
                }),
                String::read(alias)?,
            ),
            ("work", [of, name]) => Self::Work(String::read(of)?, String::read(name)?),
            _ => return Err(IrError::Shape),
        })
    }
}

impl Ir for Column {
    fn node(&self) -> Node {
        let null = self.nullable.then(|| Node::name("nullable"));
        let default = self.default.as_ref().map(|e| call("default", [e.node()]));
        list(
            [self.name.node(), self.ty.node()]
                .into_iter()
                .chain(null)
                .chain(default),
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let [name, ty, rest @ ..] = items(n)? else {
            return Err(IrError::Shape);
        };
        let (nullable, rest) = match rest {
            [Node::Name(s), rest @ ..] if s == "nullable" => (true, rest),
            rest => (false, rest),
        };
        let default = match rest {
            [] => None,
            [d] => match head(d)? {
                ("default", [e]) => Some(Expr::read(e)?),
                _ => return Err(IrError::Shape),
            },
            _ => return Err(IrError::Shape),
        };
        Ok(Self {
            name: String::read(name)?,
            ty: Type::read(ty)?,
            nullable,
            default,
        })
    }
}

impl Ir for Reference {
    fn node(&self) -> Node {
        call(
            "references",
            [
                list(nodes(&self.columns)),
                self.table.node(),
                list(nodes(&self.to)),
                Node::name(self.on_delete.name()),
                Node::name(self.on_update.name()),
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("references", [columns, table, to, on_delete, on_update]) = head(n)? else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            columns: all(items(columns)?)?,
            table: Table::read(table)?,
            to: all(items(to)?)?,
            on_delete: one_of(on_delete, RefAction::named)?,
            on_update: one_of(on_update, RefAction::named)?,
        })
    }
}

impl Ir for Conflict {
    fn node(&self) -> Node {
        let target = list(nodes(&self.target));
        match &self.update {
            None => call("on-conflict", [target, Node::name("nothing")]),
            Some((set, filter)) => call(
                "on-conflict",
                [target, call("update", [list(nodes(set)), filter.node()])],
            ),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("on-conflict", [target, action]) = head(n)? else {
            return Err(IrError::Shape);
        };
        let update = match action {
            Node::Name(s) if s == "nothing" => None,
            _ => match head(action)? {
                ("update", [set, filter]) => Some((all(items(set)?)?, Expr::read(filter)?)),
                _ => return Err(IrError::Shape),
            },
        };
        Ok(Self {
            target: all(items(target)?)?,
            update,
        })
    }
}

impl Ir for Alter {
    fn node(&self) -> Node {
        match self {
            Self::AddColumn(c) => call("add-column", [c.node()]),
            Self::DropColumn(c) => call("drop-column", [c.node()]),
            Self::RenameColumn(a, b) => call("rename-column", [a.node(), b.node()]),
            Self::RenameTo(t) => call("rename-to", [t.node()]),
            Self::SetDefault(c, e) => call(
                "set-default",
                [c.node()].into_iter().chain(e.as_ref().map(Ir::node)),
            ),
            Self::DropNotNull(c) => call("drop-not-null", [c.node()]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match head(n)? {
            ("add-column", [c]) => Self::AddColumn(Column::read(c)?),
            ("drop-column", [c]) => Self::DropColumn(String::read(c)?),
            ("rename-column", [a, b]) => Self::RenameColumn(String::read(a)?, String::read(b)?),
            ("rename-to", [t]) => Self::RenameTo(String::read(t)?),
            ("set-default", [c]) => Self::SetDefault(String::read(c)?, None),
            ("set-default", [c, e]) => Self::SetDefault(String::read(c)?, Some(Expr::read(e)?)),
            ("drop-not-null", [c]) => Self::DropNotNull(String::read(c)?),
            _ => return Err(IrError::Shape),
        })
    }
}

impl Ir for Seal {
    fn node(&self) -> Node {
        match self {
            Self::By(columns) => call("by", nodes(columns)),
            Self::Subject(s) => {
                let s = s.iter().flat_map(|(c, k)| core::iter::once(c).chain(k));
                call("subject", s.map(Ir::node))
            }
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match head(n)? {
            ("subject", []) => Self::Subject(None),
            ("subject", [c]) => Self::Subject(Some((String::read(c)?, None))),
            ("subject", [c, k]) => Self::Subject(Some((String::read(c)?, Some(String::read(k)?)))),
            ("by", columns) => Self::By(all(columns)?),
            _ => return Err(IrError::Shape),
        })
    }
}

impl Ir for Schema {
    fn node(&self) -> Node {
        let retention = self.retention.map(|n| Node::Int(n.into()));
        let parts = [
            self.table.node(),
            list(nodes(&self.columns)),
            call("key", nodes(&self.key)),
            call("check", nodes(&self.checks)),
            call("sealed", nodes(&self.sealed)),
            call(
                "subject",
                self.subject.iter().chain(&self.subject_kind).map(Ir::node),
            ),
        ];
        let retention = retention.map(|n| call("retention", [n]));
        let time = self.time.iter().map(Ir::node);
        let unique = self.unique.iter().map(|u| call("unique", nodes(u)));
        let references = self.references.iter().map(Ir::node);
        call(
            "create-table",
            parts
                .into_iter()
                .chain(retention)
                .chain(time)
                .chain(unique)
                .chain(references),
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-table", [table, columns, key, checks, sealed, subject, rest @ ..]) = head(n)?
        else {
            return Err(IrError::Shape);
        };
        let part = |name: &str, n| match head(n)? {
            (h, args) if h == name => Ok(args),
            _ => Err(IrError::Shape),
        };
        let out = Self {
            table: Table::read(table)?,
            columns: all(items(columns)?)?,
            key: all(part("key", key)?)?,
            checks: all(part("check", checks)?)?,
            sealed: all(part("sealed", sealed)?)?,
            subject: match part("subject", subject)? {
                [] => None,
                [s, ..] => Some(String::read(s)?),
            },
            subject_kind: match part("subject", subject)? {
                [] | [_] => None,
                [_, k] => Some(String::read(k)?),
                _ => return Err(IrError::Shape),
            },
            retention: match rest.first().map(head).transpose()? {
                Some(("retention", [Node::Int(n)])) if *n > 0 => {
                    Some(u32::try_from(*n).map_err(|_| IrError::Shape)?)
                }
                Some(("retention", _)) => return Err(IrError::Shape),
                _ => None,
            },
            time: rest
                .iter()
                .find(|n| matches!(head(n), Ok(("time-series", _))))
                .map(TimeSeries::read)
                .transpose()?,
            unique: rest
                .iter()
                .filter(|n| matches!(head(n), Ok(("unique", _))))
                .map(|n| all(part("unique", n)?))
                .collect::<Result<_, _>>()?,
            references: rest
                .iter()
                .filter(|n| matches!(head(n), Ok(("references", _))))
                .map(Reference::read)
                .collect::<Result<_, _>>()?,
        };
        // The optional parts are in their order, and there are no others.
        if out.node() != *n {
            return Err(IrError::Shape);
        }
        Ok(out)
    }
}

fn texts(l: &[String]) -> Node {
    list(l.iter().map(|s| Node::Text(s.clone())))
}

fn read_texts(n: &Node) -> Result<Vec<String>, IrError> {
    let read = |n: &Node| match n {
        Node::Text(s) => Ok(s.clone()),
        _ => Err(IrError::Shape),
    };
    items(n)?.iter().map(read).collect()
}

impl Ir for Capabilities {
    fn node(&self) -> Node {
        call(
            "may",
            [texts(&self.read), texts(&self.write), texts(&self.net)],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("may", [read, write, net]) = head(n)? else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            read: read_texts(read)?,
            write: read_texts(write)?,
            net: read_texts(net)?,
        })
    }
}

impl Ir for Extension {
    fn node(&self) -> Node {
        call(
            "create-extension",
            [
                self.name.node(),
                Node::Bytes(self.module.clone()),
                Node::Bytes(self.author.clone()),
                Node::Bytes(self.signature.clone()),
                self.may.node(),
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let (
            "create-extension",
            [
                name,
                Node::Bytes(module),
                Node::Bytes(author),
                Node::Bytes(signature),
                may,
            ],
        ) = head(n)?
        else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            name: Table::read(name)?,
            module: module.clone(),
            author: author.clone(),
            signature: signature.clone(),
            may: Capabilities::read(may)?,
        })
    }
}

impl Ir for Function {
    fn node(&self) -> Node {
        call(
            "create-function",
            [
                self.name.node(),
                list(nodes(&self.params)),
                self.returns.node(),
                self.extension.node(),
                Node::Text(self.export.clone()),
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-function", [name, params, returns, extension, Node::Text(export)]) = head(n)?
        else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            name: Table::read(name)?,
            params: all(items(params)?)?,
            returns: Type::read(returns)?,
            extension: Table::read(extension)?,
            export: export.clone(),
        })
    }
}

impl Ir for Trigger {
    fn node(&self) -> Node {
        call(
            "create-trigger",
            [
                self.name.node(),
                self.table.node(),
                list(self.on.iter().map(|a| Node::name(a.name()))),
                self.extension.node(),
                Node::Text(self.export.clone()),
            ],
        )
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-trigger", [name, table, on, extension, Node::Text(export)]) = head(n)? else {
            return Err(IrError::Shape);
        };
        let on: Vec<Action> = items(on)?
            .iter()
            .map(|a| one_of(a, Action::named))
            .collect::<Result<_, _>>()?;
        let fits = |a: &Action| matches!(a, Action::Insert | Action::Update | Action::Delete);
        if on.is_empty() || !on.iter().all(fits) {
            return Err(IrError::Shape);
        }
        Ok(Self {
            name: String::read(name)?,
            table: Table::read(table)?,
            on,
            extension: Table::read(extension)?,
            export: export.clone(),
        })
    }
}

impl Ir for Policy {
    fn node(&self) -> Node {
        let parts = [
            self.name.node(),
            self.table.node(),
            Node::name(self.action.name()),
            self.using.node(),
            Node::name(self.enforced.name()),
        ];
        call("create-policy", parts)
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-policy", [name, table, action, using, enforced]) = head(n)? else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            name: String::read(name)?,
            table: Table::read(table)?,
            action: one_of(action, Action::named)?,
            using: Expr::read(using)?,
            enforced: one_of(enforced, Enforced::named)?,
        })
    }
}

impl Ir for Statement {
    fn node(&self) -> Node {
        match self {
            Self::Select(q) => q.node(),
            Self::Insert(t, columns, rows, conflict) => {
                let conflict = conflict.as_ref().map(Conflict::node);
                let parts = [t.node(), list(nodes(columns)), rows.node()];
                call("insert", parts.into_iter().chain(conflict))
            }
            Self::Update(t, set, filter) => {
                call("update", [t.node(), list(nodes(set)), filter.node()])
            }
            Self::Delete(t, filter) => call("delete", [t.node(), filter.node()]),
            Self::CreateKeyspace(name) => call("create-keyspace", [name.node()]),
            Self::CreateTable(s) => s.node(),
            Self::DropTable(t) => call("drop-table", [t.node()]),
            Self::CreatePartition(t, values, domain) => {
                let domain = domain.map(|d| Node::Bytes(d.to_vec()));
                let parts = [t.node(), list(nodes(values))];
                call("create-partition", parts.into_iter().chain(domain))
            }
            Self::CreatePolicy(p) => p.node(),
            Self::CreateIndex(i) => {
                let unique = i.unique.then(|| Node::name("unique"));
                let using = i.using.as_ref().map(Ir::node);
                let parts = [i.name.node(), i.table.node(), list(nodes(&i.keys))];
                call("create-index", parts.into_iter().chain(unique).chain(using))
            }
            Self::Returning(s, items) => call("returning", [s.node(), list(nodes(items))]),
            Self::CreateView(v) => call(
                "create-view",
                [v.table.node(), list(nodes(&v.columns)), v.query.node()],
            ),
            Self::DropView(t) => call("drop-view", [t.node()]),
            Self::CreateGraph(g) => g.node(),
            Self::DropGraph(t) => call("drop-graph", [t.node()]),
            Self::DropKeyspace(name) => call("drop-keyspace", [name.node()]),
            Self::DropIndex(t) => call("drop-index", [t.node()]),
            Self::DropPolicy(name, t) => call("drop-policy", [name.node(), t.node()]),
            Self::AlterTable(t, a) => call("alter-table", [t.node(), a.node()]),
            Self::Quietly(s) => call("quietly", [s.node()]),
            Self::Seal(t, seal) => call("seal", [t.node(), seal.node()]),
            Self::Resealed(t) => call("resealed", [t.node()]),
            Self::CreateExtension(e) => e.node(),
            Self::DropExtension(t) => call("drop-extension", [t.node()]),
            Self::CreateFunction(f) => f.node(),
            Self::DropFunction(t) => call("drop-function", [t.node()]),
            Self::CreateTrigger(t) => t.node(),
            Self::DropTrigger(name, t) => call("drop-trigger", [name.node(), t.node()]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match head(n)? {
            ("select", _) => Self::Select(Query::read(n)?),
            ("insert", [t, columns, rows, conflict @ ..]) => Self::Insert(
                Table::read(t)?,
                all(items(columns)?)?,
                Query::read(rows)?,
                match conflict {
                    [] => None,
                    [c] => Some(Conflict::read(c)?),
                    _ => return Err(IrError::Shape),
                },
            ),
            ("update", [t, set, filter]) => {
                Self::Update(Table::read(t)?, all(items(set)?)?, Expr::read(filter)?)
            }
            ("delete", [t, filter]) => Self::Delete(Table::read(t)?, Expr::read(filter)?),
            ("create-keyspace", [name]) => Self::CreateKeyspace(String::read(name)?),
            ("create-table", _) => Self::CreateTable(Schema::read(n)?),
            ("drop-table", [t]) => Self::DropTable(Table::read(t)?),
            ("create-partition", [t, values]) => {
                Self::CreatePartition(Table::read(t)?, all(items(values)?)?, None)
            }
            ("create-partition", [t, values, Node::Bytes(domain)]) => {
                let domain = domain.as_slice().try_into().map_err(|_| IrError::Shape)?;
                Self::CreatePartition(Table::read(t)?, all(items(values)?)?, Some(domain))
            }
            ("create-policy", _) => Self::CreatePolicy(Policy::read(n)?),
            ("create-index", [name, t, columns, rest @ ..]) => {
                let (unique, using) = match rest {
                    [] => (false, None),
                    [Node::Name(u)] if u == "unique" => (true, None),
                    [h] => (false, Some(Hnsw::read(h)?)),
                    _ => return Err(IrError::Shape),
                };
                Self::CreateIndex(Index {
                    name: String::read(name)?,
                    table: Table::read(t)?,
                    keys: all(items(columns)?)?,
                    unique,
                    using,
                })
            }
            ("returning", [s, list]) => {
                let s = Self::read(s)?;
                if !matches!(s, Self::Insert(..) | Self::Update(..) | Self::Delete(..)) {
                    return Err(IrError::Shape);
                }
                Self::Returning(Box::new(s), all(items(list)?)?)
            }
            ("create-view", [t, columns, q]) => Self::CreateView(View {
                table: Table::read(t)?,
                columns: all(items(columns)?)?,
                query: Query::read(q)?,
            }),
            ("drop-view", [t]) => Self::DropView(Table::read(t)?),
            ("create-graph", _) => Self::CreateGraph(Graph::read(n)?),
            ("drop-graph", [t]) => Self::DropGraph(Table::read(t)?),
            ("drop-keyspace", [name]) => Self::DropKeyspace(String::read(name)?),
            ("drop-index", [t]) => Self::DropIndex(Table::read(t)?),
            ("drop-policy", [name, t]) => Self::DropPolicy(String::read(name)?, Table::read(t)?),
            ("alter-table", [t, a]) => Self::AlterTable(Table::read(t)?, Alter::read(a)?),
            ("quietly", [s]) => {
                let s = Self::read(s)?;
                let fits = matches!(
                    s,
                    Self::CreateKeyspace(_)
                        | Self::CreateTable(_)
                        | Self::CreateIndex(_)
                        | Self::CreateView(_)
                        | Self::CreateGraph(_)
                        | Self::DropTable(_)
                        | Self::DropView(_)
                        | Self::DropGraph(_)
                        | Self::DropKeyspace(_)
                        | Self::DropIndex(_)
                        | Self::DropPolicy(..)
                        | Self::CreateFunction(_)
                        | Self::CreateTrigger(_)
                        | Self::DropExtension(_)
                        | Self::DropFunction(_)
                        | Self::DropTrigger(..)
                );
                if !fits {
                    return Err(IrError::Shape);
                }
                Self::Quietly(Box::new(s))
            }
            ("seal", [t, seal]) => Self::Seal(Table::read(t)?, Seal::read(seal)?),
            ("resealed", [t]) => Self::Resealed(Table::read(t)?),
            ("create-extension", _) => Self::CreateExtension(Extension::read(n)?),
            ("drop-extension", [t]) => Self::DropExtension(Table::read(t)?),
            ("create-function", _) => Self::CreateFunction(Function::read(n)?),
            ("drop-function", [t]) => Self::DropFunction(Table::read(t)?),
            ("create-trigger", _) => Self::CreateTrigger(Trigger::read(n)?),
            ("drop-trigger", [name, t]) => Self::DropTrigger(String::read(name)?, Table::read(t)?),
            _ => return Err(IrError::Shape),
        })
    }
}
