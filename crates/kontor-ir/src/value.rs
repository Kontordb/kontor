//! Values beyond the plain ones: exact decimals, floating-point numbers,
//! dates and times, intervals and arrays (spec doc 17, W1). Text forms follow
//! PostgreSQL's, so that results can be compared with it (D-58 in doc 06 §5).

use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::fmt::Write as _;

use crate::{Json, Type, Value};

/// Why a value cannot be made or converted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ValueError {
    /// The types do not go together.
    Type,
    /// The result does not fit.
    Range,
    /// Text is not in the form the type needs.
    Format,
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for ValueError {}

/// Microseconds in a second, a minute, an hour and a day.
pub const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
/// Microseconds in a day.
pub const DAY: i64 = 24 * HOUR;

fn ten(n: u32) -> Option<i128> {
    10i128.checked_pow(n)
}

/// The most digits a decimal has.
pub const PRECISION: u8 = 38;

/// An exact decimal number: a whole number of at most 38 digits, and how
/// many of them come after the point. 1.5 and 1.50 are equal, but print
/// differently.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Decimal {
    m: i128,
    scale: u8,
}

impl Decimal {
    /// `m / 10^scale`, if `m` has at most 38 digits and `scale` is at most 38.
    pub fn new(m: i128, scale: u8) -> Option<Self> {
        let limit = ten(u32::from(PRECISION))?;
        (m.unsigned_abs() < limit.unsigned_abs() && scale <= PRECISION).then_some(Self { m, scale })
    }

    /// A whole number.
    pub fn from_int(n: i64) -> Self {
        Self {
            m: i128::from(n),
            scale: 0,
        }
    }

    /// The digits, as a whole number.
    pub const fn mantissa(self) -> i128 {
        self.m
    }

    /// How many digits come after the point.
    pub const fn scale(self) -> u8 {
        self.scale
    }

    /// Reads `[+-]digits[.digits][e[+-]digits]`.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (neg, s) = match s.as_bytes().first() {
            Some(b'-') => (true, s.get(1..)?),
            Some(b'+') => (false, s.get(1..)?),
            _ => (false, s),
        };
        let (number, exp) = match s.find(['e', 'E']) {
            Some(i) => (
                s.get(..i)?,
                s.get(i.checked_add(1)?..)?.parse::<i32>().ok()?,
            ),
            None => (s, 0),
        };
        let (whole, frac) = number.split_once('.').unwrap_or((number, ""));
        let digits = whole.bytes().chain(frac.bytes());
        if whole.is_empty() && frac.is_empty()
            || !whole
                .bytes()
                .chain(frac.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let mut m: i128 = 0;
        for d in digits.skip_while(|d| *d == b'0') {
            m = m
                .checked_mul(10)?
                .checked_add(i128::from(d.checked_sub(b'0')?))?;
        }
        let scale = i32::try_from(frac.len()).ok()?.checked_sub(exp)?;
        let (m, scale) = if scale < 0 {
            (m.checked_mul(ten(scale.unsigned_abs())?)?, 0)
        } else {
            (m, scale)
        };
        let m = if neg { m.checked_neg()? } else { m };
        Self::new(m, u8::try_from(scale).ok()?)
    }

    /// The same number with `scale` digits after the point, rounded half away
    /// from zero.
    pub fn rescale(self, scale: u8) -> Option<Self> {
        let m = match scale.cmp(&self.scale) {
            Ordering::Equal => self.m,
            Ordering::Greater => self
                .m
                .checked_mul(ten(u32::from(scale.checked_sub(self.scale)?))?)?,
            Ordering::Less => round_div(self.m, ten(u32::from(self.scale.checked_sub(scale)?))?)?,
        };
        Self::new(m, scale)
    }

    /// The same number with trailing zeros after the point removed.
    pub fn trim(self) -> Self {
        let mut d = self;
        while d.scale > 0 && d.m.checked_rem(10) == Some(0) {
            d.m = d.m.checked_div(10).unwrap_or(d.m);
            d.scale = d.scale.saturating_sub(1);
        }
        d
    }

    /// Whether it has at most `precision` digits, `scale` of them after the
    /// point, once rounded to `scale`; and that number.
    pub fn fit(self, precision: u8, scale: u8) -> Option<Self> {
        let d = self.rescale(scale)?;
        (d.m.unsigned_abs() < ten(u32::from(precision))?.unsigned_abs()).then_some(d)
    }

    /// The digits without trailing zeros, whether it is negative, and where
    /// the point goes: the number is `0.digits * 10^exponent`. None for zero.
    pub fn digits(self) -> Option<(bool, Vec<u8>, i32)> {
        if self.m == 0 {
            return None;
        }
        let mut digits: Vec<u8> = self
            .m
            .unsigned_abs()
            .to_string()
            .bytes()
            .map(|b| b.saturating_sub(b'0'))
            .collect();
        let exponent = i32::try_from(digits.len())
            .ok()?
            .checked_sub(i32::from(self.scale))?;
        while digits.last() == Some(&0) {
            digits.pop();
        }
        Some((self.m < 0, digits, exponent))
    }

    /// The number `0.digits * 10^exponent`, with `scale` digits after the
    /// point.
    pub fn from_digits(neg: bool, digits: &[u8], exponent: i32, scale: u8) -> Option<Self> {
        let mut m: i128 = 0;
        for d in digits {
            if *d > 9 {
                return None;
            }
            m = m.checked_mul(10)?.checked_add(i128::from(*d))?;
        }
        // Digits after the point that `digits` leaves out.
        let shift = i32::from(scale)
            .checked_sub(i32::try_from(digits.len()).ok()?)?
            .checked_add(exponent)?;
        let m = m.checked_mul(ten(u32::try_from(shift).ok()?)?)?;
        Self::new(if neg { m.checked_neg()? } else { m }, scale)
    }

    /// Compares the numbers.
    pub fn cmp_value(self, other: Self) -> Ordering {
        let sign = |d: Self| d.m.signum();
        match sign(self).cmp(&sign(other)) {
            Ordering::Equal => {}
            o => return o,
        }
        let (Some((neg, a, ea)), Some((_, b, eb))) = (self.digits(), other.digits()) else {
            return Ordering::Equal;
        };
        let o = ea.cmp(&eb).then_with(|| a.cmp(&b));
        if neg { o.reverse() } else { o }
    }

    fn align(self, other: Self) -> Option<(i128, i128, u8)> {
        let scale = self.scale.max(other.scale);
        Some((self.rescale(scale)?.m, other.rescale(scale)?.m, scale))
    }

    /// The sum.
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let (a, b, scale) = self.align(other)?;
        Self::new(a.checked_add(b)?, scale)
    }

    /// The difference.
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        let (a, b, scale) = self.align(other)?;
        Self::new(a.checked_sub(b)?, scale)
    }

    /// The product, with the digits after the point of both.
    pub fn checked_mul(self, other: Self) -> Option<Self> {
        Self::new(
            self.m.checked_mul(other.m)?,
            self.scale.checked_add(other.scale)?,
        )
    }

    /// The quotient, with as many digits after the point as PostgreSQL gives
    /// (`select_div_scale`): at least 16 significant ones. None when dividing
    /// by zero or when it does not fit.
    pub fn checked_div(self, other: Self) -> Option<Self> {
        if other.m == 0 {
            return None;
        }
        let (w1, f1) = self.weight();
        let (w2, f2) = other.weight();
        let mut q = w1.checked_sub(w2)?;
        if f1 <= f2 {
            q = q.checked_sub(1)?;
        }
        let rscale = 16i32
            .checked_sub(q.checked_mul(4)?)?
            .max(i32::from(self.scale))
            .max(i32::from(other.scale))
            .max(0);
        let rscale = u8::try_from(rscale).ok()?;
        // m1 / 10^s1 / (m2 / 10^s2) = m1 * 10^(s2 - s1) / m2.
        let shift = i32::from(rscale)
            .checked_sub(i32::from(self.scale))?
            .checked_add(i32::from(other.scale))?;
        let (n, d) = if shift >= 0 {
            (self.m.checked_mul(ten(shift.unsigned_abs())?)?, other.m)
        } else {
            (self.m, other.m.checked_mul(ten(shift.unsigned_abs())?)?)
        };
        Self::new(round_div(n, d)?, rscale)
    }

    /// The remainder of dividing towards zero, with the sign of `self`.
    pub fn checked_rem(self, other: Self) -> Option<Self> {
        let (a, b, scale) = self.align(other)?;
        Self::new(a.checked_rem(b)?, scale)
    }

    /// The number negated.
    pub fn checked_neg(self) -> Option<Self> {
        Self::new(self.m.checked_neg()?, self.scale)
    }

    /// PostgreSQL's weight and first digit, in base 10,000.
    fn weight(self) -> (i32, i32) {
        let Some((_, digits, exponent)) = self.digits() else {
            return (0, 0);
        };
        // The first digit is at 10^p.
        let p = exponent.saturating_sub(1);
        let weight = p.div_euclid(4);
        let first = p.rem_euclid(4).saturating_add(1);
        let mut n = 0i32;
        for i in 0..first {
            let d = usize::try_from(i).ok().and_then(|i| digits.get(i)).copied();
            n = n
                .saturating_mul(10)
                .saturating_add(i32::from(d.unwrap_or(0)));
        }
        (weight, n)
    }

    /// The whole part, towards zero, and what is left.
    pub fn split(self) -> Option<(i64, Self)> {
        let whole = self.m.checked_div(ten(u32::from(self.scale))?)?;
        let rest = Self::new(self.m.checked_rem(ten(u32::from(self.scale))?)?, self.scale)?;
        Some((i64::try_from(whole).ok()?, rest))
    }

    /// Rounded half away from zero, or cut towards zero, to `places` digits
    /// after the point, or to tens, hundreds and so on when it is negative.
    pub fn round_to(self, places: i32, cut: bool) -> Option<Self> {
        let by = |m: i128, div: i128| {
            if cut {
                m.checked_div(div)
            } else {
                round_div(m, div)
            }
        };
        if places >= 0 {
            let p = u8::try_from(places.min(i32::from(PRECISION))).ok()?;
            if p >= self.scale {
                return self.rescale(p);
            }
            let m = by(self.m, ten(u32::from(self.scale.checked_sub(p)?))?)?;
            return Self::new(m, p);
        }
        let k = places.unsigned_abs();
        // Beyond 38 digits, every number rounds to zero.
        let Some(div) = u32::from(self.scale).checked_add(k).and_then(ten) else {
            return Self::new(0, 0);
        };
        let q = by(self.m, div)?;
        if q == 0 {
            return Self::new(0, 0);
        }
        Self::new(q.checked_mul(ten(k)?)?, 0)
    }

    /// The least whole number not less than it, or with `up` false the
    /// greatest not greater.
    pub fn whole(self, up: bool) -> Option<Self> {
        let t = self.round_to(0, true)?;
        let o = self.cmp_value(t);
        let step = if up && o.is_gt() {
            1
        } else if !up && o.is_lt() {
            -1
        } else {
            0
        };
        Self::new(t.m.checked_add(step)?, 0)
    }

    /// The nearest whole number, half away from zero.
    pub fn round(self) -> Option<i64> {
        i64::try_from(self.rescale(0)?.m).ok()
    }

    /// The nearest floating-point number.
    pub fn to_f64(self) -> f64 {
        self.to_string().parse().unwrap_or(f64::NAN)
    }
}

/// `n / d`, rounded half away from zero.
fn round_div(n: i128, d: i128) -> Option<i128> {
    let q = n.checked_div(d)?;
    let r = n.checked_rem(d)?.unsigned_abs();
    let half = r >= d.unsigned_abs().checked_sub(r)?;
    if half && r != 0 {
        let away = if (n < 0) == (d < 0) { 1 } else { -1 };
        q.checked_add(away)
    } else {
        Some(q)
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = self.m.unsigned_abs().to_string();
        let scale = usize::from(self.scale);
        let padded = format!("{digits:0>width$}", width = scale.saturating_add(1));
        let (whole, frac) = padded.split_at(padded.len().saturating_sub(scale));
        if self.m < 0 {
            f.write_str("-")?;
        }
        f.write_str(whole)?;
        if !frac.is_empty() {
            write!(f, ".{frac}")?;
        }
        Ok(())
    }
}

/// A 64-bit floating-point number. -0 is 0, and there is one NaN, which is
/// equal to itself and greater than every other number, as in PostgreSQL.
#[derive(Clone, Copy, Debug)]
pub struct Float(f64);

impl Float {
    /// The number, made canonical.
    pub const fn new(x: f64) -> Self {
        if x.is_nan() {
            Self(f64::NAN)
        } else if x == 0.0 {
            Self(0.0)
        } else {
            Self(x)
        }
    }

    /// The number.
    pub const fn get(self) -> f64 {
        self.0
    }

    /// Bits that sort like the numbers.
    pub const fn key(self) -> u64 {
        let bits = self.0.to_bits();
        if bits >> 63 == 1 {
            !bits
        } else {
            bits | 1 << 63
        }
    }

    /// Reads the bits that [`Self::key`] gives.
    pub const fn from_key(key: u64) -> Self {
        let bits = if key >> 63 == 1 {
            key & !(1 << 63)
        } else {
            !key
        };
        Self::new(f64::from_bits(bits))
    }

    /// Reads a number, including `NaN`, `Infinity` and `-Infinity`.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let x = match s.to_ascii_lowercase().as_str() {
            "nan" => f64::NAN,
            "infinity" | "+infinity" | "inf" | "+inf" => f64::INFINITY,
            "-infinity" | "-inf" => f64::NEG_INFINITY,
            l if l.contains(['i', 'n']) => return None,
            _ => s.parse().ok()?,
        };
        Some(Self::new(x))
    }
}

impl PartialEq for Float {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Float {}

impl PartialOrd for Float {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Float {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl core::hash::Hash for Float {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

/// As PostgreSQL prints it: the shortest digits that read back the same, in
/// scientific notation below 1e-4 and from 1e15.
impl fmt::Display for Float {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let x = self.0;
        if x.is_nan() {
            return f.write_str("NaN");
        }
        if x.is_infinite() {
            return f.write_str(if x > 0.0 { "Infinity" } else { "-Infinity" });
        }
        shortest(f, &format!("{x:e}"), 15)
    }
}

/// The shortest digits that read back, as PostgreSQL prints a float: with an
/// exponent below 10^-4 or from 10^`upto`.
fn shortest(f: &mut fmt::Formatter<'_>, sci: &str, upto: i32) -> fmt::Result {
    {
        let sci = sci.to_string();
        let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
        let exp: i32 = exp.parse().unwrap_or(0);
        let (sign, mantissa) = match mantissa.strip_prefix('-') {
            Some(m) => ("-", m),
            None => ("", mantissa),
        };
        let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        f.write_str(sign)?;
        if !(-4..upto).contains(&exp) {
            let (first, rest) = digits.split_at(1.min(digits.len()));
            f.write_str(first)?;
            if !rest.is_empty() {
                write!(f, ".{rest}")?;
            }
            let s = if exp < 0 { '-' } else { '+' };
            return write!(f, "e{s}{:02}", exp.unsigned_abs());
        }
        let point = exp.saturating_add(1);
        if point <= 0 {
            let zeros = "0".repeat(usize::try_from(point.unsigned_abs()).unwrap_or(0));
            return write!(f, "0.{zeros}{digits}");
        }
        let point = usize::try_from(point).unwrap_or(0);
        if digits.len() <= point {
            write!(f, "{digits:0<point$}")
        } else {
            let (whole, frac) = digits.split_at(point);
            write!(f, "{whole}.{frac}")
        }
    }
}

/// Converts with the rounding of `as`, to the nearest number.
#[expect(
    clippy::as_conversions,
    reason = "i64 to f64 has no From; `as` rounds to the nearest, which is wanted"
)]
pub const fn int_to_f64(n: i64) -> f64 {
    n as f64
}

/// The nearest 32-bit float, or an infinite one.
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "rounding to the nearest float is what a vector's elements do"
)]
pub const fn to_f32(x: f64) -> f32 {
    x as f32
}

/// The whole part of a number. `core` has no `f64::trunc`.
#[expect(
    clippy::as_conversions,
    reason = "below 2^52 the number fits in i64, and `as` cuts off the fraction"
)]
pub fn trunc(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4_503_599_627_370_496.0 {
        x
    } else {
        x as i64 as f64
    }
}

/// The square root, correctly rounded.
pub fn sqrt(x: f64) -> f64 {
    libm::sqrt(x)
}

/// The nearest whole number, halves to even.
pub fn round_even(x: f64) -> f64 {
    let t = trunc(x);
    let away = (x - t).abs();
    let step = if x < 0.0 { -1.0 } else { 1.0 };
    if away > 0.5 || (away == 0.5 && trunc(t / 2.0) * 2.0 != t) {
        t + step
    } else {
        t
    }
}

/// The nearest whole number, halves to even, as PostgreSQL rounds floats.
#[expect(
    clippy::as_conversions,
    reason = "checked to be whole and in range first, so `as` is exact"
)]
pub fn f64_to_int(x: f64) -> Option<i64> {
    let r = round_even(x);
    // 2^63 is exact in f64; i64 holds less than it.
    let limit = 9_223_372_036_854_775_808.0_f64;
    (r.is_finite() && r >= -limit && r < limit).then_some(r as i64)
}

/// A float as a decimal with 15 significant digits, as PostgreSQL converts.
pub fn f64_to_decimal(x: f64) -> Option<Decimal> {
    if !x.is_finite() {
        return None;
    }
    Decimal::parse(&format!("{x:.14e}")).map(Decimal::trim)
}

/// An interval of time: months, days and microseconds, kept apart because
/// months and days differ in length. Intervals order by their length with
/// months of 30 days and days of 24 hours; equal lengths order by their parts.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Interval {
    /// Months.
    pub months: i32,
    /// Days.
    pub days: i32,
    /// Microseconds.
    pub micros: i64,
}

impl Interval {
    /// Its length in microseconds, with months of 30 days.
    pub fn length(self) -> i128 {
        let day = i128::from(DAY);
        i128::from(self.months)
            .saturating_mul(30)
            .saturating_add(i128::from(self.days))
            .saturating_mul(day)
            .saturating_add(i128::from(self.micros))
    }

    /// The sum of the parts.
    pub fn checked_add(self, o: Self) -> Option<Self> {
        Some(Self {
            months: self.months.checked_add(o.months)?,
            days: self.days.checked_add(o.days)?,
            micros: self.micros.checked_add(o.micros)?,
        })
    }

    /// Each part negated.
    pub fn checked_neg(self) -> Option<Self> {
        Some(Self {
            months: self.months.checked_neg()?,
            days: self.days.checked_neg()?,
            micros: self.micros.checked_neg()?,
        })
    }

    /// Times a number, carrying fractions of months into days and fractions of
    /// days into microseconds, as PostgreSQL does.
    pub fn checked_mul(self, factor: f64) -> Option<Self> {
        let months = f64::from(self.months) * factor;
        let whole_months = trunc(months);
        let days = f64::from(self.days) * factor + (months - whole_months) * 30.0;
        let whole_days = trunc(days);
        let micros = int_to_f64(self.micros) * factor + (days - whole_days) * int_to_f64(DAY);
        Some(Self {
            months: i32::try_from(f64_to_int(whole_months)?).ok()?,
            days: i32::try_from(f64_to_int(whole_days)?).ok()?,
            micros: f64_to_int(micros)?,
        })
    }

    /// Reads PostgreSQL's forms: `1 year 2 mons -3 days 04:05:06.7`, units
    /// spelled out or short, `ago`, and ISO 8601 (`P1Y2M3DT4H5M6S`).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        if let Some(iso) = s.strip_prefix('p') {
            return Self::parse_iso(iso);
        }
        let mut words: Vec<&str> = s.split_whitespace().collect();
        let ago = words.last() == Some(&"ago");
        if ago {
            words.pop();
        }
        if words.is_empty() {
            return None;
        }
        let mut total = Parts::default();
        let mut i = 0usize;
        while let Some(w) = words.get(i) {
            i = i.checked_add(1)?;
            if w.contains(':') {
                total.clock(w)?;
                continue;
            }
            // A number, then a unit, together or apart.
            let split = w.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(w.len());
            let (number, unit) = w.split_at(split);
            let unit = if unit.is_empty() {
                let u = words.get(i).copied().unwrap_or("second");
                i = i.checked_add(1)?;
                u
            } else {
                unit
            };
            total.unit(Decimal::parse(number)?, unit)?;
        }
        let iv = total.done()?;
        if ago { iv.checked_neg() } else { Some(iv) }
    }

    fn parse_iso(s: &str) -> Option<Self> {
        let mut total = Parts::default();
        let mut time = false;
        let mut rest = s;
        if rest.is_empty() {
            return None;
        }
        while !rest.is_empty() {
            if let Some(r) = rest.strip_prefix('t') {
                time = true;
                rest = r;
                continue;
            }
            let end = rest.find(|c: char| c.is_ascii_alphabetic())?;
            let (number, r) = rest.split_at(end);
            let mut chars = r.chars();
            let unit = chars.next()?;
            rest = chars.as_str();
            let n = Decimal::parse(number)?;
            let unit = match (unit, time) {
                ('y', false) => "year",
                ('m', false) => "month",
                ('w', false) => "week",
                ('d', false) => "day",
                ('h', true) => "hour",
                ('m', true) => "minute",
                ('s', true) => "second",
                _ => return None,
            };
            total.unit(n, unit)?;
        }
        total.done()
    }
}

/// Parts of an interval being read, exactly, with fractions.
struct Parts {
    months: Decimal,
    days: Decimal,
    micros: Decimal,
}

impl Default for Parts {
    fn default() -> Self {
        let zero = Decimal::from_int(0);
        Self {
            months: zero,
            days: zero,
            micros: zero,
        }
    }
}

impl Parts {
    fn unit(&mut self, n: Decimal, unit: &str) -> Option<()> {
        let (part, factor) = match unit.trim_end_matches(',') {
            "microsecond" | "microseconds" | "us" | "usec" | "usecs" => (&mut self.micros, 1),
            "millisecond" | "milliseconds" | "ms" | "msec" | "msecs" => (&mut self.micros, 1000),
            "second" | "seconds" | "s" | "sec" | "secs" => (&mut self.micros, SECOND),
            "minute" | "minutes" | "m" | "min" | "mins" => (&mut self.micros, MINUTE),
            "hour" | "hours" | "h" | "hr" | "hrs" => (&mut self.micros, HOUR),
            "day" | "days" | "d" => (&mut self.days, 1),
            "week" | "weeks" | "w" => (&mut self.days, 7),
            "month" | "months" | "mon" | "mons" => (&mut self.months, 1),
            "year" | "years" | "y" | "yr" | "yrs" => (&mut self.months, 12),
            "decade" | "decades" => (&mut self.months, 120),
            "century" | "centuries" => (&mut self.months, 1200),
            "millennium" | "millennia" | "millenniums" => (&mut self.months, 12000),
            _ => return None,
        };
        *part = part.checked_add(n.checked_mul(Decimal::from_int(factor))?)?;
        Some(())
    }

    fn clock(&mut self, w: &str) -> Option<()> {
        let (neg, w) = match w.strip_prefix('-') {
            Some(w) => (true, w),
            None => (false, w.strip_prefix('+').unwrap_or(w)),
        };
        let mut parts = w.split(':');
        let whole = |p: Option<&str>| {
            let p = p?;
            p.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| p.parse::<i64>().ok())?
        };
        let h = whole(parts.next())?;
        let m = whole(parts.next())?;
        let s = match parts.next() {
            None => Decimal::from_int(0),
            Some(s) if s.bytes().all(|b| b.is_ascii_digit() || b == b'.') => Decimal::parse(s)?,
            Some(_) => return None,
        };
        if parts.next().is_some() {
            return None;
        }
        let t = Decimal::from_int(h.checked_mul(HOUR)?.checked_add(m.checked_mul(MINUTE)?)?)
            .checked_add(s.checked_mul(Decimal::from_int(SECOND))?)?;
        let t = if neg { t.checked_neg()? } else { t };
        self.micros = self.micros.checked_add(t)?;
        Some(())
    }

    fn done(self) -> Option<Interval> {
        let (months, frac) = self.months.split()?;
        let days = self
            .days
            .checked_add(frac.checked_mul(Decimal::from_int(30))?)?;
        let (days, frac) = days.split()?;
        let micros = self
            .micros
            .checked_add(frac.checked_mul(Decimal::from_int(DAY))?)?
            .round()?;
        Some(Interval {
            months: i32::try_from(months).ok()?,
            days: i32::try_from(days).ok()?,
            micros,
        })
    }
}

impl PartialOrd for Interval {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Interval {
    fn cmp(&self, o: &Self) -> Ordering {
        let parts = |i: &Self| (i.length(), i.months, i.days, i.micros);
        parts(self).cmp(&parts(o))
    }
}

/// `+` before a positive part that follows a negative one, as PostgreSQL
/// writes intervals.
impl fmt::Display for Interval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut zero = true;
        let mut before = false;
        let mut part = |f: &mut fmt::Formatter<'_>, n: i32, unit: &str| -> fmt::Result {
            if n == 0 {
                return Ok(());
            }
            let space = if zero { "" } else { " " };
            let plus = if before && n > 0 { "+" } else { "" };
            let s = if n == 1 { "" } else { "s" };
            write!(f, "{space}{plus}{n} {unit}{s}")?;
            before = n < 0;
            zero = false;
            Ok(())
        };
        part(f, self.months / 12, "year")?;
        part(f, self.months % 12, "mon")?;
        part(f, self.days, "day")?;
        if zero || self.micros != 0 {
            let space = if zero { "" } else { " " };
            let sign = if self.micros < 0 {
                "-"
            } else if before {
                "+"
            } else {
                ""
            };
            write!(f, "{space}{sign}")?;
            clock(f, self.micros.unsigned_abs(), true)?;
        }
        Ok(())
    }
}

/// `HH:MM:SS` and a fraction without trailing zeros. With `long`, hours may
/// pass 24.
fn clock(f: &mut fmt::Formatter<'_>, micros: u64, long: bool) -> fmt::Result {
    const S: u64 = 1_000_000;
    const M: u64 = 60 * S;
    const H: u64 = 60 * M;
    let (h, rest) = (micros / H, micros % H);
    let (m, rest) = (rest / M, rest % M);
    let (sec, frac) = (rest / S, rest % S);
    let h = if long { h } else { h % 24 };
    write!(f, "{h:02}:{m:02}:{sec:02}")?;
    if frac != 0 {
        let frac = format!("{frac:06}");
        write!(f, ".{}", frac.trim_end_matches('0'))?;
    }
    Ok(())
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
pub fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i32> {
    // Howard Hinnant's algorithm, with March as the first month.
    let y = i64::from(y).checked_sub(i64::from(m <= 2))?;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(m.checked_add(9)? % 12);
    let doy = mp
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(i64::from(d))?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    i32::try_from(days).ok()
}

/// The date `days` after 1970-01-01: year, month and day.
pub fn civil_from_days(days: i32) -> (i32, u32, u32) {
    civil(i64::from(days)).unwrap_or((1970, 1, 1))
}

fn civil(days: i64) -> Option<(i32, u32, u32)> {
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = doe
        .checked_sub(doe / 1460)?
        .checked_add(doe / 36_524)?
        .checked_sub(doe / 146_096)?
        / 365;
    let doy = doe.checked_sub(
        yoe.checked_mul(365)?
            .checked_add(yoe / 4)?
            .checked_sub(yoe / 100)?,
    )?;
    let mp = doy.checked_mul(5)?.checked_add(2)? / 153;
    let d = doy
        .checked_sub(mp.checked_mul(153)?.checked_add(2)? / 5)?
        .checked_add(1)?;
    let m = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let y = yoe
        .checked_add(era.checked_mul(400)?)?
        .checked_add(i64::from(m <= 2))?;
    Some((
        i32::try_from(y).ok()?,
        u32::try_from(m).ok()?,
        u32::try_from(d).ok()?,
    ))
}

fn month_days(y: i32, m: u32) -> u32 {
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The first day that is allowed: 0001-01-01.
pub const MIN_DATE: i32 = -719_162;
/// The last: 9999-12-31.
pub const MAX_DATE: i32 = 2_932_896;

/// Reads `YYYY-MM-DD`.
pub fn parse_date(s: &str) -> Option<i32> {
    let mut parts = s.trim().splitn(3, '-');
    let num = |p: Option<&str>, len: core::ops::RangeInclusive<usize>| {
        let p = p?;
        (len.contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())).then(|| p.parse().ok())?
    };
    let y: u32 = num(parts.next(), 4..=4)?;
    let m: u32 = num(parts.next(), 1..=2)?;
    let d: u32 = num(parts.next(), 1..=2)?;
    let y = i32::try_from(y).ok()?;
    if y < 1 || !(1..=12).contains(&m) || d < 1 || d > month_days(y, m) {
        return None;
    }
    days_from_civil(y, m, d)
}

/// Writes a date as `YYYY-MM-DD`.
pub fn format_date(days: i32) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Reads `HH:MM[:SS[.ffffff]]`, as microseconds since midnight.
pub fn parse_time(s: &str) -> Option<i64> {
    let mut parts = s.trim().splitn(3, ':');
    let two = |p: Option<&str>| {
        let p = p?;
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit())).then(|| p.parse::<i64>().ok())?
    };
    let h = two(parts.next())?;
    let m = two(parts.next())?;
    let (s, frac) = match parts.next() {
        None => (0, 0),
        Some(p) => {
            let (s, frac) = p.split_once('.').unwrap_or((p, ""));
            if frac.len() > 6 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let frac = if frac.is_empty() {
                0
            } else {
                format!("{frac:0<6}").parse().ok()?
            };
            (two(Some(s))?, frac)
        }
    };
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    h.checked_mul(HOUR)?
        .checked_add(m.checked_mul(MINUTE)?)?
        .checked_add(s.checked_mul(SECOND)?)?
        .checked_add(frac)
}

/// Writes a time of day.
pub fn format_time(micros: i64) -> String {
    struct Time(u64);
    impl fmt::Display for Time {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            clock(f, self.0, false)
        }
    }
    Time(micros.rem_euclid(DAY).unsigned_abs()).to_string()
}

/// Reads a date and an optional time, separated by a space or `T`, and an
/// offset from UTC (`Z`, `+02`, `+02:00`, `-0530`) when `zone` allows one.
/// Returns microseconds since 1970-01-01 00:00 UTC, or local time without an
/// offset.
pub fn parse_timestamp(s: &str, zone: bool) -> Option<i64> {
    let s = s.trim();
    let split = s.find([' ', 'T', 't']).unwrap_or(s.len());
    let (date, rest) = s.split_at(split);
    let date = parse_date(date)?;
    let rest = rest.get(1..).unwrap_or("").trim();
    // The offset starts at `Z`, or at a sign after the time.
    let at = rest
        .char_indices()
        .find(|(i, c)| matches!(c, 'Z' | 'z') || (*i > 0 && matches!(c, '+' | '-')))
        .map_or(rest.len(), |(i, _)| i);
    let (time, offset) = rest.split_at(at);
    let time = match time.trim() {
        "" => 0,
        t => parse_time(t)?,
    };
    let offset = match offset.trim() {
        "" => 0,
        _ if !zone => return None,
        "Z" | "z" => 0,
        o => parse_offset(o)?,
    };
    i64::from(date)
        .checked_mul(DAY)?
        .checked_add(time)?
        .checked_sub(offset)
}

/// Reads `+HH`, `+HH:MM` or `+HHMM`, as microseconds east of UTC.
pub fn parse_offset(s: &str) -> Option<i64> {
    let (neg, s) = match s.as_bytes().first() {
        Some(b'+') => (false, s.get(1..)?),
        Some(b'-') => (true, s.get(1..)?),
        _ => return None,
    };
    let digits: String = s.chars().filter(|c| *c != ':').collect();
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i64>().ok()?, 0i64),
        4 => (
            digits.get(..2)?.parse().ok()?,
            digits.get(2..)?.parse().ok()?,
        ),
        _ => return None,
    };
    if h > 15 || m > 59 {
        return None;
    }
    let t = h.checked_mul(HOUR)?.checked_add(m.checked_mul(MINUTE)?)?;
    if neg { t.checked_neg() } else { Some(t) }
}

/// Writes a timestamp as `YYYY-MM-DD HH:MM:SS[.ffffff]`.
pub fn format_timestamp(micros: i64) -> String {
    let days = i32::try_from(micros.div_euclid(DAY)).unwrap_or(0);
    format!(
        "{} {}",
        format_date(days),
        format_time(micros.rem_euclid(DAY))
    )
}

/// Whether a timestamp is from 0001-01-01 to 9999-12-31.
pub fn in_range(micros: i64) -> bool {
    let days = micros.div_euclid(DAY);
    (i64::from(MIN_DATE)..=i64::from(MAX_DATE)).contains(&days)
}

/// A timestamp plus an interval: months by the calendar, keeping the day
/// unless the month is shorter, then days and microseconds.
pub fn add_interval(ts: i64, iv: Interval) -> Option<i64> {
    let mut ts = ts;
    if iv.months != 0 {
        let days = i32::try_from(ts.div_euclid(DAY)).ok()?;
        let time = ts.rem_euclid(DAY);
        let (y, m, d) = civil_from_days(days);
        let months = i64::from(y)
            .checked_mul(12)?
            .checked_add(i64::from(m))?
            .checked_sub(1)?
            .checked_add(i64::from(iv.months))?;
        let y = i32::try_from(months.div_euclid(12)).ok()?;
        let m = u32::try_from(months.rem_euclid(12).checked_add(1)?).ok()?;
        let d = d.min(month_days(y, m));
        ts = i64::from(days_from_civil(y, m, d)?)
            .checked_mul(DAY)?
            .checked_add(time)?;
    }
    let ts = ts
        .checked_add(i64::from(iv.days).checked_mul(DAY)?)?
        .checked_add(iv.micros)?;
    in_range(ts).then_some(ts)
}

/// The interval between two timestamps, in days and microseconds.
pub fn between(a: i64, b: i64) -> Option<Interval> {
    let diff = a.checked_sub(b)?;
    let mut days = diff / DAY;
    let mut micros = diff % DAY;
    // PostgreSQL's interval_justify_hours.
    if days > 0 && micros < 0 {
        micros = micros.checked_add(DAY)?;
        days = days.checked_sub(1)?;
    } else if days < 0 && micros > 0 {
        micros = micros.checked_sub(DAY)?;
        days = days.checked_add(1)?;
    }
    Some(Interval {
        months: 0,
        days: i32::try_from(days).ok()?,
        micros,
    })
}

/// The most dimensions a vector has, as in pgvector.
pub const MAX_DIMS: usize = 16_000;

/// A vector of 32-bit floats, none of them infinite or NaN, as pgvector
/// keeps it. Vectors compare by their elements in turn, then by length.
#[derive(Clone, Debug)]
pub struct Vector(Vec<f32>);

impl Vector {
    /// The vector of these elements, if they are finite and there are 1 to
    /// [`MAX_DIMS`] of them.
    pub fn new(v: Vec<f32>) -> Option<Self> {
        (!v.is_empty() && v.len() <= MAX_DIMS && v.iter().all(|x| x.is_finite())).then_some(Self(v))
    }

    /// Its elements.
    pub fn get(&self) -> &[f32] {
        &self.0
    }

    /// Reads `[1, 2.5, -3]`.
    pub fn parse(s: &str) -> Option<Self> {
        let inner = s.trim().strip_prefix('[')?.strip_suffix(']')?;
        let items = inner.split(',').map(|x| x.trim().parse::<f32>().ok());
        Self::new(items.collect::<Option<_>>()?)
    }
}

impl PartialEq for Vector {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Vector {}

impl PartialOrd for Vector {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Vector {
    fn cmp(&self, other: &Self) -> Ordering {
        for (a, b) in self.0.iter().zip(&other.0) {
            match a.partial_cmp(b) {
                Some(Ordering::Equal) | None => {}
                Some(o) => return o,
            }
        }
        self.0.len().cmp(&other.0.len())
    }
}

impl core::hash::Hash for Vector {
    fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
        self.0.len().hash(h);
        for x in &self.0 {
            // -0 is 0.
            (if *x == 0.0 { 0 } else { x.to_bits() }).hash(h);
        }
    }
}

impl fmt::Display for Vector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[")?;
        for (i, x) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            shortest(f, &format!("{x:e}"), 6)?;
        }
        f.write_str("]")
    }
}

/// Its text, as `CAST(v AS TEXT)` gives it. None for null.
pub fn to_text(v: &Value) -> Option<String> {
    Some(match v {
        Value::Null => return None,
        Value::Bool(b) => String::from(if *b { "true" } else { "false" }),
        Value::Int(n) => n.to_string(),
        Value::Text(s) => s.clone(),
        Value::Bytes(b) => {
            let mut s = String::from("\\x");
            for b in b {
                let _ = write!(s, "{b:02x}");
            }
            s
        }
        Value::Decimal(d) => d.to_string(),
        Value::Float(x) => x.to_string(),
        Value::Date(d) => format_date(*d),
        Value::Time(t) => format_time(*t),
        Value::Timestamp(t) => format_timestamp(*t),
        Value::TimestampTz(t) => format!("{}+00", format_timestamp(*t)),
        Value::Interval(i) => i.to_string(),
        Value::Json(j) => j.to_string(),
        Value::Vector(v) => v.to_string(),
        Value::Array(a) => {
            let mut s = String::from("{");
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                match to_text(v) {
                    None => s.push_str("NULL"),
                    Some(t) => quote_element(&mut s, &t),
                }
            }
            s.push('}');
            s
        }
    })
}

fn quote_element(out: &mut String, t: &str) {
    let plain = !t.is_empty()
        && !t.eq_ignore_ascii_case("null")
        && !t
            .chars()
            .any(|c| matches!(c, '{' | '}' | ',' | '"' | '\\') || c.is_whitespace());
    if plain {
        out.push_str(t);
        return;
    }
    out.push('"');
    for c in t.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

/// Reads the elements of an array's text form, `{a,"b c",NULL}`. None stands
/// for null.
fn parse_array(s: &str) -> Option<Vec<Option<String>>> {
    let inner = s.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut out = Vec::new();
    if inner.trim().is_empty() {
        return Some(out);
    }
    let mut chars = inner.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let mut item = String::new();
        let quoted = chars.next_if_eq(&'"').is_some();
        if quoted {
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => item.push(chars.next()?),
                    c => item.push(c),
                }
            }
            while chars.next_if(|c| c.is_whitespace()).is_some() {}
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',') {
                if matches!(c, '{' | '}' | '"') {
                    return None;
                }
                item.push(c);
            }
            item = item.trim_end().into();
            if item.is_empty() {
                return None;
            }
        }
        let null = !quoted && item.eq_ignore_ascii_case("null");
        out.push((!null).then_some(item));
        match chars.next() {
            None => return Some(out),
            Some(',') => {}
            Some(_) => return None,
        }
    }
}

/// Reads text as a value of a type, as `CAST(text AS type)` does.
pub fn parse(s: &str, ty: &Type) -> Result<Value, ValueError> {
    let f = ValueError::Format;
    Ok(match ty {
        Type::Bool => Value::Bool(match s.trim().to_ascii_lowercase().as_str() {
            "t" | "true" | "y" | "yes" | "on" | "1" => true,
            "f" | "false" | "n" | "no" | "off" | "0" => false,
            _ => return Err(f),
        }),
        Type::SmallInt | Type::Int => {
            let n: i64 = s.trim().parse().map_err(|_| f)?;
            return fit(Value::Int(n), ty);
        }
        Type::Decimal(_) => return fit(Value::Decimal(Decimal::parse(s).ok_or(f)?), ty),
        Type::Float => Value::Float(Float::parse(s).ok_or(f)?),
        Type::Text | Type::Varchar(_) | Type::Char(_) => {
            return cast(Value::Text(s.into()), ty, true);
        }
        Type::Bytes => Value::Bytes(parse_bytes(s).ok_or(f)?),
        Type::Uuid => {
            // A UUID is bytes, and prints as them, so their form reads too.
            let hex: String = s
                .trim()
                .trim_start_matches("\\x")
                .trim_start_matches('{')
                .trim_end_matches('}')
                .chars()
                .filter(|c| *c != '-')
                .collect();
            let b = unhex(&hex).filter(|b| b.len() == 16).ok_or(f)?;
            Value::Bytes(b)
        }
        Type::Date => Value::Date(parse_date(s).ok_or(f)?),
        Type::Time => Value::Time(parse_time(s).ok_or(f)?),
        Type::Timestamp => Value::Timestamp(parse_timestamp(s, false).ok_or(f)?),
        Type::TimestampTz => Value::TimestampTz(parse_timestamp(s, true).ok_or(f)?),
        Type::Interval => Value::Interval(Interval::parse(s).ok_or(f)?),
        Type::Json => Value::Json(Json::parse(s)?),
        Type::Vector(n) => fit(Value::Vector(Vector::parse(s).ok_or(f)?), &Type::Vector(*n))?,
        Type::Array(of) => {
            let items = parse_array(s).ok_or(f)?;
            let items = items.into_iter().map(|i| match i {
                None => Ok(Value::Null),
                Some(t) => parse(&t, of),
            });
            Value::Array(items.collect::<Result<_, _>>()?)
        }
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let byte = |b: &[u8]| {
        let s = str::from_utf8(b).ok()?;
        let hex = s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit());
        u8::from_str_radix(s, 16).ok().filter(|_| hex)
    };
    s.as_bytes().chunks(2).map(byte).collect()
}

/// PostgreSQL's `bytea` input: `\x` and hex digits, or text where `\\` is a
/// backslash and `\nnn` an octal byte.
fn parse_bytes(s: &str) -> Option<Vec<u8>> {
    if let Some(hex) = s.strip_prefix("\\x") {
        return unhex(hex);
    }
    let mut out = Vec::new();
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        if c != b'\\' {
            out.push(c);
            continue;
        }
        match b.next()? {
            b'\\' => out.push(b'\\'),
            d0 @ b'0'..=b'3' => {
                let d1 = b.next().filter(|d| (b'0'..=b'7').contains(d))?;
                let d2 = b.next().filter(|d| (b'0'..=b'7').contains(d))?;
                let n = [d0, d1, d2].iter().try_fold(0u8, |n, d| {
                    n.checked_mul(8)?.checked_add(d.checked_sub(b'0')?)
                })?;
                out.push(n);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Whether a value that is not null can go in a column of a type, with what
/// it becomes: numbers convert among themselves, text to dates, times and
/// arrays,
/// and decimals round to the column's scale. This is assignment, not `CAST`:
/// text longer than a `VARCHAR` is an error, not cut short.
pub fn fit(v: Value, ty: &Type) -> Result<Value, ValueError> {
    let e = ValueError::Type;
    Ok(match (ty, v) {
        (_, Value::Null) => Value::Null,
        (Type::Bool, v @ Value::Bool(_)) | (Type::Bytes, v @ Value::Bytes(_)) => v,
        (Type::Text, v @ Value::Text(_)) => v,
        (Type::Varchar(n), Value::Text(s)) => {
            let len = u32::try_from(s.chars().count()).unwrap_or(u32::MAX);
            if len > *n {
                return Err(ValueError::Range);
            }
            Value::Text(s)
        }
        (Type::Char(n), Value::Text(s)) => {
            let len = u32::try_from(s.chars().count()).unwrap_or(u32::MAX);
            if len > *n {
                return Err(ValueError::Range);
            }
            let pad = usize::try_from(n.saturating_sub(len)).unwrap_or(0);
            Value::Text(format!("{s}{}", " ".repeat(pad)))
        }
        (Type::Uuid, Value::Bytes(b)) if b.len() == 16 => Value::Bytes(b),
        (Type::SmallInt, v) => {
            let n = int_of(v)?;
            i16::try_from(n).map_err(|_| ValueError::Range)?;
            Value::Int(n)
        }
        (Type::Int, v) => Value::Int(int_of(v)?),
        (Type::Decimal(spec), v) => {
            let d = match v {
                Value::Int(n) => Decimal::from_int(n),
                Value::Decimal(d) => d,
                Value::Float(x) => f64_to_decimal(x.get()).ok_or(ValueError::Range)?,
                _ => return Err(e),
            };
            let d = match spec {
                Some((p, s)) => d.fit(*p, *s).ok_or(ValueError::Range)?,
                // Equal numbers are one key, so they are stored alike.
                None => d.trim(),
            };
            Value::Decimal(d)
        }
        (Type::Float, v) => Value::Float(Float::new(match v {
            Value::Int(n) => int_to_f64(n),
            Value::Decimal(d) => d.to_f64(),
            Value::Float(x) => x.get(),
            _ => return Err(e),
        })),
        (Type::Date, Value::Date(d)) => Value::Date(d),
        (Type::Date, Value::Timestamp(t) | Value::TimestampTz(t)) => {
            Value::Date(i32::try_from(t.div_euclid(DAY)).map_err(|_| ValueError::Range)?)
        }
        (Type::Time, Value::Time(t)) => Value::Time(t),
        (Type::Timestamp | Type::TimestampTz, Value::Date(d)) => {
            let t = i64::from(d).checked_mul(DAY).ok_or(ValueError::Range)?;
            if *ty == Type::Timestamp {
                Value::Timestamp(t)
            } else {
                Value::TimestampTz(t)
            }
        }
        (Type::Timestamp, Value::Timestamp(t) | Value::TimestampTz(t)) => Value::Timestamp(t),
        (Type::TimestampTz, Value::Timestamp(t) | Value::TimestampTz(t)) => Value::TimestampTz(t),
        (Type::Interval, v @ Value::Interval(_)) | (Type::Json, v @ Value::Json(_)) => v,
        (
            Type::Date
            | Type::Time
            | Type::Timestamp
            | Type::TimestampTz
            | Type::Interval
            | Type::Json
            | Type::Array(_),
            Value::Text(s),
        ) => parse(&s, ty)?,
        (Type::Array(of), Value::Array(items)) => {
            let items = items.into_iter().map(|v| fit(v, of));
            Value::Array(items.collect::<Result<_, _>>()?)
        }
        (Type::Vector(n), Value::Vector(v)) => {
            if n.is_some_and(|n| usize::try_from(n).ok() != Some(v.get().len())) {
                return Err(ValueError::Range);
            }
            Value::Vector(v)
        }
        (Type::Vector(_), Value::Text(s)) => parse(&s, ty)?,
        // An array of numbers, without nulls.
        (Type::Vector(n), Value::Array(items)) => {
            let x = items.into_iter().map(|v| match v {
                Value::Int(n) => Ok(to_f32(int_to_f64(n))),
                Value::Decimal(d) => Ok(to_f32(d.to_f64())),
                Value::Float(x) => Ok(to_f32(x.get())),
                _ => Err(ValueError::Type),
            });
            let v = Vector::new(x.collect::<Result<_, _>>()?).ok_or(ValueError::Range)?;
            fit(Value::Vector(v), &Type::Vector(*n))?
        }
        _ => return Err(e),
    })
}

fn int_of(v: Value) -> Result<i64, ValueError> {
    match v {
        Value::Int(n) => Ok(n),
        Value::Decimal(d) => d.round().ok_or(ValueError::Range),
        Value::Float(x) => f64_to_int(x.get()).ok_or(ValueError::Range),
        _ => Err(ValueError::Type),
    }
}

/// `CAST(v AS ty)`: what [`fit`] allows, and conversions to and from text,
/// between truth values and numbers, and between times and intervals. An
/// explicit cast to `VARCHAR(n)` or `CHAR(n)` cuts text short.
pub fn cast(v: Value, ty: &Type, explicit: bool) -> Result<Value, ValueError> {
    Ok(match (ty, v) {
        (_, Value::Null) => Value::Null,
        (Type::Text, v) => Value::Text(to_text(&v).unwrap_or_default()),
        (Type::Varchar(n) | Type::Char(n), v) if explicit => {
            let s = to_text(&v).unwrap_or_default();
            let cut: String = s
                .chars()
                .take(usize::try_from(*n).unwrap_or(usize::MAX))
                .collect();
            fit(Value::Text(cut), ty)?
        }
        (Type::Varchar(_) | Type::Char(_), v) => {
            fit(Value::Text(to_text(&v).unwrap_or_default()), ty)?
        }
        (_, Value::Text(s)) => parse(&s, ty)?,
        (Type::Bool, Value::Int(n)) => Value::Bool(n != 0),
        (Type::SmallInt | Type::Int, Value::Bool(b)) => Value::Int(i64::from(b)),
        (Type::Interval, Value::Time(t)) => Value::Interval(Interval {
            micros: t,
            ..Interval::default()
        }),
        (Type::Time, Value::Interval(i)) => Value::Time(i.micros.rem_euclid(DAY)),
        (Type::Time, Value::Timestamp(t) | Value::TimestampTz(t)) => Value::Time(t.rem_euclid(DAY)),
        // A JSON scalar of the kind, as PostgreSQL casts `jsonb`.
        (Type::Bool, Value::Json(Json::Bool(b))) => Value::Bool(b),
        (
            Type::SmallInt | Type::Int | Type::Decimal(_) | Type::Float,
            Value::Json(Json::Number(d)),
        ) => cast(Value::Decimal(d), ty, explicit)?,
        (Type::Array(of), Value::Array(items)) => {
            let items = items.into_iter().map(|v| cast(v, of, explicit));
            Value::Array(items.collect::<Result<_, _>>()?)
        }
        (Type::Array(of), Value::Vector(v)) if **of == Type::Float => Value::Array(
            v.get()
                .iter()
                .map(|x| Value::Float(Float::new(f64::from(*x))))
                .collect(),
        ),
        (ty, v) => fit(v, ty)?,
    })
}

/// Kinds of values that can be compared with each other.
fn class(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Int(_) | Value::Decimal(_) | Value::Float(_) => 2,
        Value::Text(_) => 3,
        Value::Bytes(_) => 4,
        Value::Date(_) | Value::Timestamp(_) | Value::TimestampTz(_) => 5,
        Value::Time(_) => 6,
        Value::Interval(_) => 7,
        Value::Array(_) => 8,
        Value::Json(_) => 9,
        Value::Vector(_) => 10,
    }
}

/// Compares numbers of any kind. With a float, both are floats.
fn numbers(a: &Value, b: &Value) -> Option<Ordering> {
    let float = |v: &Value| match v {
        Value::Int(n) => Some(int_to_f64(*n)),
        Value::Decimal(d) => Some(d.to_f64()),
        Value::Float(x) => Some(x.get()),
        _ => None,
    };
    let decimal = |v: &Value| match v {
        Value::Int(n) => Some(Decimal::from_int(*n)),
        Value::Decimal(d) => Some(*d),
        _ => None,
    };
    Some(match (a, b) {
        (Value::Int(a), Value::Int(b)) => a.cmp(b),
        (Value::Float(_), _) | (_, Value::Float(_)) => {
            Float::new(float(a)?).cmp(&Float::new(float(b)?))
        }
        _ => decimal(a)?.cmp_value(decimal(b)?),
    })
}

/// Dates are midnight.
fn instant(v: &Value) -> Option<i64> {
    match v {
        Value::Date(d) => i64::from(*d).checked_mul(DAY),
        Value::Timestamp(t) | Value::TimestampTz(t) => Some(*t),
        _ => None,
    }
}

/// Compares two values as SQL does, unless one is null. Numbers compare across
/// their kinds, dates with timestamps, and text with dates, times and
/// intervals as if it were one. Intervals compare by length. Other kinds
/// cannot be compared.
pub fn compare(a: &Value, b: &Value) -> Result<Option<Ordering>, ValueError> {
    let e = ValueError::Type;
    Ok(Some(match (a, b) {
        (Value::Null, _) | (_, Value::Null) => return Ok(None),
        (Value::Text(s), other) | (other, Value::Text(s))
            if matches!(class(other), 5..=7 | 9 | 10) =>
        {
            let ty = match other {
                Value::Date(_) => Type::Date,
                Value::Timestamp(_) => Type::Timestamp,
                Value::TimestampTz(_) => Type::TimestampTz,
                Value::Time(_) => Type::Time,
                Value::Json(_) => Type::Json,
                Value::Vector(_) => Type::Vector(None),
                _ => Type::Interval,
            };
            let parsed = parse(s, &ty)?;
            let o = compare(&parsed, other)?;
            return Ok(if matches!(a, Value::Text(_)) {
                o
            } else {
                o.map(Ordering::reverse)
            });
        }
        _ if class(a) != class(b) => return Err(e),
        (Value::Interval(x), Value::Interval(y)) => x.length().cmp(&y.length()),
        (Value::Json(x), Value::Json(y)) => crate::json::compare(x, y),
        (Value::Array(x), Value::Array(y)) => {
            for (x, y) in x.iter().zip(y) {
                match total(x, y) {
                    Ordering::Equal => {}
                    o => return Ok(Some(o)),
                }
            }
            x.len().cmp(&y.len())
        }
        _ if class(a) == 2 => numbers(a, b).ok_or(e)?,
        _ if class(a) == 5 => instant(a).ok_or(e)?.cmp(&instant(b).ok_or(e)?),
        _ => a.cmp(b),
    }))
}

/// An order of all values, for grouping, `DISTINCT` and sorting: nulls first
/// and equal to each other, then SQL's order within kinds that compare, and
/// kinds that do not by their kind.
pub fn total(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Array(x), Value::Array(y)) => {
            for (x, y) in x.iter().zip(y) {
                match total(x, y) {
                    Ordering::Equal => {}
                    o => return o,
                }
            }
            x.len().cmp(&y.len())
        }
        _ if class(a) != class(b) => class(a).cmp(&class(b)),
        _ => compare(a, b).ok().flatten().unwrap_or_else(|| a.cmp(b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Decimal {
        Decimal::parse(s).unwrap()
    }

    #[test]
    fn decimals_read_and_print() {
        for (s, out) in [
            ("1.50", "1.50"),
            ("-0.05", "-0.05"),
            ("1e3", "1000"),
            ("1.5e-3", "0.0015"),
            ("+.5", "0.5"),
            ("007", "7"),
            ("0", "0"),
            ("-0.0", "0.0"),
        ] {
            assert_eq!(dec(s).to_string(), out, "{s}");
        }
        for s in ["", ".", "1.2.3", "1e", "abc", "1_000", "--1"] {
            assert_eq!(Decimal::parse(s), None, "{s}");
        }
        assert!(Decimal::parse(&"9".repeat(38)).is_some());
        assert!(Decimal::parse(&"9".repeat(39)).is_none());
    }

    #[test]
    fn decimal_arithmetic_follows_postgresql() {
        let cases = [
            ("1.50", "+", "2", "3.50"),
            ("1.5", "*", "1.25", "1.875"),
            ("1", "/", "3", "0.33333333333333333333"),
            ("10", "/", "2", "5.0000000000000000"),
            ("2", "/", "3", "0.66666666666666666667"),
            ("1000000", "/", "3", "333333.333333333333"),
            ("-7.5", "%", "2", "-1.5"),
            ("0.1", "-", "0.30", "-0.20"),
        ];
        for (a, op, b, out) in cases {
            let (a, b) = (dec(a), dec(b));
            let r = match op {
                "+" => a.checked_add(b),
                "-" => a.checked_sub(b),
                "*" => a.checked_mul(b),
                "/" => a.checked_div(b),
                _ => a.checked_rem(b),
            };
            assert_eq!(r.unwrap().to_string(), out, "{a} {op} {b}");
        }
        assert_eq!(dec("1").checked_div(dec("0")), None);
        assert_eq!(dec("2.5").round(), Some(3));
        assert_eq!(dec("-2.5").round(), Some(-3));
        assert_eq!(dec("1.005").fit(5, 2).unwrap().to_string(), "1.01");
        assert_eq!(dec("1000").fit(5, 2), None);
    }

    #[test]
    fn decimals_compare_by_value_and_round_trip_their_digits() {
        let all = [
            "-100", "-1.5", "-1.25", "-0.001", "0", "0.00", "0.001", "1", "1.0", "1.01", "10",
            "99.9", "100",
        ];
        for a in all {
            for b in all {
                let (x, y) = (dec(a), dec(b));
                let (fx, fy): (f64, f64) = (a.parse().unwrap(), b.parse().unwrap());
                assert_eq!(x.cmp_value(y), fx.partial_cmp(&fy).unwrap(), "{a} {b}");
            }
            let d = dec(a);
            let back = match d.digits() {
                None => Decimal::new(0, d.scale()),
                Some((neg, digits, e)) => Decimal::from_digits(neg, &digits, e, d.scale()),
            };
            assert_eq!(back, Some(d), "{a}");
        }
    }

    #[test]
    fn floats_print_as_postgresql_does() {
        for (x, s) in [
            (1.5, "1.5"),
            (0.1, "0.1"),
            (100.0, "100"),
            (1e20, "1e+20"),
            (1.23e-5, "1.23e-05"),
            (0.0001, "0.0001"),
            (123_456_789_012_345.0, "123456789012345"),
            (1e15, "1e+15"),
            (-2.5, "-2.5"),
            (-0.0, "0"),
            (f64::INFINITY, "Infinity"),
        ] {
            assert_eq!(Float::new(x).to_string(), s);
        }
        let mut xs = [
            f64::NAN,
            1.0,
            -0.0,
            f64::NEG_INFINITY,
            -2.0,
            0.5,
            f64::INFINITY,
        ];
        xs.sort_by_key(|x| Float::new(*x).key());
        let printed: Vec<String> = xs.iter().map(|x| Float::new(*x).to_string()).collect();
        assert_eq!(
            printed,
            ["-Infinity", "-2", "0", "0.5", "1", "Infinity", "NaN"]
        );
        for x in xs {
            assert_eq!(Float::from_key(Float::new(x).key()), Float::new(x));
        }
        assert_eq!(f64_to_decimal(0.1).unwrap().to_string(), "0.1");
        assert_eq!(f64_to_int(2.5), Some(2));
        assert_eq!(f64_to_int(1e19), None);
    }

    #[test]
    fn dates_and_times() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(
            parse_date("2024-02-29").map(format_date).unwrap(),
            "2024-02-29"
        );
        assert_eq!(parse_date("2023-02-29"), None);
        assert_eq!(parse_date("0001-01-01"), Some(MIN_DATE));
        assert_eq!(parse_date("9999-12-31"), Some(MAX_DATE));
        for d in [MIN_DATE, -1, 0, 59, 19_000, MAX_DATE] {
            assert_eq!(parse_date(&format_date(d)), Some(d));
        }
        assert_eq!(parse_time("13:05").map(format_time).unwrap(), "13:05:00");
        assert_eq!(
            parse_time("13:05:01.250").map(format_time).unwrap(),
            "13:05:01.25"
        );
        assert_eq!(parse_time("24:00:00"), None);
        let ts = parse_timestamp("2024-01-02 03:04:05.5+02:00", true).unwrap();
        assert_eq!(format_timestamp(ts), "2024-01-02 01:04:05.5");
        assert_eq!(parse_timestamp("2024-01-02T03:04:05Z", false), None);
        assert_eq!(
            parse_timestamp("2024-01-02", false)
                .map(format_timestamp)
                .unwrap(),
            "2024-01-02 00:00:00"
        );
        let jan31 = parse_timestamp("2024-01-31", false).unwrap();
        let month = Interval {
            months: 1,
            ..Interval::default()
        };
        assert_eq!(
            format_timestamp(add_interval(jan31, month).unwrap()),
            "2024-02-29 00:00:00"
        );
        let later = parse_timestamp("2024-01-02 01:00", false).unwrap();
        let start = parse_timestamp("2024-01-01", false).unwrap();
        assert_eq!(between(later, start).unwrap().to_string(), "1 day 01:00:00");
        assert_eq!(
            between(start, later).unwrap().to_string(),
            "-1 days -01:00:00"
        );
    }

    #[test]
    fn intervals_read_and_print_as_postgresql_does() {
        for (s, out) in [
            (
                "1 year 2 mons 3 days 04:05:06.7",
                "1 year 2 mons 3 days 04:05:06.7",
            ),
            ("-1 year 2 mons", "-10 mons"),
            ("1 day -1 hour", "1 day -01:00:00"),
            ("-1 day 1 hour", "-1 days +01:00:00"),
            ("1.5 days", "1 day 12:00:00"),
            ("2 weeks ago", "-14 days"),
            ("90 minutes", "01:30:00"),
            ("0 seconds", "00:00:00"),
            ("P1Y2M3DT4H5M6S", "1 year 2 mons 3 days 04:05:06"),
            ("3h", "03:00:00"),
        ] {
            assert_eq!(Interval::parse(s).unwrap().to_string(), out, "{s}");
        }
        assert_eq!(Interval::parse("1 fortnight"), None);
        let a = Interval::parse("1 mon").unwrap();
        let b = Interval::parse("30 days").unwrap();
        assert_eq!(a.length(), b.length());
        assert_ne!(a, b);
        assert_eq!(
            compare(&Value::Interval(a), &Value::Interval(b)),
            Ok(Some(Ordering::Equal))
        );
        assert_eq!(a.checked_mul(1.5).unwrap().to_string(), "1 mon 15 days");
    }

    #[test]
    fn text_forms_and_casts() {
        let arr = Type::Array(alloc::boxed::Box::new(Type::Text));
        let v = parse(r#"{a,"b c",NULL,"NULL",""}"#, &arr).unwrap();
        assert_eq!(to_text(&v).unwrap(), r#"{a,"b c",NULL,"NULL",""}"#);
        let ints = parse("{1, 2 ,3}", &Type::Array(alloc::boxed::Box::new(Type::Int))).unwrap();
        assert_eq!(to_text(&ints).unwrap(), "{1,2,3}");
        assert_eq!(
            parse("\\x00ff", &Type::Bytes),
            Ok(Value::Bytes(alloc::vec![0, 255]))
        );
        assert_eq!(
            parse("a\\\\b\\001", &Type::Bytes),
            Ok(Value::Bytes(b"a\\b\x01".to_vec()))
        );
        assert_eq!(parse(" yes ", &Type::Bool), Ok(Value::Bool(true)));
        assert_eq!(parse("70000", &Type::SmallInt), Err(ValueError::Range));
        assert_eq!(
            cast(Value::Float(Float::new(2.5)), &Type::Int, true),
            Ok(Value::Int(2))
        );
        assert_eq!(
            cast(Value::Text("abcdef".into()), &Type::Varchar(3), true),
            Ok(Value::Text("abc".into()))
        );
        assert_eq!(
            fit(Value::Text("abcdef".into()), &Type::Varchar(3)),
            Err(ValueError::Range)
        );
        assert_eq!(
            fit(Value::Text("ab".into()), &Type::Char(4)),
            Ok(Value::Text("ab  ".into()))
        );
        assert_eq!(
            fit(Value::Text("x".into()), &Type::Int),
            Err(ValueError::Type)
        );
        assert_eq!(
            fit(Value::Int(3), &Type::Decimal(Some((5, 2)))).map(|v| to_text(&v)),
            Ok(Some("3.00".into()))
        );
        assert_eq!(
            fit(Value::Text("2024-01-02".into()), &Type::Date),
            Ok(Value::Date(parse_date("2024-01-02").unwrap()))
        );
    }

    #[test]
    fn comparisons_cross_kinds_of_numbers_and_instants() {
        let one = Value::Int(1);
        let d = Value::Decimal(dec("1.0"));
        let f = Value::Float(Float::new(1.0));
        assert_eq!(compare(&one, &d), Ok(Some(Ordering::Equal)));
        assert_eq!(compare(&d, &f), Ok(Some(Ordering::Equal)));
        assert_eq!(total(&one, &f), Ordering::Equal);
        let day = Value::Date(19_000);
        let ts = Value::Timestamp(19_000 * DAY + 1);
        assert_eq!(compare(&day, &ts), Ok(Some(Ordering::Less)));
        assert_eq!(
            compare(&Value::Text("2022-01-07".into()), &day),
            Ok(Some(Ordering::Less))
        );
        assert_eq!(
            compare(&one, &Value::Text("1".into())),
            Err(ValueError::Type)
        );
        assert_eq!(compare(&one, &Value::Null), Ok(None));
    }
}
