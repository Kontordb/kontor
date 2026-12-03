//! Explicit duplication of authority (D-113).

/// A capability that may be duplicated.
///
/// Capabilities never implement `Clone`, so authority cannot be copied by
/// accident. Where sharing is allowed, `share()` makes each duplication a
/// visible, reviewable act.
///
/// ```compile_fail,E0599
/// use kontor_caps::FixedBudget;
/// use kontor_types::Bytes;
///
/// let budget = FixedBudget::new(Bytes::from_u64(1024));
/// let copy = budget.clone(); // capabilities are not Clone
/// ```
pub trait Share {
    /// Another handle with the same authority.
    fn share(&self) -> Self;
}
