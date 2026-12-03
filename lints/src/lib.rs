//! Kontor's custom lints (spec doc 08 §8).
//!
//! `interior_mutable_statics` (D-75) rejects global mutable state in
//! every crate, host crates included:
//!
//! - `static mut` items,
//! - `static` items whose type is not `Freeze` (cells, atomics, locks,
//!   lazy and once cells, anything containing `UnsafeCell`),
//! - `thread_local!` keys.
//!
//! Clippy has no lint for the general case. Global mutable state would be
//! ambient authority shared outside the capability graph (D-66), and it
//! would break simulation determinism (D-36).

#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_lint;
extern crate rustc_middle;
extern crate rustc_session;

use rustc_hir::def::DefKind;
use rustc_hir::{Item, Mutability};
use rustc_lint::{LateContext, LateLintPass, LintContext as _};
use rustc_middle::ty::{self, Ty};

rustc_session::declare_lint! {
    /// ### What it does
    ///
    /// Rejects `static mut`, `static` items with interior mutability, and
    /// `thread_local!` keys.
    ///
    /// ### Why is this bad?
    ///
    /// They are global mutable state: authority that does not pass through
    /// a capability (D-66), and state a seeded simulation cannot reset
    /// between runs (D-36).
    ///
    /// ### Example
    ///
    /// ```rust
    /// static HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    /// ```
    ///
    /// Use instead: pass the counter to whatever needs it.
    pub INTERIOR_MUTABLE_STATICS,
    Deny,
    "interior-mutable statics and thread-locals are global mutable state (D-75)",
    report_in_external_macro
}

rustc_session::declare_lint_pass!(InteriorMutableStatics => [INTERIOR_MUTABLE_STATICS]);

dylint_linting::dylint_library!();

/// Registers the lints with the compiler.
#[allow(unsafe_code, reason = "dylint finds the entry point by its unmangled name")]
#[unsafe(no_mangle)]
pub fn register_lints(sess: &rustc_session::Session, lint_store: &mut rustc_lint::LintStore) {
    dylint_linting::init_config(sess);
    lint_store.register_lints(&[INTERIOR_MUTABLE_STATICS]);
    lint_store.register_late_lint_pass(Box::new(|_| Box::new(InteriorMutableStatics)));
}

fn is_local_key<'tcx>(cx: &LateContext<'tcx>, t: Ty<'tcx>) -> bool {
    match t.kind() {
        ty::Adt(adt, _) => {
            let path = cx.tcx.def_path_str(adt.did());
            path == "std::thread::LocalKey" || path.ends_with("::LocalKey")
        }
        _ => false,
    }
}

impl<'tcx> LateLintPass<'tcx> for InteriorMutableStatics {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx Item<'tcx>) {
        let def_id = item.owner_id.to_def_id();
        let (is_static, is_mut) = match cx.tcx.def_kind(def_id) {
            DefKind::Static { mutability, .. } => (true, mutability == Mutability::Mut),
            DefKind::Const { .. } => (false, false),
            _ => return,
        };
        let t = cx.tcx.type_of(def_id).instantiate_identity().skip_normalization();
        let local_key = is_local_key(cx, t);
        // `thread_local!` is reported once, at its key; the statics inside
        // std's expansion of it are not reported again.
        if !local_key && item.span.in_external_macro(cx.sess().source_map()) {
            return;
        }
        let message = if is_mut {
            "`static mut` is global mutable state"
        } else if local_key {
            "`thread_local!` is global mutable state"
        } else if is_static && !t.is_freeze(cx.tcx, cx.typing_env()) {
            "a `static` with interior mutability is global mutable state"
        } else {
            return;
        };
        cx.emit_span_lint(
            INTERIOR_MUTABLE_STATICS,
            item.span,
            rustc_errors::DiagDecorator(|diag: &mut rustc_errors::Diag<'_, ()>| {
                diag.primary_message(message);
                diag.help("pass the state to what needs it, as a capability or an owned value (D-75)");
            }),
        );
    }
}

#[test]
fn ui() {
    dylint_testing::ui_test(env!("CARGO_CRATE_NAME"), "ui");
}
