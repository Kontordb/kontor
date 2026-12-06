//! IR versions and how two peers agree on one (spec doc 05 §7, D-85).
//!
//! A statement travels as `(kontor-ir <version> <statement>)`. A build reads
//! its own version and the two before it. Each form a later version adds is
//! listed with that version, so a newer client can talk to an older peer in
//! the peer's version, and a statement that needs a newer form fails there
//! with [`IrError::Unsupported`] instead of being read as something else.

use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;

use crate::{Ir as _, IrError, Node, Statement};

/// The IR version this build writes.
pub const VERSION: u32 = 1;

/// The versions this build reads: its own and the two before it, from 1.
pub const READS: RangeInclusive<u32> = oldest()..=VERSION;

const fn oldest() -> u32 {
    if VERSION > 2 { VERSION - 2 } else { 1 }
}

/// The head of the envelope.
const HEAD: &str = "kontor-ir";

/// The forms that versions after 1 added, by the name that heads them, with
/// the version that added each. Version 1 has every form not listed.
const ADDED: &[(&str, u32)] = &[];

/// The oldest version that has every form in `n`.
pub fn needs(n: &Node) -> u32 {
    needs_in(n, ADDED)
}

/// The same, given the forms that each version added.
fn needs_in(n: &Node, added: &[(&str, u32)]) -> u32 {
    let mut todo = alloc::vec![n];
    let mut needed = 1;
    while let Some(n) = todo.pop() {
        if let Node::List(items) = n {
            if let Some(Node::Name(head)) = items.first()
                && let Some((_, v)) = added.iter().find(|(name, _)| name == head)
            {
                needed = needed.max(*v);
            }
            todo.extend(items);
        }
    }
    needed
}

/// The newest version that both a peer reading `theirs` and this build
/// read, if there is one.
pub fn agree(theirs: &RangeInclusive<u32>) -> Option<u32> {
    let newest = VERSION.min(*theirs.end());
    (newest >= *READS.start() && newest >= *theirs.start()).then_some(newest)
}

/// A statement with the version it is written in.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Versioned {
    /// The version.
    pub version: u32,
    /// The statement.
    pub statement: Statement,
}

impl Versioned {
    /// A statement in this build's version.
    pub const fn new(statement: Statement) -> Self {
        Self {
            version: VERSION,
            statement,
        }
    }

    /// A statement for a peer that reads the versions `theirs`: in the
    /// newest that both read. Fails if there is none, or if the statement
    /// needs a form that version lacks.
    pub fn for_peer(statement: Statement, theirs: &RangeInclusive<u32>) -> Result<Self, IrError> {
        let version = agree(theirs).ok_or(IrError::Unsupported)?;
        if needs(&statement.node()) > version {
            return Err(IrError::Unsupported);
        }
        Ok(Self { version, statement })
    }

    /// The tree.
    pub fn node(&self) -> Node {
        Node::List(Vec::from([
            Node::name(HEAD),
            Node::Int(i64::from(self.version)),
            self.statement.node(),
        ]))
    }

    /// Reads a tree, in a version this build reads.
    pub fn read(n: &Node) -> Result<Self, IrError> {
        let Node::List(items) = n else {
            return Err(IrError::Shape);
        };
        let [Node::Name(head), Node::Int(version), statement] = items.as_slice() else {
            return Err(IrError::Shape);
        };
        if head != HEAD {
            return Err(IrError::Shape);
        }
        let version = u32::try_from(*version).map_err(|_| IrError::Shape)?;
        if version > VERSION {
            return Err(IrError::Newer);
        }
        if version < *READS.start() {
            return Err(IrError::Older);
        }
        // A form from a later version, in a statement that says it is older,
        // would be read as what this build takes it for.
        if needs(statement) > version {
            return Err(IrError::Shape);
        }
        Ok(Self {
            version,
            statement: Statement::read(statement)?,
        })
    }

    /// The binary form: deterministic CBOR (D-84).
    pub fn encode(&self) -> Vec<u8> {
        self.node().encode()
    }

    /// Reads the binary form. Anything but the one form of a tree is
    /// refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, IrError> {
        Self::read(&Node::decode(bytes)?)
    }

    /// Reads the text form (D-87).
    pub fn parse(text: &str) -> Result<Self, IrError> {
        Self::read(&Node::parse(text)?)
    }
}

/// The text form.
impl fmt::Display for Versioned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.node().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn later_forms_need_later_versions() {
        let s = Statement::parse("(select (scan a.b b) (filter (> (cosine-distance v w) 1)))");
        let n = s.unwrap().node();
        assert_eq!(needs_in(&n, &[]), 1);
        assert_eq!(needs_in(&n, &[("cosine-distance", 3)]), 3);
        assert_eq!(needs_in(&n, &[("scan", 2), ("filter", 4)]), 4);
        // Only heads count: a column with a form's name is a name.
        assert_eq!(needs_in(&n, &[("v", 5)]), 1);
    }
}
