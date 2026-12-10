//! Pure decision logic for simple access-allowed ACEs. The native adapter
//! rejects unsupported ACE forms before passing anything here.
pub(super) const ALLOW: u8 = 0;
pub(super) const DENY: u8 = 1;
const OBJECT_INHERIT: u8 = 0x01;
const CONTAINER_INHERIT: u8 = 0x02;
const NO_PROPAGATE: u8 = 0x04;
const INHERIT_ONLY: u8 = 0x08;
const CHILDREN: u8 = OBJECT_INHERIT | CONTAINER_INHERIT;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum StorageKind {
    Parent,
    Directory,
    Key,
}

pub(super) struct AclPolicy {
    kind: StorageKind,
    inherited: u8,
}

impl AclPolicy {
    pub(super) const fn new(kind: StorageKind) -> Self {
        Self { kind, inherited: 0 }
    }

    pub(super) const fn accept_allow(
        &mut self,
        trusted: bool,
        flags: u8,
        grants_any: bool,
        can_mutate_parent: bool,
    ) -> bool {
        if trusted {
            if grants_any && flags & NO_PROPAGATE == 0 {
                self.inherited |= flags & CHILDREN;
            }
            true
        } else {
            // A protected new child may be inside a readable app data parent,
            // but untrusted principals must not be able to replace it.
            matches!(self.kind, StorageKind::Parent) && (flags & INHERIT_ONLY != 0 || !can_mutate_parent)
        }
    }

    pub(super) const fn complete(&self) -> bool {
        !matches!(self.kind, StorageKind::Directory) || self.inherited == CHILDREN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_and_directory_reject_every_foreign_allow() {
        for kind in [StorageKind::Key, StorageKind::Directory] {
            for flags in [0, CHILDREN, INHERIT_ONLY] {
                assert!(!AclPolicy::new(kind).accept_allow(false, flags, true, false));
            }
        }
    }

    #[test]
    fn parent_may_be_readable_but_not_replaceable_by_another_principal() {
        let mut parent = AclPolicy::new(StorageKind::Parent);
        assert!(parent.accept_allow(false, 0, true, false));
        assert!(!parent.accept_allow(false, 0, true, true));
        assert!(parent.accept_allow(false, INHERIT_ONLY, true, true));
    }

    #[test]
    fn directory_needs_private_inheritance_for_both_children_and_grandchildren() {
        let mut dir = AclPolicy::new(StorageKind::Directory);
        assert!(dir.accept_allow(true, CHILDREN | NO_PROPAGATE, true, true));
        assert!(!dir.complete());
        assert!(dir.accept_allow(true, CHILDREN, false, false));
        assert!(!dir.complete());
        assert!(dir.accept_allow(true, OBJECT_INHERIT, true, false));
        assert!(!dir.complete());
        assert!(dir.accept_allow(true, CONTAINER_INHERIT, true, false));
        assert!(dir.complete());
    }
}
