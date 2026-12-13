//! In-memory retention and exact rollback selection only. This module does
//! not persist bytes, change an active revision, or control a running core.

use super::review_identity::{ReviewIdentity, check_review_identity};
use super::review_staging::StagingPlan;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RollbackSelectionError {
    InvalidCurrent,
    WrongScope,
    RetentionFull,
    RevisionConflict,
    CurrentChanged,
    AlreadyActive,
    NotRetained,
}

pub(super) struct RetainedRevisions<'a> {
    entries: Vec<ReviewIdentity<'a>>,
    capacity: usize,
}

impl<'a> RetainedRevisions<'a> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: Vec::new(),
            capacity,
        }
    }

    /// No automatic eviction: a full catalog rejects new entries.
    pub(super) fn retain_approved(
        &mut self,
        plan: &StagingPlan<'a>,
    ) -> Result<(), RollbackSelectionError> {
        let reviewed = *plan.identity();
        for saved in &self.entries {
            let same_scope =
                saved.profile_uid == reviewed.profile_uid && saved.module_id == reviewed.module_id;
            if !same_scope {
                return Err(RollbackSelectionError::WrongScope);
            }
            if saved.revision_sha256 == reviewed.revision_sha256 {
                return if saved.manifest_sha256 == reviewed.manifest_sha256 {
                    Ok(())
                } else {
                    Err(RollbackSelectionError::RevisionConflict)
                };
            }
        }
        if self.entries.len() >= self.capacity {
            return Err(RollbackSelectionError::RetentionFull);
        }
        self.entries.push(reviewed);
        Ok(())
    }

    /// The requested revision must still be retained, and the active
    /// revision must not have changed since the operator selected a target.
    pub(super) fn select(
        &self,
        current: &ReviewIdentity<'_>,
        expected_current: &str,
        target: &str,
    ) -> Result<&ReviewIdentity<'a>, RollbackSelectionError> {
        if check_review_identity(current, current).is_err() {
            return Err(RollbackSelectionError::InvalidCurrent);
        }
        if current.revision_sha256 != expected_current {
            return Err(RollbackSelectionError::CurrentChanged);
        }
        if target == current.revision_sha256 {
            return Err(RollbackSelectionError::AlreadyActive);
        }
        self.entries
            .iter()
            .find(|saved| {
                saved.profile_uid == current.profile_uid
                    && saved.module_id == current.module_id
                    && saved.revision_sha256 == target
            })
            .ok_or(RollbackSelectionError::NotRetained)
    }
}
