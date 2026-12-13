//! Offline comparison only. A match is not an authorization to apply.
//! The caller must supply an explicit approved review and a fresh snapshot from
//! trusted state, under the same lock as any future write. Never construct an
//! approved review from display history or an untrusted manifest.

#[derive(Clone, Copy)]
pub(super) struct ReviewIdentity<'a> {
    pub(super) profile_uid: &'a str,
    pub(super) module_id: &'a str,
    pub(super) manifest_sha256: &'a str,
    pub(super) revision_sha256: &'a str,
    pub(super) baseline_sha256: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReviewIdentityError {
    InvalidIdentity,
    ProfileChanged,
    ModuleChanged,
    ManifestChanged,
    RevisionChanged,
    BaselineChanged,
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_identity(identity: &ReviewIdentity<'_>) -> bool {
    !identity.profile_uid.trim().is_empty()
        && !identity.module_id.trim().is_empty()
        && valid_digest(identity.manifest_sha256)
        && valid_digest(identity.revision_sha256)
        && identity.baseline_sha256.is_none_or(valid_digest)
}

/// Compare the reviewed manifest and verified full revision (including assets)
/// with the current candidate, profile, module and approved baseline. A missing
/// baseline is distinct from an invalid or different baseline.
pub(super) fn check_review_identity(
    reviewed: &ReviewIdentity<'_>,
    current: &ReviewIdentity<'_>,
) -> Result<(), ReviewIdentityError> {
    if !valid_identity(reviewed) || !valid_identity(current) {
        return Err(ReviewIdentityError::InvalidIdentity);
    }
    if reviewed.profile_uid != current.profile_uid {
        return Err(ReviewIdentityError::ProfileChanged);
    }
    if reviewed.module_id != current.module_id {
        return Err(ReviewIdentityError::ModuleChanged);
    }
    if reviewed.manifest_sha256 != current.manifest_sha256 {
        return Err(ReviewIdentityError::ManifestChanged);
    }
    if reviewed.revision_sha256 != current.revision_sha256 {
        return Err(ReviewIdentityError::RevisionChanged);
    }
    if reviewed.baseline_sha256 != current.baseline_sha256 {
        return Err(ReviewIdentityError::BaselineChanged);
    }
    Ok(())
}
