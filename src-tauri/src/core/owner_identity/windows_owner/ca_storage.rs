//! Windows test-fixture preflight. Read security descriptors, never key bytes.
//! Existing data is checked, not re-ACL'd: changing a legacy directory cannot
//! establish that private material was never accessible to someone else.
use super::{LocalSecurityDescriptor, current_sid, open_no_reparse, wide_path};
use anyhow::{Context as _, Result, ensure};
use std::ffi::c_void;
use std::os::windows::{fs::MetadataExt as _, io::AsRawHandle as _};
use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GENERIC_ALL, GENERIC_WRITE};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce, IsValidAcl, IsValidSid,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, GetFileInformationByHandle,
    READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

const MAX_ENTRIES: usize = 8192;
const MUTATE_PARENT: u32 = GENERIC_ALL
    | GENERIC_WRITE
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | FILE_DELETE_CHILD
    | FILE_ADD_FILE
    | FILE_ADD_SUBDIRECTORY
    | FILE_WRITE_ATTRIBUTES
    | FILE_WRITE_EA;
mod policy;
use policy::{AclPolicy, StorageKind};

fn trusted(sid: PSID, user: PSID) -> bool {
    !sid.is_null()
        && unsafe {
            IsValidSid(sid) != 0
                && (EqualSid(sid, user) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0)
        }
}

fn inspect_handle(file: &std::fs::File, kind: StorageKind, user: PSID) -> Result<()> {
    let (mut owner, mut acl, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut acl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    ensure!(
        rc == 0 && !descriptor.is_null(),
        "cannot read the Windows CA storage security descriptor ({rc})"
    );
    let _descriptor = LocalSecurityDescriptor(descriptor);
    ensure!(trusted(owner, user), "untrusted Windows CA storage owner");
    ensure!(
        !acl.is_null() && unsafe { IsValidAcl(acl) } != 0,
        "missing or invalid Windows CA storage DACL"
    );
    let mut policy = AclPolicy::new(kind);
    for index in 0..u32::from(unsafe { (*acl).AceCount }) {
        let mut entry = std::ptr::null_mut();
        ensure!(
            unsafe { GetAce(acl, index, &mut entry) } != 0 && !entry.is_null(),
            "unreadable Windows CA storage ACE"
        );
        let header = unsafe { &*entry.cast::<ACE_HEADER>() };
        if header.AceType == policy::DENY {
            continue;
        }
        ensure!(
            header.AceType == policy::ALLOW,
            "unsupported ACE in Windows CA storage DACL"
        );
        // A simple allow's trustee is a variable-sized SID. Reject a short ACE
        // before constructing a reference or handing its SID to the Win32 API.
        let offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        let bytes = usize::from(header.AceSize);
        ensure!(bytes >= offset + 8, "invalid allow ACE in Windows CA storage");
        let sid_length = 8 + 4 * usize::from(unsafe { *entry.cast::<u8>().add(offset + 1) });
        ensure!(sid_length <= bytes - offset, "invalid SID size in Windows CA storage");
        let ace = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
        let principal = std::ptr::addr_of!(ace.SidStart).cast_mut().cast::<c_void>();
        ensure!(
            policy.accept_allow(
                trusted(principal, user),
                header.AceFlags,
                ace.Mask != 0,
                ace.Mask & MUTATE_PARENT != 0
            ),
            "Windows CA storage grants access to an untrusted principal"
        );
    }
    ensure!(
        policy.complete(),
        "Windows CA storage lacks inheritable private access for new files and directories"
    );
    if kind == StorageKind::Key {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        ensure!(
            unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0 && info.nNumberOfLinks == 1,
            "Windows CA key must be an ordinary single-link file"
        );
    }
    Ok(())
}

fn inspect_path(path: &Path, kind: StorageKind, user: PSID) -> Result<()> {
    let file = open_no_reparse(path, kind != StorageKind::Key, READ_CONTROL)?;
    inspect_handle(&file, kind, user)
}

fn inspect_tree(root: &Path, user: PSID) -> Result<bool> {
    let mut found_root_key = false;
    let mut pending = vec![root.to_owned()];
    let mut count = 0;
    while let Some(dir) = pending.pop() {
        inspect_path(&dir, StorageKind::Directory, user)?;
        for entry in std::fs::read_dir(dir)? {
            count += 1;
            ensure!(count <= MAX_ENTRIES, "Windows CA storage exceeds inspection limit");
            let path = entry?.path();
            let meta = std::fs::symlink_metadata(&path)?;
            ensure!(
                meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                "reparse point in Windows CA storage"
            );
            if meta.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("key")) {
                inspect_path(&path, StorageKind::Key, user)?;
                found_root_key |= path.file_name().is_some_and(|name| {
                    name.eq_ignore_ascii_case("root.key") || name.eq_ignore_ascii_case("root_new.key")
                });
            }
        }
    }
    Ok(found_root_key)
}

// The descriptor is applied by CreateDirectoryW itself, not after creation.
fn create_directory(root: &Path, descriptor: &LocalSecurityDescriptor) -> Result<()> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    if unsafe { CreateDirectoryW(wide_path(root)?.as_ptr(), &attributes) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error).context("cannot create private Windows CA storage");
        }
    }
    Ok(())
}

pub(crate) fn ensure_private_ca_directory(root: &Path) -> Result<()> {
    let parent = root.parent().context("Windows CA storage has no app data parent")?;
    let sid = current_sid()?;
    let descriptor = LocalSecurityDescriptor::from_sddl(&format!(
        "O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    ))?;
    let user = descriptor.owner()?;
    inspect_path(parent, StorageKind::Parent, user)?;
    create_directory(root, &descriptor)?;
    inspect_path(root, StorageKind::Directory, user)
}

pub(crate) fn verify_private_ca_storage(root: &Path, key_required: bool) -> Result<()> {
    let descriptor = LocalSecurityDescriptor::from_sid(&current_sid()?)?;
    let user = descriptor.owner()?;
    inspect_path(
        root.parent().context("Windows CA storage has no app data parent")?,
        StorageKind::Parent,
        user,
    )?;
    let found_key = inspect_tree(root, user)?;
    ensure!(
        !key_required || found_key,
        "Windows CA root key is missing at readiness"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Use random private directories and inert text files; no CA, TLS service
    // or user certificate store is created, queried, or modified.
    #[test]
    fn private_storage_accepts_inheritance_and_rejects_foreign_access_without_repairing() -> Result<()> {
        let sid = current_sid()?;
        let trusted = LocalSecurityDescriptor::from_sddl(&format!(
            "O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ))?;
        let mut suffix = [0u8; 16];
        getrandom::fill(&mut suffix).context("could not name the dummy ACL fixture")?;
        let temp = std::env::temp_dir().join(format!("netverge-storage-{:032x}", u128::from_le_bytes(suffix)));
        create_directory(&temp, &trusted)?;
        let result = (|| -> Result<()> {
            let root = temp.join("storage");
            ensure_private_ca_directory(&root)?;
            verify_private_ca_storage(&root, false)?;
            assert!(verify_private_ca_storage(&root, true).is_err());
            let nested = root.join("public-test-fixture");
            std::fs::create_dir(&nested)?;
            let dummy = nested.join("root.key");
            std::fs::write(&dummy, b"not a secret")?;
            verify_private_ca_storage(&root, true)?;
            let second_name = nested.join("second-name");
            std::fs::hard_link(&dummy, &second_name)?;
            assert!(verify_private_ca_storage(&root, true).is_err());
            std::fs::remove_file(second_name)?;
            let unsafe_dir = nested.join("permissive");
            let readable =
                LocalSecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FR;;;WD)"))?;
            create_directory(&unsafe_dir, &readable)?;
            assert!(verify_private_ca_storage(&root, true).is_err());
            std::fs::remove_dir(unsafe_dir)?;
            verify_private_ca_storage(&root, true)?;
            // Explicitly broaden only the inert test marker and confirm the guard
            // refuses it on both reads rather than silently rewriting its ACL.
            let file = super::super::open_file(&dummy)?;
            readable.apply_dacl(file.as_raw_handle())?;
            drop(file);
            assert!(verify_private_ca_storage(&root, true).is_err());
            assert!(verify_private_ca_storage(&root, true).is_err());
            assert_eq!(std::fs::read(dummy)?, b"not a secret");
            Ok(())
        })();
        std::fs::remove_dir_all(temp)?;
        result
    }
}
