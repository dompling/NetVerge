//! Check the packaged identity before opening a profile, a singleton socket or the service.
use anyhow::{Result, ensure};

const PRODUCT_ID: &str = "io.github.clash-verge-rev.clash-verge-rev";
const DEBUG_ID: &str = "io.github.clash-verge-rev.clash-verge-rev.dev";
pub(crate) const TEST_ID: &str = "io.github.dompling.netverge.mitm-test";

struct ServiceIdentity<'a> {
    name: &'a str,
    pipe: &'a str,
    slug: &'a str,
}

impl ServiceIdentity<'_> {
    fn validate(&self, test_build: bool, app_id: &str) -> Result<()> {
        let recognized = if test_build {
            app_id == TEST_ID
        } else {
            app_id == PRODUCT_ID || (cfg!(debug_assertions) && app_id == DEBUG_ID)
        };
        ensure!(
            recognized,
            "Windows package identifier does not match the selected build"
        );
        let (name, pipe, slug) = if test_build {
            (
                "clash_verge_service_dev",
                r"\\.\pipe\clash-verge-service-dev",
                "clash-verge-service-dev",
            )
        } else {
            (
                "clash_verge_service",
                r"\\.\pipe\clash-verge-service",
                "clash-verge-service",
            )
        };
        ensure!(
            self.name == name && self.pipe == pipe && self.slug == slug,
            "linked service identity does not match the Windows package; refusing to start"
        );
        Ok(())
    }
}

/// An ordinary EXE returns 78 for the test-only switch only after verifying its real product identity.
pub(crate) fn check(app_id: &str, preflight: bool) -> Result<Option<u8>> {
    let test_build = cfg!(feature = "netverge-windows-test");
    ServiceIdentity {
        name: clash_verge_service_ipc::WINDOWS_SERVICE_NAME,
        pipe: clash_verge_service_ipc::IPC_PATH,
        slug: clash_verge_service_ipc::SERVICE_SLUG,
    }
    .validate(test_build, app_id)?;
    Ok(preflight.then_some(if test_build { 0 } else { 78 }))
}

#[cfg(test)]
mod tests {
    use super::{DEBUG_ID, PRODUCT_ID, ServiceIdentity, TEST_ID};
    use anyhow::Result;

    #[test]
    fn linked_client_only_accepts_its_package() -> Result<()> {
        let (id, other, exit) = if cfg!(feature = "netverge-windows-test") {
            (TEST_ID, PRODUCT_ID, 0)
        } else {
            (PRODUCT_ID, TEST_ID, 78)
        };
        assert_eq!(super::check(id, true)?, Some(exit));
        assert_eq!(super::check(id, false)?, None);
        assert!(super::check(other, false).is_err());
        Ok(())
    }

    #[test]
    fn windows_package_isolation_rejects_mixed_identities() {
        let stable = ServiceIdentity {
            name: "clash_verge_service",
            pipe: r"\\.\pipe\clash-verge-service",
            slug: "clash-verge-service",
        };
        let test = ServiceIdentity {
            name: "clash_verge_service_dev",
            pipe: r"\\.\pipe\clash-verge-service-dev",
            slug: "clash-verge-service-dev",
        };
        let product = PRODUCT_ID;
        assert!(stable.validate(false, product).is_ok());
        assert!(test.validate(true, TEST_ID).is_ok());
        assert!(stable.validate(true, TEST_ID).is_err());
        assert_eq!(stable.validate(false, DEBUG_ID).is_ok(), cfg!(debug_assertions));
        assert!(stable.validate(false, "invalid.example.unrelated").is_err());
        assert!(test.validate(true, "invalid.example.unrelated").is_err());
        assert!(test.validate(false, product).is_err());
        assert!(test.validate(true, product).is_err());
        assert!(stable.validate(false, TEST_ID).is_err());
        for mixed in [
            ServiceIdentity {
                name: stable.name,
                ..test
            },
            ServiceIdentity {
                pipe: stable.pipe,
                ..test
            },
            ServiceIdentity {
                slug: stable.slug,
                ..test
            },
        ] {
            assert!(mixed.validate(true, TEST_ID).is_err());
        }
    }
}
