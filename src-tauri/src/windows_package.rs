//! Check the packaged identity before opening a profile, a singleton socket or the service.
use anyhow::{Result, ensure};

pub(crate) const TEST_ID: &str = "io.github.dompling.netverge.mitm-test";

struct ServiceIdentity<'a> {
    name: &'a str,
    pipe: &'a str,
    slug: &'a str,
}

impl ServiceIdentity<'_> {
    fn validate(&self, test_build: bool, app_id: &str, preflight: bool) -> Result<()> {
        ensure!(
            test_build == (app_id == TEST_ID) && (!preflight || test_build),
            "Windows test package identifier does not match the selected build"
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

pub(crate) fn check(app_id: &str, preflight: bool) -> Result<()> {
    ServiceIdentity {
        name: clash_verge_service_ipc::WINDOWS_SERVICE_NAME,
        pipe: clash_verge_service_ipc::IPC_PATH,
        slug: clash_verge_service_ipc::SERVICE_SLUG,
    }
    .validate(cfg!(feature = "netverge-windows-test"), app_id, preflight)
}

#[cfg(test)]
mod tests {
    use super::{ServiceIdentity, TEST_ID};

    #[test]
    fn linked_client_only_accepts_its_package() {
        let test_client = cfg!(feature = "netverge-windows-test");
        assert_eq!(super::check(TEST_ID, true).is_ok(), test_client);
        assert_eq!(
            super::check("io.github.clash-verge-rev.clash-verge-rev", false).is_ok(),
            !test_client
        );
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
        let product = "io.github.clash-verge-rev.clash-verge-rev";
        assert!(stable.validate(false, product, false).is_ok());
        assert!(test.validate(true, TEST_ID, true).is_ok());
        assert!(stable.validate(true, TEST_ID, false).is_err());
        assert!(stable.validate(false, product, true).is_err());
        assert!(test.validate(false, product, false).is_err());
        assert!(test.validate(true, product, false).is_err());
        assert!(stable.validate(false, TEST_ID, false).is_err());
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
            assert!(mixed.validate(true, TEST_ID, false).is_err());
        }
    }
}
