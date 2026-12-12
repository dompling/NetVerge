
#[cfg(all(test, windows, feature = "netverge-windows-test"))]
mod netverge_local_restore_retention {
    use super::local_restore;
    use crate::utils::dirs;
    use anyhow::{Context as _, Result, ensure};
    use sha2::{Digest, Sha256};
    use std::{env, fs, os::windows::fs::OpenOptionsExt, path::{Path, PathBuf}};

    const NAMES: [&str; 3] = ["config.yaml", "verge.yaml", "profiles.yaml"];
    const ORIGINAL: [&[u8]; 3] = [b"mode: rule\n", b"language: fr\n", b"items: []\n"];
    const FIRST: [&[u8]; 3] = [b"mode: direct\n", b"language: en\n", b"items: [test]\n"];

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only the two test replacements ever receive the read-only attribute.
            for name in &NAMES[..2] {
                let path = self.0.join(name);
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.is_file() && meta.permissions().readonly() {
                        let mut permissions = meta.permissions();
                        permissions.set_readonly(false);
                        let _ = fs::set_permissions(&path, permissions);
                    }
                }
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn retained(home: &Path) -> Result<PathBuf> {
        let mut found = Vec::new();
        for entry in fs::read_dir(home)? {
            let item = entry?;
            if item.file_name().to_string_lossy().starts_with(".nvtmp-restore-") {
                ensure!(item.file_type()?.is_dir());
                found.push(item.path());
            }
        }
        ensure!(found.len() == 1, "expected one retained scratch, got {}", found.len());
        let scratch = found.remove(0);
        for (i, bytes) in ORIGINAL.iter().take(2).enumerate() {
            ensure!(fs::read(scratch.join(i.to_string()))?.as_slice() == *bytes);
        }
        Ok(scratch)
    }

    fn live_hashes(home: &Path) -> Result<Vec<[u8; 32]>> {
        let mut hashes = Vec::new();
        for (i, name) in NAMES.iter().enumerate() {
            let bytes = fs::read(home.join(name))?;
            let expected = if i < 2 { FIRST[i] } else { ORIGINAL[i] };
            ensure!(bytes.as_slice() == expected, "unexpected live bytes at index {i}");
            hashes.push(Sha256::digest(&bytes).into());
        }
        Ok(hashes)
    }

    #[tokio::test]
    async fn incomplete_rollback_retains_originals() -> Result<()> {
        ensure!(env::var("RUNNER_ENVIRONMENT")? == "github-hosted");
        ensure!(env::var("NETVERGE_TEST_DISPOSABLE")? == "yes");
        ensure!(env::var("GITHUB_REPOSITORY")? == "dompling/NetVerge");
        ensure!(env::var("GITHUB_REF")? == "refs/heads/test/windows-local-backup-archive");
        ensure!(env::var_os("NETVERGE_MITM_ROUTE_DEV_CONFIG").is_none());
        ensure!(dirs::APP_ID == "io.github.dompling.netverge.mitm-test");
        let home = dirs::app_home_dir()?;
        ensure!(home == PathBuf::from(env::var("APPDATA")?).join(dirs::APP_ID));
        ensure!(!home.try_exists()?);
        fs::create_dir(&home)?;
        let fixture = Fixture(home.clone());
        let paths = NAMES.map(PathBuf::from);
        for (relative, bytes) in paths.iter().zip(ORIGINAL) {
            fs::write(home.join(relative), bytes)?;
        }

        // A real, self-owned sharing violation stops the third publication.
        // The first two staged files can move to vacant names, but Windows
        // refuses to replace their read-only destinations during compensation.
        let busy = fs::OpenOptions::new().read(true).share_mode(0).open(home.join(&paths[2]))?;
        let first = local_restore::extract(&home, &paths, |stage| {
            for (i, relative) in paths.iter().enumerate() {
                let staged = stage.join(relative);
                fs::write(&staged, FIRST[i])?;
                if i < 2 {
                    let mut permissions = fs::metadata(&staged)?.permissions();
                    permissions.set_readonly(true);
                    fs::set_permissions(&staged, permissions)?;
                }
            }
            Ok(())
        });
        drop(busy);
        let err = first.err().context("expected a late sharing violation")?;
        let cause = err.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error);
        let message = err.to_string();
        ensure!(cause == Some(32), "unexpected publication error: {err:#}");
        ensure!(message.contains("restore rollback incomplete") && message.contains("os error 5)"),
            "expected access denied while undoing publication: {err:#}");
        let scratch = retained(&home)?;
        ensure!(message.ends_with(&scratch.display().to_string()));
        let before = live_hashes(&home)?;
        println!("RESULT: publish_error=32 rollback_error=5 retained_scratch=1 originals_byte_exact=2/2");

        // The second transaction must neither reuse the retained directory nor
        // change the live files when it fails the write check on the first target.
        let mut distinct = false;
        let retry = local_restore::extract(&home, &paths, |stage| {
            distinct = stage.parent().context("missing second scratch")? != scratch.as_path();
            ensure!(distinct);
            for relative in &paths {
                fs::write(stage.join(relative), b"attempt: second\n")?;
            }
            Ok(())
        });
        let error = retry.err().context("second publication unexpectedly succeeded")?;
        ensure!(distinct && error.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error) == Some(5),
            "expected a fresh transaction and write refusal: {error:#}");
        ensure!(retained(&home)? == scratch);
        let after = live_hashes(&home)?;
        ensure!(after.len() == 3 && before == after);
        println!("PASS: retry_error=5 distinct_stage=true live_sha256_unchanged=3/3 originals_byte_exact=2/2 retained_scratch=1 retry_scratch=0");
        drop(fixture);
        ensure!(!home.try_exists()?);
        println!("PASS: disposable identity and retained synthetic files removed after verification");
        Ok(())
    }
}
