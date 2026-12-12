
#[cfg(all(test, windows, feature = "netverge-windows-test"))]
mod netverge_local_archive_acceptance {
    use crate::{cmd::backup, utils::dirs};
    use anyhow::{Result, ensure};
    use std::{env, fs, io::Read as _, path::PathBuf};
    struct OwnedFixture(PathBuf);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn local_archive_roundtrip() -> Result<()> {
        ensure!(env::var("RUNNER_ENVIRONMENT")? == "github-hosted");
        ensure!(env::var("NETVERGE_TEST_DISPOSABLE")? == "yes");
        ensure!(dirs::APP_ID == "io.github.dompling.netverge.mitm-test");
        let home = dirs::app_home_dir()?;
        ensure!(home == PathBuf::from(env::var("APPDATA")?).join(dirs::APP_ID));
        let sandbox = PathBuf::from(env::var("RUNNER_TEMP")?).join("nv-local-archive");
        ensure!(!home.try_exists()? && !sandbox.try_exists()?);
        fs::create_dir(&sandbox)?;
        let scratch_guard = OwnedFixture(sandbox.clone());
        fs::create_dir(&home)?;
        let home_guard = OwnedFixture(home.clone());

        let profile = b"name: synthetic\n";
        let config = b"mode: rule\n";
        let index = b"current: Lsample\nitems: []\n";
        let active = b"mode: direct\n";
        let asset = b"fixture workspace metadata\n";
        let dns = b"enable: false\n";
        let original = b"language: en\nwebdav_url: fixture-location\nwebdav_username: fixture-user\nwebdav_password: fixture-password\n";
        let nested = dirs::app_profiles_dir()?.join("Lsample");
        fs::create_dir_all(nested.join("notes"))?;
        fs::write(dirs::clash_path()?, config)?;
        fs::write(dirs::profiles_path()?, index)?;
        fs::write(dirs::verge_path()?, original)?;
        fs::write(home.join(crate::constants::files::DNS_CONFIG), dns)?;
        fs::write(dirs::app_profiles_dir()?.join("plain.yaml"), profile)?;
        fs::write(nested.join("config.yaml"), active)?;
        fs::write(nested.join("notes").join("sample.txt"), asset)?;
        fs::write(nested.join(".nvtmp-incomplete"), b"unfinished")?;
        fs::write(home.join("unrelated.local"), b"outside the allowlist")?;

        backup::create_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let list = backup::list_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure!(list.len() == 1 && list[0].content_length > 0);
        let generated = list[0].filename.as_str().to_owned();
        let source = dirs::local_backup_dir()?.join(&generated);
        ensure!(source.parent() == Some(dirs::local_backup_dir()?.as_path()));
        ensure!(source.metadata()?.len() == list[0].content_length);
        ensure!(!env::temp_dir().join(&generated).try_exists()?);
        let export = sandbox.join("out").join("synthetic-roundtrip.zip");
        backup::export_local_backup(generated, export.to_string_lossy().into_owned())
            .await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let archive_bytes = fs::read(&source)?;
        ensure!(archive_bytes == fs::read(&export)?);
        println!("PASS: local backup created, listed and exported byte-for-byte through the native commands; no staging ZIP");

        {
            let mut archive = zip::ZipArchive::new(fs::File::open(&export)?)?;
            let files: [(&str, &[u8]); 6] = [
                ("profiles/plain.yaml", profile),
                ("profiles/Lsample/config.yaml", active),
                ("profiles/Lsample/notes/sample.txt", asset),
                ("config.yaml", config),
                ("profiles.yaml", index),
                ("dns_config.yaml", dns),
            ];
            ensure!(archive.len() == files.len() + 2);
            let _ = archive.by_name("profiles/")?;
            for (name, expected) in files {
                let mut content = Vec::new();
                archive.by_name(name)?.read_to_end(&mut content)?;
                ensure!(content.as_slice() == expected, "unexpected archive member bytes: {name}");
            }
            let mut cleaned = String::new();
            archive.by_name("verge.yaml")?.read_to_string(&mut cleaned)?;
            let config: serde_json::Value = serde_yaml_ng::from_str(&cleaned)?;
            ensure!(config == serde_json::json!({"language": "en"}));
            ensure!(fs::read(dirs::verge_path()?)?.as_slice() == original);
            ensure!(archive.by_name("profiles/Lsample/.nvtmp-incomplete").is_err());
            ensure!(archive.by_name("unrelated.local").is_err());
            println!("PASS: exact ZIP inventory: 7 files and one profile directory; plain and nested bytes match, staged and unrelated files excluded");
            println!("PASS: exported verge.yaml has no WebDAV URL, username or password; source configuration unchanged");

            for i in 0..archive.len() {
                let entry = archive.by_index(i)?;
                let name = entry.name()?;
                crate::core::mitm::validate_backup_entry(name.as_ref(), entry.unix_mode())?;
            }
            let extracted = sandbox.join("extracted");
            fs::create_dir(&extracted)?;
            archive.extract(&extracted)?;
            for (name, expected) in files {
                ensure!(fs::read(extracted.join(name))?.as_slice() == expected);
            }
            ensure!(fs::read_to_string(extracted.join("verge.yaml"))? == cleaned);
            println!("PASS: all members accepted by the product validator and read back from disposable extraction; no live restore");
        }
        let export_name = export.to_string_lossy().into_owned();
        let imported = backup::import_local_backup(export_name.clone()).await.map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure!(imported == "synthetic-roundtrip.zip");
        let saved = dirs::local_backup_dir()?.join(&imported);
        ensure!(fs::read(&saved)? == archive_bytes);
        ensure!(backup::import_local_backup(export_name).await.is_err());
        ensure!(fs::read(saved)? == archive_bytes);
        ensure!(backup::list_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?.len() == 2);
        println!("PASS: local re-import preserves archive bytes and duplicate import refuses overwrite");
        drop(home_guard);
        drop(scratch_guard);
        ensure!(!home.try_exists()? && !sandbox.try_exists()?);
        println!("PASS: disposable test identity and scratch directory removed");
        Ok(())
    }
}
