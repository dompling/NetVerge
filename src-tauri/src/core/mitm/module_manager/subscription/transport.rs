use anyhow::{Context as _, Result, ensure};
use reqwest::{Client, Url, header};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use crate::core::mitm::module_manifest::MAX_MANIFEST_BYTES;

const DEADLINE: Duration = Duration::from_secs(15);
const MAX_ADDRESSES: usize = 32;

fn source_url(source: &str) -> Result<Url> {
    ensure!(
        source.len() <= 4096 && !source.chars().any(char::is_control) && !source.contains('\\'),
        "Enter a public HTTPS manifest URL without credentials or a fragment"
    );
    let url = Url::parse(source).map_err(|_| anyhow::anyhow!("Enter a public HTTPS manifest URL"))?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "Enter a public HTTPS manifest URL without credentials or a fragment"
    );
    Ok(url)
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !matches!(a, 0 | 10 | 127 | 224..=255)
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 169 && b == 254)
                && !(a == 172 && (16..=31).contains(&b))
                && !(a == 192 && (b == 168 || (b == 0 && c == 0) || (b == 88 && c == 99)))
                && !(a == 198 && matches!(b, 18 | 19))
                && !v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            // Global unicast only; exclude special assignments, translation/
            // tunnel mechanisms and documentation prefixes.
            (a & 0xe000) == 0x2000
                && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
                && a != 0x2002
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

fn check_addresses(addrs: &[SocketAddr]) -> Result<()> {
    ensure!(
        !addrs.is_empty() && addrs.len() <= MAX_ADDRESSES && addrs.iter().all(|a| public_address(a.ip())),
        "Subscription source must resolve only to public addresses"
    );
    Ok(())
}

fn append_chunk(bytes: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    ensure!(
        chunk.len() <= MAX_MANIFEST_BYTES.saturating_sub(bytes.len()),
        "Subscription manifest exceeds 64 KiB"
    );
    bytes.extend_from_slice(chunk);
    Ok(())
}

async fn fetch_once(url: Url) -> Result<String> {
    let host = url
        .host_str()
        .context("Missing subscription host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = url.port_or_known_default().context("Missing subscription port")?;
    let addrs: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| anyhow::anyhow!("Cannot resolve subscription source"))?
        .take(MAX_ADDRESSES + 1)
        .collect();
    check_addresses(&addrs)?;
    // Pin the checked answer to this connection while preserving TLS hostname
    // verification. No proxy, redirects, ambient cookies or follow-up asset GETs.
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .resolve_to_addrs(host, &addrs)
        .timeout(DEADLINE)
        .build()
        .context("Cannot initialize subscription client")?;
    let mut response = client
        .get(url)
        .header(header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Cannot fetch subscription manifest over HTTPS"))?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Subscription source returned HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_none_or(|v| v.as_bytes().eq_ignore_ascii_case(b"identity")),
        "Subscription manifest must use identity encoding"
    );
    ensure!(
        response.content_length().is_none_or(|n| n <= MAX_MANIFEST_BYTES as u64),
        "Subscription manifest exceeds 64 KiB"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("Incomplete subscription manifest"))?
    {
        append_chunk(&mut bytes, &chunk)?;
    }
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("Subscription manifest must be UTF-8"))
}

pub(super) async fn fetch(source: &str) -> Result<String> {
    let url = source_url(source)?;
    tokio::time::timeout(DEADLINE, fetch_once(url))
        .await
        .context("Subscription preview timed out")?
}

#[cfg(test)]
mod tests {
    use super::{append_chunk, check_addresses, public_address, source_url};
    use crate::core::mitm::module_manifest::MAX_MANIFEST_BYTES;
    use anyhow::Result;

    #[test]
    fn single_public_https_source_only() -> Result<()> {
        assert!(source_url("https://example.com/module.yaml?revision=2").is_ok());
        for invalid in [
            "http://example.com/m",
            "file:///m",
            "https://u:p@example.com/m",
            "https://example.com/m#part",
        ] {
            assert!(source_url(invalid).is_err());
        }
        for reserved in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "64:ff9b::1",
            "2002::1",
            "2001:db8::1",
            "3fff::1",
        ] {
            assert!(!public_address(reserved.parse()?));
        }
        assert!(public_address("2606:4700::1".parse()?));
        assert!(check_addresses(&["1.1.1.1:443".parse()?]).is_ok());
        assert!(check_addresses(&["1.1.1.1:443".parse()?, "127.0.0.1:443".parse()?]).is_err());
        Ok(())
    }

    #[test]
    fn bounded_even_without_a_content_length() -> Result<()> {
        let mut bytes = vec![0; MAX_MANIFEST_BYTES - 1];
        append_chunk(&mut bytes, &[1])?;
        assert!(append_chunk(&mut bytes, &[2]).is_err());
        assert_eq!(bytes.len(), MAX_MANIFEST_BYTES);
        Ok(())
    }
}
