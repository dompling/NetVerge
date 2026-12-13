//! Private child-process pipe RPC. Only admitted route-worker requests may
//! use the request body gate; no HTTP listener or frontend command.
use super::{
    SCRIPT_AUTHORIZATIONS, active_workspace_snapshot,
    script_authorization::request_gate::{self, Candidate, Context, PreparedRequestScript, RequestScope},
};
use crate::core::mitm::{Health, PUBLIC_STATE};
use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub(in crate::core::mitm) const PREFIX: &str = "NETVERGE_SCRIPT_BRIDGE ";
pub(in crate::core::mitm) const MAX_FRAME: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    session: String,
    id: u32,
    message: Message,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    // A struct variant enforces deny_unknown_fields for the empty payload;
    // a unit variant can silently ignore extra keys in an internally tagged enum.
    Ping {},
    PrepareMatched {
        scope: RequestScope,
    },
    PrepareResponse {
        scope: RequestScope,
        status: u16,
    },
    SelectMatched {
        ticket: u32,
        index: usize,
    },
    Accept {
        ticket: u32,
        body: Option<String>,
        headers: Option<Vec<(String, String)>>,
    },
    Cancel {
        ticket: u32,
    },
}

struct Selection {
    id: u32,
    scope: RequestScope,
    phase: &'static str,
    candidates: Vec<Candidate>,
    deadline: Instant,
}

struct Pending {
    id: u32,
    scope: RequestScope,
    prepared: PreparedRequestScript,
    deadline: Instant,
}

pub(in crate::core::mitm) struct Bridge {
    session: String,
    data: PathBuf,
    hosts: Vec<String>,
    generation: u64,
    alive: Arc<AtomicBool>,
    last_id: u32,
    pending: Option<Pending>,
    selection: Option<Selection>,
    handshaken: bool,
}

// Reuse the existing declarative header name/value validator, then apply
// the narrower script-only ASCII and reserved-name restrictions.
fn validate_header_patch(headers: &[(String, String)]) -> Result<()> {
    if headers.is_empty() {
        return Ok(());
    }
    let map: std::collections::BTreeMap<_, _> = headers.iter().cloned().collect();
    ensure!(map.len() == headers.len(), "duplicate script header");
    super::super::module_manifest::validate_header_map(map, "x-custom-", 91)?;
    for (name, value) in headers {
        ensure!(
            name == &name.to_ascii_lowercase() && value.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "invalid script header"
        );
        ensure!(
            ![
                "auth",
                "token",
                "secret",
                "password",
                "passwd",
                "cookie",
                "session",
                "credential",
                "jwt",
                "bearer",
                "api-key",
                "access-key",
                "private-key",
                "client-key",
                "signature",
                "forwarded",
                "proxy",
                "whistle",
                "route",
                "host"
            ]
            .iter()
            .any(|word| name[9..].contains(*word)),
            "reserved script header"
        );
    }
    Ok(())
}

fn response_scope_allowed(scope: &RequestScope, status: u16) -> bool {
    if !matches!(
        scope.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        return false;
    }
    if scope.body_len.is_some() {
        scope.method != "HEAD" && (200..=299).contains(&status) && !matches!(status, 204..=206)
    } else {
        matches!(status, 204 | 205 | 304) || (scope.method == "HEAD" && (200..=299).contains(&status) && status != 206)
    }
}

fn prepared_value(id: u32, prepared: &PreparedRequestScript) -> Value {
    json!({"ticket": id, "source": &prepared.source,
        "phase": prepared.phase(), "scriptName": prepared.script_name(), "argument": prepared.argument(), "timeoutMs": prepared.timeout_ms(),
        "requiresBody": prepared.requires_body(), "maxBodyBytes": prepared.max_body_bytes()})
}

impl Bridge {
    pub(in crate::core::mitm) fn new(
        session: String,
        data: PathBuf,
        hosts: Vec<String>,
        generation: u64,
    ) -> (Self, Arc<AtomicBool>) {
        let alive = Arc::new(AtomicBool::new(true));
        (
            Self {
                session,
                data,
                hosts,
                generation,
                alive: Arc::clone(&alive),
                last_id: 0,
                pending: None,
                selection: None,
                handshaken: false,
            },
            alive,
        )
    }

    fn active(&self) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let state = PUBLIC_STATE.lock();
        state.generation == Some(self.generation) && matches!(state.health, Health::LocalLinkHealthy)
    }

    // The channel has exactly one outstanding native ticket, and consumes
    // it on every accept attempt. No ticket state is persisted.
    fn dispatch(&mut self, id: u32, message: Message) -> Result<Value> {
        if matches!(message, Message::Ping {}) {
            ensure!(self.alive.load(Ordering::Acquire), "closed bridge");
            ensure!(!self.handshaken, "duplicate handshake");
            self.handshaken = true;
            return Ok(json!({"protocol": 1}));
        }
        ensure!(self.handshaken && self.active(), "worker is not ready");
        if self.pending.as_ref().is_some_and(|p| Instant::now() >= p.deadline) {
            self.pending = None;
        }
        if self.selection.as_ref().is_some_and(|p| Instant::now() >= p.deadline) {
            self.selection = None;
        }
        if let Message::Cancel { ticket } = &message {
            if self.selection.as_ref().is_some_and(|p| p.id == *ticket) {
                self.selection = None;
            } else {
                ensure!(self.pending.as_ref().is_some_and(|p| p.id == *ticket), "unknown ticket");
                self.pending = None;
            }
            return Ok(json!({}));
        }
        let mut grants = SCRIPT_AUTHORIZATIONS.lock();
        let snapshot = active_workspace_snapshot();
        let ctx = Context {
            mitm_dir: &self.data,
            workspace: &snapshot,
            active_hosts: &self.hosts,
            worker_session: &self.session,
        };
        let result = match message {
            message @ (Message::PrepareMatched { .. } | Message::PrepareResponse { .. }) => {
                ensure!(self.pending.is_none() && self.selection.is_none(), "script bridge busy");
                let (scope, phase) = match message {
                    Message::PrepareMatched { scope } => {
                        ensure!(
                            if scope.body_len.is_some() {
                                matches!(scope.method.as_str(), "POST" | "PUT" | "PATCH")
                            } else {
                                matches!(scope.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "DELETE")
                            },
                            "unsupported request method"
                        );
                        (scope, "http-request")
                    }
                    Message::PrepareResponse { scope, status } => {
                        ensure!(response_scope_allowed(&scope, status), "unsupported response scope");
                        (scope, "http-response")
                    }
                    _ => anyhow::bail!("invalid prepare message"),
                };
                ensure!(
                    scope.host.len() <= 253
                        && scope.path.len() <= 4096
                        && scope.body_len.is_none_or(|len| (1..=262_144).contains(&len)),
                    "unsupported body scope"
                );
                let candidates = request_gate::candidates(&mut grants, &ctx, &scope, phase)?;
                if candidates.is_empty() {
                    Value::Null
                } else if candidates[0].regex().is_none() {
                    let candidate = candidates.into_iter().next().context("no script candidate")?;
                    let prepared = request_gate::prepare_candidate(&mut grants, &ctx, scope.clone(), phase, candidate)?;
                    let value = prepared_value(id, &prepared);
                    self.pending = Some(Pending {
                        id,
                        scope,
                        prepared,
                        deadline: Instant::now() + Duration::from_secs(10),
                    });
                    value
                } else {
                    let patterns: Vec<_> = candidates.iter().map(Candidate::regex).collect();
                    let value = json!({"ticket": id, "candidates": patterns});
                    self.selection = Some(Selection {
                        id,
                        scope,
                        phase,
                        candidates,
                        deadline: Instant::now() + Duration::from_secs(10),
                    });
                    value
                }
            }
            Message::SelectMatched { ticket, index } => {
                ensure!(self.pending.is_none(), "script bridge busy");
                let selection = self
                    .selection
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("unknown selection"))?;
                ensure!(selection.id == ticket, "unknown selection");
                let candidate = selection
                    .candidates
                    .into_iter()
                    .nth(index)
                    .ok_or_else(|| anyhow::anyhow!("unknown candidate"))?;
                let scope = selection.scope;
                let prepared =
                    request_gate::prepare_candidate(&mut grants, &ctx, scope.clone(), selection.phase, candidate)?;
                let value = prepared_value(id, &prepared);
                self.pending = Some(Pending {
                    id,
                    scope,
                    prepared,
                    deadline: Instant::now() + Duration::from_secs(10),
                });
                value
            }
            Message::Accept { ticket, body, headers } => {
                let pending = self.pending.take().ok_or_else(|| anyhow::anyhow!("unknown ticket"))?;
                ensure!(pending.id == ticket, "unknown ticket");
                if let Some(patch) = &headers {
                    validate_header_patch(patch)?;
                }
                let body = request_gate::accept(&mut grants, &ctx, pending.prepared, &pending.scope, body)?;
                json!({"body": body, "headers": headers})
            }
            _ => anyhow::bail!("invalid bridge message"),
        };
        if !self.active() || active_workspace_snapshot() != snapshot {
            self.pending = None;
            self.selection = None;
            anyhow::bail!("script context changed");
        }
        drop(grants);
        Ok(result)
    }

    // Invalid framing, wrong identity or replay closes the protocol. Valid
    // requests denied by policy get a fixed error; never echo guest data.
    pub(in crate::core::mitm) fn receive(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        ensure!(raw.len() <= MAX_FRAME, "script bridge frame exceeds limit");
        let Frame { session, id, message } = serde_json::from_slice(raw)?;
        ensure!(
            self.alive.load(Ordering::Acquire) && session == self.session && id > 0 && id > self.last_id,
            "invalid script bridge identity or sequence"
        );
        self.last_id = id;
        let answer = match self.dispatch(id, message) {
            Ok(result) => json!({"session": self.session, "id": id, "ok": true, "result": result}),
            Err(_) => json!({"session": self.session, "id": id, "ok": false}),
        };
        let bytes = serde_json::to_vec(&answer)?;
        ensure!(bytes.len() <= MAX_FRAME, "script bridge response exceeds limit");
        Ok(bytes)
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.pending = None;
        self.selection = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bridge() -> Bridge {
        Bridge::new("session-a".into(), PathBuf::new(), vec![], 1).0
    }
    fn frame(session: &str, id: u32, message: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"session":session,"id":id,"message":message})).unwrap_or_default()
    }
    #[test]
    fn authenticated_handshake_and_sequence() -> Result<()> {
        let mut b = bridge();
        assert!(b.receive(&frame("other", 1, json!({"op":"ping"}))).is_err());
        let reply: Value = serde_json::from_slice(&b.receive(&frame("session-a", 1, json!({"op":"ping"})))?)?;
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["result"]["protocol"], 1);
        assert!(b.receive(&frame("session-a", 1, json!({"op":"ping"}))).is_err());
        assert!(b.receive(&vec![b'x'; MAX_FRAME + 1]).is_err());
        assert!(
            b.receive(&frame("session-a", 2, json!({"op":"ping","extra":true})))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn strict_wire_schema_rejects_extra_duplicate_missing_and_unknown_fields() {
        // Test deserialization itself, independent of readiness, sequence,
        // or the duplicate-handshake policy masking a malformed message.
        for message in [
            json!({"op":"ping"}),
            json!({"op":"prepare_matched","scope":{"host":"api.example.test","path":"/demo","method":"POST","bodyLen":3}}),
            json!({"op":"prepare_matched","scope":{"host":"api.example.test","path":"/demo","method":"GET","bodyLen":null}}),
            json!({"op":"prepare_response","status":200,"scope":{"host":"api.example.test","path":"/demo","method":"GET","bodyLen":3}}),
            json!({"op":"prepare_response","status":304,"scope":{"host":"api.example.test","path":"/demo","method":"GET","bodyLen":null}}),
            json!({"op":"accept","ticket":1,"body":"new"}),
            json!({"op":"accept","ticket":1,"body":null}),
            json!({"op":"accept","ticket":1,"body":null,"headers":[["x-custom-demo","yes"]]}),
            json!({"op":"cancel","ticket":1}),
            json!({"op":"select_matched","ticket":1,"index":0}),
        ] {
            let valid = frame("session-a", 1, message.clone());
            assert!(serde_json::from_slice::<Frame>(&valid).is_ok());
            let mut extra = message;
            extra["extra"] = json!(true);
            assert!(serde_json::from_slice::<Frame>(&frame("session-a", 1, extra)).is_err());
        }
        for message in [
            r#"{"op":"ping","op":"cancel","ticket":1}"#,
            r#"{"op":"accept","ticket":1,"ticket":2,"body":null}"#,
            r#"{"op":"cancel"}"#,
            r#"{"op":"unknown"}"#,
            r#"{"op":"prepare_matched","scope":{"host":"api.example.test","path":"/demo","method":"POST","bodyLen":3,"extra":true}}"#,
            r#"{"op":"prepare_matched","scope":{"host":"api.example.test","path":"/demo","method":"POST","bodyLen":3,"bodyLen":4}}"#,
        ] {
            let raw = format!(r#"{{"session":"session-a","id":1,"message":{message}}}"#);
            assert!(serde_json::from_str::<Frame>(&raw).is_err());
        }
        let extra_envelope = br#"{"session":"session-a","id":1,"message":{"op":"ping"},"extra":true}"#;
        assert!(serde_json::from_slice::<Frame>(extra_envelope).is_err());

        let mut fresh = bridge();
        assert!(
            fresh
                .receive(&frame("session-a", 1, json!({"op":"ping","extra":true})))
                .is_err()
        );
        assert!(!fresh.handshaken);
        assert_eq!(fresh.last_id, 0);
    }
    #[test]
    fn script_header_patch_rejects_reserved_duplicates_and_invalid_values() -> Result<()> {
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        validate_header_patch(&[pair("x-custom-demo", "yes")])?;
        for bad in [
            vec![pair("host", "other.test")],
            vec![pair("x-custom-token", "secret")],
            vec![pair("x-custom-demo", "a"), pair("x-custom-demo", "b")],
            vec![pair("X-Custom-Demo", "a")],
            vec![pair("x-custom-demo", "a\r\nb")],
            vec![pair("x-custom-demo", "é")],
            vec![pair("x-custom-demo", &"x".repeat(1025))],
        ] {
            assert!(validate_header_patch(&bad).is_err());
        }
        Ok(())
    }
    #[test]
    fn response_metadata_scope_cannot_admit_payload_or_streaming_status() {
        let scope = |method: &str, body_len| RequestScope {
            host: "api.example.test".into(),
            path: "/demo".into(),
            method: method.into(),
            body_len,
        };
        for (method, status) in [("HEAD", 200), ("GET", 204), ("GET", 205), ("GET", 304)] {
            assert!(response_scope_allowed(&scope(method, None), status));
            assert!(!response_scope_allowed(&scope(method, Some(1)), status));
        }
        for (method, status) in [
            ("GET", 200),
            ("HEAD", 206),
            ("GET", 101),
            ("GET", 302),
            ("CONNECT", 204),
        ] {
            assert!(!response_scope_allowed(&scope(method, None), status));
        }
    }
    #[test]
    fn denies_unready_worker_and_closed_session() -> Result<()> {
        let mut b = bridge();
        let reply: Value = serde_json::from_slice(&b.receive(&frame(
            "session-a",
            1,
            json!({"op":"accept","ticket":1,"body":"x"}),
        ))?)?;
        assert_eq!(reply["ok"], false);
        b.alive.store(false, Ordering::Release);
        assert!(b.receive(&frame("session-a", 2, json!({"op":"ping"}))).is_err());
        Ok(())
    }
}
