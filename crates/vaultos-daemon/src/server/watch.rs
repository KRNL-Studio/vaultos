//! Human render authorizations live only in the unlocked owner. Each permits the
//! original process to re-read the same references, never to supply new ones.
//! The store mutex always precedes the registry mutex. Polling does not reset idle lock.
use super::{api, human, Reply, Shared};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultos_core::admin::WatchQuery;
use vaultos_core::crypto::{ct_eq, hex, random_array, random_id, sha256};
use vaultos_core::model::HUMAN;
use vaultos_core::refs::SecretRef;
use vaultos_core::Store;
use zeroize::Zeroize;

const MAX_WATCHES: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: Action,
    id: String,
    token: String,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Poll,
    Fetch,
    Cancel,
}

struct Watch {
    token_hash: [u8; 32],
    pid: i32,
    expires: Instant,
    refs: Vec<SecretRef>,
    identity: [u8; 32],
}

#[derive(Default)]
pub(super) struct Registry {
    watches: BTreeMap<String, Watch>,
    epoch: u64,
}

/// Snapshot identities before asking the human. Do not reveal whether a
/// reference exists, or any lookup error, until the caller has been confirmed.
pub(super) struct Review {
    epoch: u64,
    identity: Option<[u8; 32]>,
}

pub(super) async fn review(shared: Arc<Shared>, refs: Vec<SecretRef>) -> Result<Review, Reply> {
    tokio::task::spawn_blocking(move || {
        shared.with_store(|store| Review {
            epoch: shared
                .watches
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .epoch,
            identity: store.watch_identity(&refs).ok(),
        })
    })
    .await
    .map_err(|_| Reply::error(500, "Cannot review watch"))
}

impl Registry {
    pub(super) fn clear(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.watches.clear();
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.watches
            .retain(|_, w| w.expires > now && vaultos_core::fs_safe::pid_alive(w.pid));
    }

    /// Check at commit time as well as on fetch. A quick regrant must not
    /// revive a watch or let a long reload run through a revocation. Missing
    /// values can still recover after a restore of the same item.
    pub(super) fn permissions_changed(&mut self, store: &Store) {
        self.prune();
        self.watches
            .retain(|_, watch| match store.watch_identity(&watch.refs) {
                Ok(identity) => identity == watch.identity,
                Err(vaultos_core::Error::Forbidden(_)) => false,
                Err(_) => true,
            });
    }

    pub(super) fn start(
        &mut self,
        store: &mut Store,
        ask: human::Ask,
        who: &human::Peer,
        seconds: u64,
        review: Review,
    ) -> Result<Reply, Reply> {
        api::ready(store)?;
        if self.epoch != review.epoch {
            return Err(Reply::error(
                423,
                "Vault locked during confirmation. Start the watch again.",
            ));
        }
        let pid = who
            .pid
            .ok_or_else(|| Reply::error(403, "Cannot verify the watch process"))?;
        self.prune();
        if self.watches.len() >= MAX_WATCHES {
            return Err(Reply::error(
                429,
                "Too many watches. Stop one with vaultos watch stop.",
            ));
        }
        let identity = store.watch_identity(&ask.refs)?;
        if review.identity != Some(identity) {
            return Err(Reply::error(
                409,
                "A watched key, link or environment changed during confirmation. Review it again.",
            ));
        }
        let id = random_id();
        let mut reply = human::values(store, &ask, who);
        if reply.status != 200 {
            return Err(reply);
        }
        store.audit(
            "watch",
            &format!("{id} for {seconds} seconds by {}", who.named()),
            HUMAN,
        )?;
        let token = hex(&random_array::<32>());
        // The registry's monotonic deadline is authoritative. Send a local
        // upper bound too, so a stalled socket cannot prolong a running reload.
        let ttl = Duration::from_secs(seconds);
        let expires_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            + ttl;
        self.watches.insert(
            id.clone(),
            Watch {
                token_hash: sha256(token.as_bytes()),
                pid,
                expires: Instant::now() + ttl,
                refs: ask.refs,
                identity,
            },
        );
        reply.body["watchId"] = Value::String(id);
        reply.body["watchToken"] = Value::String(token);
        reply.body["watchExpiresAtMs"] = json!(expires_at.as_millis());
        reply.body["revision"] = json!(store.change_count());
        Ok(reply)
    }

    pub(super) fn query(&mut self, store: &mut Store, query: WatchQuery) -> Result<Value, Reply> {
        self.prune();
        match query {
            WatchQuery::List => Ok(json!({"watches":self.watches.iter().map(|(id,w)| json!({
                "id":id, "pid":w.pid, "references":w.refs.len(),
                "remainingSeconds":w.expires.saturating_duration_since(Instant::now()).as_secs()
            })).collect::<Vec<_>>()})),
            WatchQuery::Stop { id } => {
                self.watches
                    .remove(&id)
                    .ok_or_else(|| Reply::error(404, "Watch not found"))?;
                store.audit("stop-watch", &id, HUMAN)?;
                Ok(json!({"stopped":id}))
            }
        }
    }

    fn respond(
        &mut self,
        store: &mut Store,
        request: &Request,
        pid: Option<i32>,
    ) -> Result<Reply, Reply> {
        self.prune();
        let id = &request.id;
        let watch = self
            .watches
            .get(id)
            .filter(|w| {
                Some(w.pid) == pid && ct_eq(&w.token_hash, &sha256(request.token.as_bytes()))
            })
            .ok_or_else(|| Reply::error(403,
                "Watch expired or was revoked. Authorize a new watch if access changed or a watched key, link or environment was replaced."))?;
        let revision = store.change_count();
        match request.action {
            Action::Poll => Ok(Reply::ok(json!({"revision":revision}))),
            Action::Cancel => {
                self.watches.remove(id);
                store.audit("stop-watch", id, HUMAN)?;
                Ok(Reply::ok(json!({"stopped":id})))
            }
            Action::Fetch => {
                let failed = |e: vaultos_core::Error| {
                    Reply::ok(json!({
                        "revision":revision, "failed":Reply::from_error(&e).body["error"],
                    }))
                };
                match store.watch_identity(&watch.refs) {
                    Ok(identity) if identity != watch.identity => {
                        self.watches.remove(id);
                        return Err(Reply::error(403, "A watched key, link or environment was replaced. Authorize a new watch."));
                    }
                    Err(e) => return Ok(failed(e)),
                    _ => {}
                }
                match store.resolve_with_origins(&watch.refs, &format!("watch {id}"), HUMAN) {
                    Ok(found) => Ok(Reply::ok(json!({
                        "revision":revision, "origins":found.origins,
                        "values":found.values.iter().map(|s| s.as_str()).collect::<Vec<_>>()
                    }))),
                    Err(e) => Ok(failed(e)),
                }
            }
        }
    }
}

pub(super) fn request(shared: &Shared, body: &[u8], pid: Option<i32>) -> Reply {
    let Ok(request) = serde_json::from_slice(body) else {
        return Reply::error(400, "Invalid watch request");
    };
    shared
        .with_store(|store| {
            api::ready(store)?;
            shared
                .watches
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .respond(store, &request, pid)
        })
        .unwrap_or_else(|r| r)
}
