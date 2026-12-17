//! Temporary injection for a local command. Keep plaintext out of files and
//! HTTP replies. Only the same Unix peer can collect the one-use stream.

use super::{encode, Shared};
use crate::api::{self, Reply, Request};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use vaultos_core::crypto::{hex, random_array};
use vaultos_core::{scratch, session};

// Limit uncollected values, including when a client never opens its socket.
static TRANSFERS: Semaphore = Semaphore::const_new(16);

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(super) async fn request(shared: Arc<Shared>, mut req: Request, pid: Option<i32>) -> Reply {
    let Some(pid) = pid.filter(|p| *p > 0) else {
        return Reply::error(403, "Cannot identify the local exec process");
    };
    let Ok(slot) = TRANSFERS.try_acquire() else {
        return Reply::error(429, "Too many pending exec requests. Try again shortly.");
    };
    let s = shared.clone();
    let plan = tokio::task::spawn_blocking(move || {
        s.with_store(|store| {
            let locks = store.lock_count();
            req.grants = s.access.live(locks);
            api::exec_plan(store, &req).map(|p| (p, locks))
        })
    })
    .await;
    let ((env, files), locks) = match plan {
        Ok(Ok(p)) => p,
        Ok(Err(r)) => return r,
        Err(_) => return Reply::error(500, "Internal error"),
    };
    let values: Vec<_> = env.pairs.iter().map(|(k, v)| (k, v.as_str())).collect();
    let bytes = encode(&values);
    if bytes.len() > scratch::MAX_EXEC_BYTES {
        return Reply::error(400, "Too many values for exec. Select fewer with --keys.");
    }

    // The name fits wherever vaultosd.sock fits, including the short fallback.
    let name = format!("e{}", hex(&random_array::<6>()));
    let path = shared.session.socket.with_file_name(&name);
    let Ok(listener) = UnixListener::bind(&path) else {
        return Reply::error(500, "Cannot open a private exec socket");
    };
    let socket = Socket(path);
    if std::fs::set_permissions(&socket.0, std::fs::Permissions::from_mode(0o600)).is_err() {
        return Reply::error(500, "Cannot restrict the exec socket");
    }
    let folder = if files {
        let base = scratch::secrets_dir(&shared.data_dir);
        scratch::sweep(&base);
        match scratch::ExecDir::create(&base, pid as u32) {
            Ok(dir) => {
                api::sweep_later(base);
                Some(dir)
            }
            Err(e) => return Reply::from_error(&e),
        }
    } else {
        None
    };
    shared.touch();
    let mut reply = Reply::ok(json!({
        "socket": name,
        "size": bytes.len(),
        "folder": folder.as_ref().map(scratch::ExecDir::path),
        "heldForApproval": env.held_for_approval,
    }));
    if !env.origins.is_empty() {
        reply.body["origins"] = json!(env.origins);
    }
    tokio::spawn(async move {
        let send = async move {
            let _slot = slot;
            let (mut stream, _) = listener.accept().await.ok()?;
            drop(socket);
            let peer = stream.peer_cred().ok()?;
            if peer.uid() != session::euid() || peer.pid() != Some(pid) {
                return None;
            }
            let unlocked = tokio::task::spawn_blocking(move || {
                shared.with_store(|s| s.is_unlocked() && s.lock_count() == locks)
            })
            .await
            .ok()?;
            if !unlocked {
                return None;
            }
            stream.write_all(&bytes).await.ok()?;
            stream.shutdown().await.ok()?;
            Some(stream)
        };
        let sent = tokio::time::timeout(Duration::from_secs(10), send).await;
        if let (Some(_folder), Ok(Some(mut stream))) = (folder, sent) {
            // The client keeps the read end until the command exits. Even SIGKILL
            // closes its descriptor. No values are kept while waiting for EOF.
            let _ = stream.read(&mut [0]).await;
        }
    });
    reply
}
