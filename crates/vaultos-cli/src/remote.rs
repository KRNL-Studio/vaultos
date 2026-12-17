//! Approval wait shared by the two CLIs. The capability used to poll an
//! admin operation stays in this process. Only its public request ID is printed.
use crate::{emit, Fail, Result};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};
use vaultos_client::{Client, ClientError};
use vaultos_core::{admin::Admin, secret::scrub_json};
use vaultos_sync::approvals::REQUEST_SECONDS;
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(200);
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, clap::Args)]
#[group(id = "RemoteApprovalOptions")]
pub struct Options {
    /// Request approval on a paired owner device, with JSON output and no password prompt
    #[arg(long, visible_alias = "request-approval", global = true)]
    pub remote: bool,
    /// Wait up to this many seconds for approval (default 120, maximum 600)
    #[arg(long, alias = "wait-seconds", global = true, value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(0..=REQUEST_SECONDS))]
    pub wait: Option<u64>,
}

#[derive(Debug)]
pub struct Wait<'a> {
    client: &'a Client,
    tty: Option<File>,
    seconds: u64,
    signals: Option<DeferredSignals>,
}

/// Both CLIs are single-threaded. Block only during submission and the
/// bounded wait, then restore the original mask to deliver the signal
/// after racing cancellation against the decision under the daemon lock.
#[derive(Debug)]
struct DeferredSignals(SigSet);

const INTERRUPTS: [Signal; 3] = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP];

impl DeferredSignals {
    fn interrupted(&self) -> bool {
        let mut pending = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: sigpending initializes this set on success. sigismember
        // only reads it, with valid signal numbers from the same platform.
        unsafe {
            libc::sigpending(pending.as_mut_ptr()) != 0
                || INTERRUPTS.iter().any(|&signal| {
                    !self.0.contains(signal)
                        && libc::sigismember(pending.as_ptr(), signal as libc::c_int) != 0
                })
        }
    }
}

impl Drop for DeferredSignals {
    fn drop(&mut self) {
        let _ = self.0.thread_set_mask();
    }
}

fn finished(status: &str, id: &Value, expires: &Value) -> Result<Fail> {
    let code = match status {
        "denied" => 7,
        "expired" | "canceled" => 8,
        "pending" => 9,
        _ => 10,
    };
    let mut result = json!({"status": status, "id": id});
    if status == "pending" {
        result["expiresAt"] = expires.clone();
    }
    if status == "canceled" {
        result["message"] = json!("The wait ended and the request was canceled.");
    }
    emit(&result)?;
    Ok(Fail::quiet(code))
}

pub fn unavailable(message: &str) -> Fail {
    Fail {
        code: 6,
        message: message.into(),
    }
}

/// Keep failures machine-readable for unattended calls, including preflight
/// errors before a request ID exists.
pub fn error(f: &Fail) {
    if !f.message.is_empty() {
        let status = if f.code == 6 { "unavailable" } else { "failed" };
        let _ = emit(&json!({"status":status, "message":f.message}));
    }
}

impl Options {
    pub fn validate(&self) -> Result<()> {
        if self.wait.is_some() && !self.remote {
            return Err(Fail::usage("--wait requires --remote"));
        }
        Ok(())
    }

    /// The default is interactive only. A caller with no terminal must opt
    /// in. Never spawn a competing stdin reader while asking for a password.
    pub fn prepare<'a>(&self, client: Option<&'a Client>) -> Result<Option<Wait<'a>>> {
        let tty = if self.remote {
            None
        } else {
            if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
                return Ok(None);
            }
            let Ok(tty) = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open("/dev/tty")
            else {
                return Ok(None);
            };
            Some(tty)
        };
        let available = client.ok_or("Remote approval needs a running, unlocked agent server. Use the password on this device.".to_owned())
            .and_then(|client| client.owner_within("POST", "/remote/available", None, STATUS_TIMEOUT)
                .map(|_| client).map_err(|e| e.message));
        match available {
            Ok(client) => Ok(Some(Wait {
                client,
                tty,
                signals: None,
                seconds: if self.remote {
                    self.wait.unwrap_or(120)
                } else {
                    REQUEST_SECONDS
                },
            })),
            Err(message) if self.remote => Err(unavailable(&message)),
            Err(message) => {
                eprintln!("Remote approval unavailable. {message}");
                Ok(None)
            }
        }
    }
}

fn enter(tty: &mut File) -> Result<bool> {
    // /dev/tty remains in canonical mode, so a read is ready only after
    // Return. O_NONBLOCK is on our own open file description.
    let mut bytes = Zeroizing::new([0u8; 256]);
    match tty.read(&mut *bytes) {
        Ok(0) => Err(Fail::new("Approval terminal disconnected")),
        Ok(n) => Ok(bytes[..n].contains(&b'\n')),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(_) => Err(Fail::new(
            "Cannot read the terminal while awaiting approval",
        )),
    }
}

impl Wait<'_> {
    /// Arm immediately before sending, including agent add/import which
    /// return their approval ticket as part of the mutation response.
    pub fn arm(mut self) -> Result<Self> {
        let previous = SigSet::from_iter(INTERRUPTS)
            .thread_swap_mask(SigmaskHow::SIG_BLOCK)
            .map_err(|_| Fail::new("Cannot prepare to cancel an interrupted approval"))?;
        self.signals = Some(DeferredSignals(previous));
        Ok(self)
    }

    /// None is returned only when cancellation won the race with delivery.
    pub fn command(self, command: &Admin, overwrite: Option<&[String]>) -> Result<Option<Value>> {
        let credential = matches!(command, Admin::Enroll(_) | Admin::Connect { .. });
        self.submit(
            json!({"command":{"command":command, "overwrite":overwrite}}),
            credential,
        )
    }

    pub fn approve(self, ids: &[String], all: bool) -> Result<Option<Value>> {
        self.submit(json!({"approve":{"ids":ids,"all":all}}), false)
    }

    pub fn approve_keys(
        self,
        ids: &[String],
        all: bool,
        project: Option<&str>,
    ) -> Result<Option<Value>> {
        self.submit(
            json!({"approveKeys":{"ids":ids, "all":all, "project":project}}),
            false,
        )
    }

    fn submit(self, mut body: Value, credential: bool) -> Result<Option<Value>> {
        let waiting = self.arm()?;
        let submitted =
            waiting
                .client
                .owner_within("POST", "/remote/request", Some(&body), STATUS_TIMEOUT);
        scrub_json(&mut body);
        // A definitive refusal means no request was queued. A transport
        // error is ambiguous, so never retry it with local credentials.
        let mut request = match submitted {
            Ok(request) => request,
            Err(e) if waiting.tty.is_some() && matches!(e.status, Some(400 | 429 | 503)) => {
                eprintln!("Remote approval unavailable. {}", e.message);
                return Ok(None);
            }
            Err(e) if e.status == Some(503) => return Err(unavailable(&e.message)),
            Err(e) => return Err(e.into()),
        };
        let response = waiting.wait(&request, credential);
        scrub_json(&mut request);
        response
    }

    pub fn keys(self, mut summary: Value) -> Result<Value> {
        if summary["approval"]["status"] == "unavailable" {
            let why = summary["approval"]["message"]
                .as_str()
                .unwrap_or("Review pending keys with the owner before injection.");
            return Err(unavailable(&format!("Stored the keys locally. {why}")));
        }
        if summary["approval"]["status"] == "pending" {
            let approved = self
                .wait(&summary["approval"], false)?
                .ok_or_else(|| Fail::new("Approval was canceled"))?;
            summary["approval"] = approved;
            if summary.get("injectApproved").is_some() {
                summary["injectApproved"] = json!(true);
            }
            summary["status"] = json!("approved");
        } else if summary["injectApproved"] == false {
            return Err(unavailable(
                "Key stored locally. Ask the owner to approve it for injection.",
            ));
        }
        Ok(summary)
    }

    pub fn access(self, body: &Value) -> Result<Value> {
        let waiting = self.arm()?;
        let request = waiting
            .client
            .request_within("POST", "/access/request", Some(body), STATUS_TIMEOUT)
            .map_err(|e| {
                if e.status == Some(503) {
                    unavailable(&e.message)
                } else {
                    e.into()
                }
            })?;
        waiting
            .wait(&request, false)?
            .ok_or_else(|| Fail::new("Approval was canceled"))
    }

    fn wait(mut self, request: &Value, credential: bool) -> Result<Option<Value>> {
        let id = &request["id"];
        if request["status"] != "pending" || !id.is_string() {
            return Err(Fail::new("Invalid approval response from the daemon"));
        }
        let prompt_failed = self.tty.as_mut().is_some_and(|tty| {
            writeln!(
                tty,
                "Waiting for approval on your Mac. Press Enter to type the password instead."
            )
            .is_err()
        });
        let deadline = Instant::now() + Duration::from_secs(self.seconds);
        loop {
            let input = self.tty.as_mut().map(enter).transpose();
            let interrupted_wait = prompt_failed
                || input.is_err()
                || self
                    .signals
                    .as_ref()
                    .is_some_and(DeferredSignals::interrupted);
            let fallback = !interrupted_wait && matches!(input, Ok(Some(true)));
            let left = deadline.saturating_duration_since(Instant::now());
            // A new credential can only be delivered to this live process.
            // Cancel at timeout to avoid stranding it in a receipt.
            let cancel = interrupted_wait || fallback || (credential && left.is_zero());
            if !cancel && left.is_zero() {
                let expired = request["expiresAt"]
                    .as_u64()
                    .is_some_and(|expiry| vaultos_sync::approvals::now() >= expiry);
                let status = if expired { "expired" } else { "pending" };
                return Err(finished(status, id, &request["expiresAt"])?);
            }
            let mut poll = json!({"id":id, "cancel":cancel});
            if let Some(ticket) = request.get("ticket") {
                poll["ticket"] = ticket.clone();
            }
            let timeout = if cancel {
                STATUS_TIMEOUT
            } else {
                left.min(STATUS_TIMEOUT)
            };
            let response = self.client.approval_status(&poll, timeout);
            scrub_json(&mut poll);
            let mut reply = response.map_err(interrupted)?;
            match reply["status"].as_str() {
                Some("canceled") if fallback => return Ok(None),
                Some("approved") => {
                    let mut result = reply["result"].take();
                    if self.tty.is_none() {
                        if !result.is_object() {
                            result = json!({"result": result});
                        }
                        result["status"] = json!("approved");
                        result["approvalId"] = id.clone();
                    }
                    return Ok(Some(result));
                }
                Some("pending") if !cancel => {
                    std::thread::sleep(
                        POLL.min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
                Some(status) => return Err(finished(status, id, &request["expiresAt"])?),
                None => return Err(Fail::new("Invalid approval response from the daemon")),
            }
        }
    }
}

fn interrupted(_error: ClientError) -> Fail {
    Fail {
        code: 10,
        message:
            "Approval wait interrupted. The operation may have completed. Check before retrying."
                .into(),
    }
}

pub fn agent_status(client: &Client, id: &str) -> Result<()> {
    let reply = client.approval_status(&json!({"id":id}), STATUS_TIMEOUT)?;
    if reply["status"] == "approved" {
        emit(&reply)
    } else {
        Err(finished(
            reply["status"].as_str().unwrap_or("failed"),
            &reply["id"],
            &reply["expiresAt"],
        )?)
    }
}
