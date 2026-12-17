//! Short-lived, encrypted messages in each device's *own* signed manifest.
//! The normal manifest counters, seen vectors and history pins cover their
//! insertion, replacement and removal. Only a verified pull produces reviews.
//! No operation, credential, or unkeyed hash of a value belongs here.

use super::*;

const REQUEST: &[u8] = b"vaultos/v4/remote-request/1\0";
const DECISION: &[u8] = b"vaultos/v4/remote-decision/1\0";
pub const REQUEST_SECONDS: u64 = 600;
const DECISION_SECONDS: u64 = 120;
pub const MAX_REQUESTS: usize = 8;
pub const MAX_REVIEWS: usize = 32;
const MAX_DESCRIPTION: usize = 8192;
const MAX_PACKET: usize = 24 * 1024;

pub fn now() -> u64 {
    time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Choice {
    Once,
    Hour,
    UntilRevoked,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Command {
    Enroll,
    Reissue,
    ProjectAccess,
    RequestAccess,
    Add,
    Edit,
    Import,
    Remove,
    CreateProject,
    RenameProject,
    DeleteProject,
    Grant,
    Revoke,
    ApproveKeys,
    ApproveRequests,
}

impl Command {
    pub fn access(self) -> bool {
        matches!(
            self,
            Self::Enroll | Self::Reissue | Self::ProjectAccess | Self::RequestAccess
        )
    }

    fn allows(self, choice: Choice) -> bool {
        self.access() || matches!(choice, Choice::Once | Choice::Deny)
    }
}

/// Only these labels can appear on a review. Values are individually
/// delimited in both clients. Never render a remote string as markup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    Agent,
    AgentId,
    CredentialExpiresAt,
    Projects,
    RemoveProjects,
    CreateProject,
    RenameTo,
    NewKeys,
    ReplaceKeys,
    Environments,
    Keys,
    Scopes,
    Folders,
    AllowedCommands,
    AllProjects,
    AnyFolder,
    Metadata,
    Reason,
    Caller,
    RequestedMinutes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Description {
    pub command: Command,
    pub details: Vec<(Field, Vec<String>)>,
}

fn displayable(text: &str) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= 256
        && !text.chars().any(|c| {
            // Default_Ignorable_Code_Point, the blank braille cell and
            // non-ASCII spaces can disguise names even between visible
            // characters. Keep this in sync with the renderer fixture.
            c.is_control()
                || (c != ' ' && c.is_whitespace())
                || matches!(c as u32, 0x00ad | 0x034f | 0x061c | 0x115f..=0x1160
                    | 0x17b4..=0x17b5 | 0x180b..=0x180f | 0x200b..=0x200f
                    | 0x202a..=0x202e | 0x2060..=0x206f | 0x2800 | 0x3164
                    | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfff8
                    | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0000..=0xe0fff)
        })
}

impl Description {
    fn valid(&self) -> bool {
        (1..=64).contains(&self.details.len())
            && self.details.iter().map(|(_, v)| v.len()).sum::<usize>() <= 256
            && self.details.iter().all(|(field, values)| {
                values.iter().all(|s| {
                    displayable(s)
                        && (*field != Field::Scopes
                            || vaultos_core::agents::ALL_SCOPES.contains(&s.as_str()))
                })
            })
            && serde_json::to_vec(self).is_ok_and(|v| v.len() <= MAX_DESCRIPTION)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Binding {
    id: String,
    server: String,
    group: String,
    history: String,
    digest: String,
    // The intersection of eligible owners, authenticated in both directions.
    owners: BTreeSet<String>,
    created_at: u64,
    expires_at: u64,
}

impl Binding {
    fn valid(&self, auth: &Authority, at: u64) -> bool {
        self.group == auth.root()
            && self.history == auth.head()
            && auth
                .devices
                .get(&self.server)
                .is_some_and(|d| d.role == Role::AgentServer)
            && !self.owners.is_empty()
            && self.owners.iter().all(|id| auth.require_owner(id).is_ok())
            && is_hex(&self.id, 64)
            && is_hex(&self.digest, 64)
            && self.created_at <= at
            && at < self.expires_at
            && self.expires_at - self.created_at <= REQUEST_SECONDS
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    binding: Binding,
    description: Description,
}

/// The server keeps this next to the operation in memory. It cannot decrypt
/// its own request or reconstruct a pending operation from a checkout.
#[derive(Debug)]
pub struct Sent {
    binding: Binding,
    command: Command,
    packet: Packet,
}

impl Sent {
    pub fn id(&self) -> &str {
        &self.binding.id
    }

    pub fn expires_at(&self) -> u64 {
        self.binding.expires_at
    }

    pub fn matches(&self, digest: &str) -> bool {
        self.binding.digest == digest
    }

    pub fn packet(&self) -> &Packet {
        &self.packet
    }

    pub fn accepts(&self, answer: &Answer) -> bool {
        answer.vote.binding == self.binding
            && self.binding.owners.contains(answer.owner())
            && answer.vote.review == self.packet.hash()
            && self.command.allows(answer.choice())
            && answer.live()
    }
}

/// A handle for the exact encrypted request, not a caller-supplied request
/// id or a server-supplied display label. Two versions cannot share a handle.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub id: String,
    pub server: String,
    pub device: String,
    pub description: Description,
    pub created_at: u64,
    pub expires_at: u64,
    pub access: bool,
    #[serde(skip)]
    binding: Binding,
    #[serde(skip)]
    observed: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Vote {
    binding: Binding,
    review: String,
    observed: u64,
    owner: String,
    choice: Choice,
    decided_at: u64,
    expires_at: u64,
}

#[derive(Clone, Debug)]
pub struct Answer {
    vote: Vote,
    packet: Packet,
}

impl Answer {
    pub fn id(&self) -> &str {
        &self.vote.binding.id
    }

    pub fn review(&self) -> &str {
        &self.vote.review
    }

    pub fn owner(&self) -> &str {
        &self.vote.owner
    }

    pub fn choice(&self) -> Choice {
        self.vote.choice
    }

    pub fn decided_at(&self) -> u64 {
        self.vote.decided_at
    }

    pub fn packet(&self) -> &Packet {
        &self.packet
    }

    pub fn live(&self) -> bool {
        let at = now();
        self.vote.decided_at <= at && at < self.vote.expires_at
    }
}

#[derive(Clone)]
pub struct Packet {
    by: String,
    history: String,
    ciphertext: String,
}

impl Packet {
    fn hash(&self) -> String {
        sha256_hex(self.ciphertext.as_bytes())
    }
}

impl std::fmt::Debug for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Encrypted approval message")
    }
}

/// Borrow only for the local step of a round. Never cache device keys in a queue.
#[derive(Debug)]
pub struct Channel {
    keys: Keys,
    auth: Authority,
}

/// An unpaired local vault is administered by its human. Once sync is
/// configured, a role must come from the verified, pinned control history.
pub fn require_review_owner(store: &Store) -> vaultos_core::Result<()> {
    if store.sync_keys()?.is_none() {
        return Ok(());
    }
    let repo =
        default_repo(store.data_dir()).map_err(|e| vaultos_core::Error::Invalid(e.message))?;
    Sync::new(store.data_dir(), &repo).require_review_owner(store)
}

impl Sync {
    pub fn require_review_owner(&self, store: &Store) -> vaultos_core::Result<()> {
        if store.sync_keys()?.is_none()
            || self
                .approval_channel(store)
                .is_ok_and(|ch| ch.role() == Role::Owner)
        {
            return Ok(());
        }
        Err(vaultos_core::Error::Forbidden(
            "Only a verified owner device can decide requests. Sync the owner and review there."
                .into(),
        ))
    }

    /// A read-only check for requests between rounds. A verified pull must
    /// already have pinned this exact history. Staging checks it again.
    pub fn approval_channel(&self, store: &Store) -> Result<Channel> {
        let keys = self.keys(store)?;
        let auth = self.read_history()?;
        let index = self.read_index(&keys)?;
        auth.verify_pin(&keys, &index)?;
        auth.require_member(&keys)?;
        index.check_withheld_delivered(&auth, &keys.machine_id)?;
        if index.authority.as_deref() != Some(auth.head())
            || index.transition.is_some()
            || index.has_unacknowledged_delivery()
        {
            return Err(unavailable());
        }
        if index.unverified_pull.is_some() {
            return Err(SyncError::new(
                "VERIFYING_PULL",
                "Sync is verifying an incoming change. Retry after the sync round.",
            ));
        }
        Ok(Channel { keys, auth })
    }
}

fn unavailable() -> SyncError {
    SyncError::new(
        "APPROVAL_UNAVAILABLE",
        "Remote approval needs a current, verified sync group",
    )
}

fn invalid() -> SyncError {
    SyncError::new(
        "INVALID_APPROVAL",
        "Invalid, expired or oversized remote approval",
    )
}

impl Channel {
    pub fn role(&self) -> Role {
        self.auth.devices[&self.keys.machine_id].role
    }

    pub fn current(&self, packet: &Packet) -> bool {
        packet.by == self.keys.machine_id && packet.history == self.auth.head()
    }

    fn seal(
        &self,
        context: &[u8],
        body: Value,
        owners: &BTreeSet<String>,
        server: Option<&str>,
    ) -> Result<Packet> {
        let recipients = self
            .auth
            .devices
            .values()
            .filter(|d| {
                (d.role == Role::Owner && owners.contains(&d.id)) || Some(d.id.as_str()) == server
            })
            .map(|d| {
                d.age_public_key
                    .parse::<age::x25519::Recipient>()
                    .map_err(|_| unavailable())
            })
            .collect::<Result<Vec<_>>>()?;
        let plain = json!({"signature": self.keys.sign(context, &body), "body": body});
        let bytes = Zeroizing::new(canonical_json(&plain));
        let ciphertext = b64(&Sync::encrypt(
            &recipients.iter().collect::<Vec<_>>(),
            bytes.as_bytes(),
        )?);
        if ciphertext.len() > MAX_PACKET {
            return Err(invalid());
        }
        Ok(Packet {
            by: self.keys.machine_id.clone(),
            history: self.auth.head().into(),
            ciphertext,
        })
    }

    /// Preflight for local queues. The signed request always repeats the
    /// eligibility check against the current history at publication time.
    pub fn can_review_project(&self, project: &str) -> bool {
        !self.eligible_owners([project]).is_empty()
    }

    fn eligible_owners<'a>(&self, projects: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
        let tags: Vec<_> = projects.into_iter().map(scope::project_tag).collect();
        self.auth
            .devices
            .values()
            .filter(|d| {
                d.role == Role::Owner && tags.iter().all(|tag| self.auth.scopes.allows(tag, &d.id))
            })
            .map(|d| d.id.clone())
            .collect()
    }

    /// Project IDs come from the locally resolved operation. An owner must
    /// be a recipient of *every* project in a combined review. Neither the
    /// cleartext names nor the list of project IDs go into the manifest.
    pub fn request(
        &self,
        description: Description,
        digest: String,
        projects: &BTreeSet<String>,
    ) -> Result<Sent> {
        self.request_at(description, digest, projects, now())
    }

    /// A delayed batch keeps its earliest creation time. Neither a retry
    /// nor another addition can extend the original request's lifetime.
    pub fn request_at(
        &self,
        description: Description,
        digest: String,
        projects: &BTreeSet<String>,
        created_at: u64,
    ) -> Result<Sent> {
        let at = now();
        if self.role() != Role::AgentServer || created_at > at || at - created_at >= REQUEST_SECONDS
        {
            return Err(unavailable());
        }
        let owners = self.eligible_owners(projects.iter().map(String::as_str));
        if owners.is_empty() {
            return Err(SyncError::new("NO_REVIEWER",
                "No paired owner has access to all selected projects. Use the password on this device."));
        }
        if !description.valid() || !is_hex(&digest, 64) {
            return Err(invalid());
        }
        let binding = Binding {
            id: hex(&random_array::<32>()),
            server: self.keys.machine_id.clone(),
            group: self.auth.root().into(),
            history: self.auth.head().into(),
            digest,
            owners,
            created_at,
            expires_at: created_at + REQUEST_SECONDS,
        };
        let command = description.command;
        let packet = self.seal(
            REQUEST,
            json!(Request {
                binding: binding.clone(),
                description
            }),
            &binding.owners,
            None,
        )?;
        Ok(Sent {
            binding,
            command,
            packet,
        })
    }

    pub fn decide(&self, review: &Review, choice: Choice) -> Result<Answer> {
        self.auth.require_owner(&self.keys.machine_id)?;
        let decided_at = now();
        if !review.binding.valid(&self.auth, decided_at)
            || !review.binding.owners.contains(&self.keys.machine_id)
            || !review.description.command.allows(choice)
        {
            return Err(invalid());
        }
        let vote = Vote {
            binding: review.binding.clone(),
            review: review.id.clone(),
            observed: review.observed,
            owner: self.keys.machine_id.clone(),
            choice,
            decided_at,
            expires_at: review.binding.expires_at.min(decided_at + DECISION_SECONDS),
        };
        let packet = self.seal(
            DECISION,
            json!(vote),
            &vote.binding.owners,
            Some(&vote.binding.server),
        )?;
        Ok(Answer { vote, packet })
    }
}

/// A batch belongs to one manifest, which has already passed the sync
/// engine's signature, seen-counter, history and equivocation checks.
#[derive(Debug)]
pub(super) struct Batch {
    by: String,
    counter: u64,
    seen: BTreeMap<String, u64>,
    pub(super) messages: Vec<String>,
}

impl Batch {
    pub(super) fn read(m: &Value, a: &Accepted) -> Option<Self> {
        let messages = m.get("approvals")?.as_array()?;
        if messages.is_empty() || messages.len() > MAX_REVIEWS {
            return None;
        }
        Some(Self {
            by: a.id.clone(),
            counter: a.counter,
            seen: a.seen.clone(),
            messages: messages
                .iter()
                .map(|s| {
                    s.as_str()
                        .filter(|v| !v.is_empty() && v.len() <= MAX_PACKET)
                        .map(str::to_owned)
                })
                .collect::<Option<_>>()?,
        })
    }

    fn open(&self, keys: &Keys, sender: &Device, wire: &str) -> Option<Value> {
        let bytes = unb64(wire, "approval").ok()?;
        let plain = Zeroizing::new(age::decrypt(&keys.age, &bytes).ok()?);
        let mut message: Value = serde_json::from_slice(&plain).ok()?;
        let context = match sender.role {
            Role::AgentServer => REQUEST,
            Role::Owner => DECISION,
        };
        verify_signed(
            &sender.signing_public_key,
            context,
            &message["body"],
            str_of(&message, "signature"),
        )
        .then(|| message["body"].take())
    }
}

#[derive(Debug, Default)]
pub struct Inbox {
    pub reviews: Vec<Review>,
    pub answers: Vec<Answer>,
}

impl Checked {
    pub(super) fn outgoing(&mut self, keys: &Keys, packets: &[Packet]) -> Result<()> {
        let auth = self.authority.as_ref().ok_or_else(unavailable)?;
        let max = match auth.devices[&keys.machine_id].role {
            Role::AgentServer => MAX_REQUESTS,
            Role::Owner => MAX_REVIEWS,
        };
        if packets.len() > max
            || packets
                .iter()
                .any(|p| p.by != keys.machine_id || p.history != auth.head())
        {
            return Err(invalid());
        }
        let next: Vec<_> = packets.iter().map(|p| p.ciphertext.clone()).collect();
        if self.outbox != next {
            self.current_snapshot = None;
            self.outbox = next;
        }
        Ok(())
    }

    pub(super) fn inbox(&self, keys: &Keys) -> Inbox {
        let mut inbox = Inbox::default();
        let Some(auth) = &self.authority else {
            return inbox;
        };
        let owner = auth.require_owner(&keys.machine_id).is_ok();
        let at = now();
        for batch in self.batches.values() {
            let Some(sender) = auth.devices.get(&batch.by) else {
                continue;
            };
            match sender.role {
                Role::AgentServer if !owner || batch.messages.len() > MAX_REQUESTS => continue,
                Role::AgentServer => {
                    for wire in &batch.messages {
                        if inbox.reviews.len() >= MAX_REVIEWS {
                            break;
                        }
                        let Some(raw) = batch.open(keys, sender, wire) else {
                            continue;
                        };
                        let Ok(request) = serde_json::from_value::<Request>(raw) else {
                            continue;
                        };
                        if request.binding.server != sender.id
                            || !request.binding.valid(auth, at)
                            || !request.binding.owners.contains(&keys.machine_id)
                            || !request.description.valid()
                            || !displayable(&sender.label)
                        {
                            continue;
                        }
                        let id = sha256_hex(wire.as_bytes());
                        if inbox.reviews.iter().any(|r| r.id == id) {
                            continue;
                        }
                        inbox.reviews.push(Review {
                            id,
                            server: sender.id.clone(),
                            device: sender.label.clone(),
                            created_at: request.binding.created_at,
                            expires_at: request.binding.expires_at,
                            binding: request.binding,
                            access: request.description.command.access(),
                            description: request.description,
                            observed: batch.counter,
                        });
                    }
                }
                Role::Owner => {
                    for wire in &batch.messages {
                        let Some(raw) = batch.open(keys, sender, wire) else {
                            continue;
                        };
                        let Ok(vote) = serde_json::from_value::<Vote>(raw) else {
                            continue;
                        };
                        let server = &vote.binding.server;
                        let Some(requests) = self.batches.get(server) else {
                            continue;
                        };
                        // The owner must have observed a manifest containing the request.
                        // Never honor a vote on its own or after the request is removed.
                        if (!owner && server != &keys.machine_id)
                            || vote.owner != sender.id
                            || !vote.binding.owners.contains(&sender.id)
                            || (owner && !vote.binding.owners.contains(&keys.machine_id))
                            || !vote.binding.valid(auth, at)
                            || vote.observed == 0
                            || batch
                                .seen
                                .get(server)
                                .is_none_or(|seen| *seen < vote.observed)
                            || requests.counter < vote.observed
                            || !requests
                                .messages
                                .iter()
                                .any(|v| sha256_hex(v.as_bytes()) == vote.review)
                            || vote.decided_at < vote.binding.created_at
                            || vote.decided_at > at
                            || vote.expires_at > vote.binding.expires_at
                            || vote.expires_at <= vote.decided_at
                            || vote.expires_at - vote.decided_at > DECISION_SECONDS
                        {
                            continue;
                        }
                        inbox.answers.push(Answer {
                            vote,
                            packet: Packet {
                                by: sender.id.clone(),
                                history: auth.head().into(),
                                ciphertext: wire.clone(),
                            },
                        });
                    }
                }
            }
        }
        inbox
    }
}

#[cfg(test)]
mod tests;
