//! Real age recipients, signed packets and independently verified owner histories.
use super::*;

struct Devices {
    owner: Channel,
    backup: Channel,
    server: Channel,
    other: Channel,
}

fn description(command: Command) -> Description {
    Description {
        command,
        details: vec![
            (Field::Projects, vec!["Example <project>".into()]),
            (Field::Agent, vec!["Builder".into()]),
        ],
    }
}

fn copy(auth: &Authority) -> Authority {
    auth.history.clone().verify().expect("verified history")
}

impl Devices {
    fn new() -> Self {
        let owner = Keys::generate("Laptop");
        let backup = Keys::generate("Desktop");
        let server = Keys::generate("Build server");
        let other = Keys::generate("Other server");
        let mut auth = Authority::default();
        auth.append(
            &owner,
            Change::Start {
                from: 4,
                devices: vec![Device::new(&owner.identity(), Role::Owner).expect("owner")],
                scopes: Scopes::default(),
                frozen: BTreeMap::new(),
                retired: BTreeMap::new(),
            },
        )
        .expect("init");
        for (key, role) in [
            (&backup, Role::Owner),
            (&server, Role::AgentServer),
            (&other, Role::AgentServer),
        ] {
            auth.append(
                &owner,
                Change::Pair {
                    device: Device::new(&key.identity(), role).expect("device"),
                },
            )
            .expect("pair");
        }
        let channel = |keys| Channel {
            keys,
            auth: copy(&auth),
        };
        Self {
            owner: channel(owner),
            backup: channel(backup),
            server: channel(server),
            other: channel(other),
        }
    }

    fn submit(&self, command: Command) -> (Sent, Checked, Review) {
        let sent = self
            .server
            .request(description(command), "a".repeat(64), &BTreeSet::new())
            .expect("request");
        let mut checked = Checked {
            authority: Some(copy(&self.owner.auth)),
            ..Checked::default()
        };
        let by = self.server.keys.machine_id.clone();
        checked.batches.insert(
            by.clone(),
            Batch {
                by,
                counter: 11,
                seen: BTreeMap::new(),
                messages: vec![sent.packet().ciphertext.clone()],
            },
        );
        let review = checked
            .inbox(&self.owner.keys)
            .reviews
            .pop()
            .expect("review");
        (sent, checked, review)
    }

    fn publish(&self, checked: &mut Checked, packet: &Packet) {
        let by = self.owner.keys.machine_id.clone();
        checked.batches.insert(
            by.clone(),
            Batch {
                by,
                counter: 7,
                seen: BTreeMap::from([(self.server.keys.machine_id.clone(), 11)]),
                messages: vec![packet.ciphertext.clone()],
            },
        );
    }

    fn accepted(&self, checked: &Checked, sent: &Sent) -> bool {
        let inbox = checked.inbox(&self.server.keys);
        matches!(&inbox.answers[..], [answer] if sent.accepts(answer))
    }
}

#[test]
fn only_current_owners_read_requests_and_only_the_bound_server_can_redeem() {
    let d = Devices::new();
    let (sent, mut checked, review) = d.submit(Command::RequestAccess);
    let raw = unb64(&sent.packet.ciphertext, "wire").expect("base64");
    for peer in [&d.server, &d.other] {
        assert!(age::decrypt(&peer.keys.age, &raw).is_err());
        assert!(checked.inbox(&peer.keys).reviews.is_empty());
        assert!(peer.decide(&review, Choice::Once).is_err());
    }
    assert!(d
        .owner
        .request(description(Command::Edit), "a".repeat(64), &BTreeSet::new())
        .is_err());
    assert_eq!(checked.inbox(&d.backup.keys).reviews.len(), 1);
    assert_ne!(review.id, sent.id());
    assert_eq!(review.server, d.server.keys.machine_id);
    assert_eq!(review.device, "Build server");
    for choice in [
        Choice::Once,
        Choice::Hour,
        Choice::UntilRevoked,
        Choice::Deny,
    ] {
        let answer = d.owner.decide(&review, choice).expect("owner");
        d.publish(&mut checked, answer.packet());
        assert!(d.accepted(&checked, &sent));
        assert!(checked.inbox(&d.other.keys).answers.is_empty());
        let raw = unb64(&answer.packet.ciphertext, "wire").expect("base64");
        assert!(age::decrypt(&d.other.keys.age, &raw).is_err());
    }
    let (_, _, review) = d.submit(Command::Import);
    assert!(d.owner.decide(&review, Choice::Hour).is_err());
    assert!(d.owner.decide(&review, Choice::UntilRevoked).is_err());
}

#[test]
fn no_orphan_reordered_redirected_or_substituted_vote() {
    let d = Devices::new();
    let (sent, mut checked, review) = d.submit(Command::Edit);
    let answer = d.owner.decide(&review, Choice::Once).expect("decision");
    d.publish(&mut checked, &answer.packet);
    assert!(d.accepted(&checked, &sent));
    let newer = d
        .server
        .request(description(Command::Edit), "a".repeat(64), &BTreeSet::new())
        .expect("another request");
    assert!(!d.accepted(&checked, &newer));
    assert!(!sent.matches(&"b".repeat(64)));

    let server = &d.server.keys.machine_id;
    let owner = &d.owner.keys.machine_id;
    checked
        .batches
        .get_mut(owner)
        .expect("vote")
        .seen
        .insert(server.clone(), 10);
    assert!(!d.accepted(&checked, &sent));
    d.publish(&mut checked, &answer.packet);
    let mut requests = checked.batches.remove(server).expect("batch");
    assert!(!d.accepted(&checked, &sent));
    requests.counter = 10;
    checked.batches.insert(server.clone(), requests);
    assert!(!d.accepted(&checked, &sent));
    let requests = checked.batches.get_mut(server).expect("batch");
    requests.counter = 12;
    requests.messages = vec![newer.packet.ciphertext.clone()];
    assert!(!d.accepted(&checked, &sent));
    checked.batches.get_mut(server).expect("batch").messages = vec![sent.packet.ciphertext.clone()];

    // Even an authentic owner signature is useless on any other binding.
    for mutate in 0..10 {
        let mut vote = answer.vote.clone();
        match mutate {
            0 => vote.binding.digest = "b".repeat(64),
            1 => vote.binding.id = "f".repeat(64),
            2 => vote.binding.server = d.other.keys.machine_id.clone(),
            3 => vote.binding.group = "c".repeat(64),
            4 => vote.binding.history = "d".repeat(64),
            5 => vote.review = newer.packet.hash(),
            6 => vote.owner = d.backup.keys.machine_id.clone(),
            7 => vote.observed += 1,
            8 => vote.choice = Choice::UntilRevoked,
            _ => vote.expires_at += 1,
        }
        let packet = d
            .owner
            .seal(DECISION, json!(vote), &vote.binding.owners, Some(server))
            .expect("signed");
        d.publish(&mut checked, &packet);
        assert!(!d.accepted(&checked, &sent), "mutation {mutate}");
    }
    // A server cannot sign as the owner or recycle a signature from another domain.
    for (signer, domain) in [
        (&d.server, DECISION),
        (&d.other, DECISION),
        (&d.owner, REQUEST),
    ] {
        let forged = signer
            .seal(
                domain,
                json!(answer.vote),
                &answer.vote.binding.owners,
                Some(server),
            )
            .expect("signed");
        d.publish(&mut checked, &forged);
        assert!(!d.accepted(&checked, &sent));
    }
}

#[test]
fn edited_ciphertexts_and_forged_signatures_are_ignored() {
    let d = Devices::new();
    let (sent, mut checked, review) = d.submit(Command::Enroll);
    let answer = d.owner.decide(&review, Choice::Deny).expect("deny");
    let server = &d.server.keys.machine_id;
    let mut raw = unb64(&answer.packet.ciphertext, "packet").expect("wire");
    let last = raw.last_mut().expect("byte");
    *last ^= 1;
    let mut corrupt = answer.packet.clone();
    corrupt.ciphertext = b64(&raw);
    d.publish(&mut checked, &corrupt);
    assert!(!d.accepted(&checked, &sent));

    // The intended receiver can decrypt and re-encrypt, but cannot upgrade
    // a signed denial to an approval.
    let plain = age::decrypt(
        &d.server.keys.age,
        &unb64(&answer.packet.ciphertext, "packet").expect("wire"),
    )
    .expect("open");
    let mut value: Value = serde_json::from_slice(&plain).expect("payload");
    value["body"]["choice"] = json!("until-revoked");
    let key = d.server.auth.devices[server]
        .age_public_key
        .parse::<age::x25519::Recipient>()
        .expect("recipient");
    corrupt.ciphertext =
        b64(&Sync::encrypt(&[&key], canonical_json(&value).as_bytes()).expect("seal"));
    d.publish(&mut checked, &corrupt);
    assert!(!d.accepted(&checked, &sent));
}

#[test]
fn removed_or_demoted_owner_and_old_history_cannot_decide() {
    let d = Devices::new();
    let (sent, mut checked, review) = d.submit(Command::Add);
    let answer = d.owner.decide(&review, Choice::Once).expect("vote");
    d.publish(&mut checked, &answer.packet);
    for change in [
        Change::Role {
            id: d.owner.keys.machine_id.clone(),
            role: Role::AgentServer,
        },
        Change::Remove {
            id: d.owner.keys.machine_id.clone(),
            last: 7,
        },
        Change::Role {
            id: d.server.keys.machine_id.clone(),
            role: Role::Owner,
        },
    ] {
        let mut current = copy(&d.backup.auth);
        current.append(&d.backup.keys, change).expect("policy");
        checked.authority = Some(copy(&current));
        assert!(checked.inbox(&d.backup.keys).reviews.is_empty());
        assert!(!d.accepted(&checked, &sent));
        assert!(!review.binding.valid(&current, now()));
    }
}

#[test]
fn review_text_rejects_the_same_invisible_characters_as_the_renderer() {
    let ranges: Vec<[String; 2]> = serde_json::from_str(include_str!(
        "../../../../test/remote-untrusted-codepoints.json"
    ))
    .expect("shared Unicode fixture");
    for [start, end] in ranges {
        let hex = |s: &str| u32::from_str_radix(s, 16).expect("code point");
        for point in hex(&start)..=hex(&end) {
            let c = char::from_u32(point).expect("valid scalar");
            assert!(!displayable(&format!("A{c}B")), "U+{point:04X}");
        }
    }
    assert!(displayable("Build server 東京"));
    assert!(!displayable("    "));
    let mut invalid_scope = description(Command::RequestAccess);
    invalid_scope
        .details
        .push((Field::Scopes, vec!["reveal as read".into()]));
    assert!(!invalid_scope.valid());
}

#[test]
fn invalid_times_expiry_and_untrusted_display_limits_fail_closed() {
    let d = Devices::new();
    let (sent, mut checked, review) = d.submit(Command::CreateProject);
    let mut answer = d.owner.decide(&review, Choice::Once).expect("decision");
    let at = now();
    answer.vote.decided_at = at.saturating_sub(1);
    answer.vote.expires_at = at;
    assert!(!sent.accepts(&answer));
    let mut binding = sent.binding.clone();
    assert!(!binding.valid(&d.owner.auth, binding.expires_at));
    assert!(!binding.valid(&d.owner.auth, binding.created_at - 1));
    binding.expires_at += 1;
    assert!(!binding.valid(&d.owner.auth, at));
    let req = Request {
        binding,
        description: description(Command::CreateProject),
    };
    let expired = d
        .server
        .seal(REQUEST, json!(req), &req.binding.owners, None)
        .expect("signed");
    let batch = checked
        .batches
        .get_mut(&d.server.keys.machine_id)
        .expect("batch");
    batch.messages = vec![expired.ciphertext];
    assert!(checked.inbox(&d.owner.keys).reviews.is_empty());

    for value in [
        "\u{1b}[32m",
        "a\nb",
        "\u{202e}approve",
        "\u{2066}",
        &"z".repeat(257),
    ] {
        assert!(!displayable(value));
    }
    let mut oversized = description(Command::Import);
    oversized
        .details
        .push((Field::NewKeys, vec!["k".repeat(255); 33]));
    assert!(d
        .server
        .request(oversized, "a".repeat(64), &BTreeSet::new())
        .is_err());
    let too_many = vec![sent.packet.clone(); MAX_REQUESTS + 1];
    assert!(checked.outgoing(&d.server.keys, &too_many).is_err());
    checked
        .batches
        .get_mut(&d.server.keys.machine_id)
        .expect("batch")
        .messages = too_many.into_iter().map(|p| p.ciphertext).collect();
    assert!(checked.inbox(&d.owner.keys).reviews.is_empty());
}
