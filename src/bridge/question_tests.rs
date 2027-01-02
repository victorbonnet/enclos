use super::super::super::store::{MAX_PENDING_PER_AGENT, MAX_PENDING_PER_CONVERSATION};
use super::*;
use crate::bridge::server::open_items::ReminderRef;
use enclos_protocol::plugin::decode_from_bridge;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};

const OWNER: &str = "owner@example.com";
const AGENT: &str = "lab/coder";

/// The bridge's key for runtime-approval decisions in these tests: its
/// scalar is no secret.
fn approval_key() -> enclos_protocol::decision::DecisionKey {
    enclos_protocol::decision::DecisionKey::from_bytes(&[7u8; 32]).unwrap()
}

struct Native {
    output: UnixStream,
    input: BufReader<UnixStream>,
}

impl Native {
    fn send(&mut self, id: &str, body: FromPlugin) {
        self.output
            .write_all(&encode_line(&Envelope::new(
                MessageId::new(id).unwrap(),
                body,
            )))
            .unwrap();
    }
    fn receive(&mut self) -> Envelope<FromBridge> {
        let mut line = vec![];
        self.input.read_until(b'\n', &mut line).unwrap();
        decode_from_bridge(&line).unwrap()
    }
    fn try_receive_within(&mut self, timeout: Duration) -> Option<Envelope<FromBridge>> {
        self.input
            .get_ref()
            .set_read_timeout(Some(timeout))
            .unwrap();
        let mut line = vec![];
        let result = self.input.read_until(b'\n', &mut line);
        self.input.get_ref().set_read_timeout(None).unwrap();
        match result {
            Ok(0) => None,
            Ok(_) => Some(decode_from_bridge(&line).unwrap()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                None
            }
            Err(e) => panic!("unexpected plugin read error: {e}"),
        }
    }
    fn ack(&mut self, of: &str) {
        assert_eq!(
            self.receive().body,
            FromBridge::Ack {
                of: MessageId::new(of).unwrap()
            }
        );
    }
}

fn fixture() -> (
    tempfile::TempDir,
    Arc<Hub>,
    Store,
    Device,
    Receiver<ToDevice>,
) {
    let dir = tempfile::tempdir().unwrap();
    let hub = Arc::new(
        Hub::new(
            Transport::Tailscale,
            Arc::new(|_: &str| Err("no transport in this test".to_owned())),
            dir.path().join("app.db"),
            crate::layout::Layout::at(dir.path().join("enclos")),
            vec![],
            vec![AgentEndpoint {
                name: AGENT.into(),
                runtime: "hermes".into(),
                socket: dir.path().join("plugin.sock"),
                token: "secret".into(),
            }],
            Some(OWNER.into()),
            SILENCE,
        )
        .with_approval_key(approval_key()),
    );
    let store = hub.store().unwrap();
    store.conversation("owned", "lab", "coder", OWNER).unwrap();
    store
        .conversation("foreign", "lab", "coder", "guest@example.com")
        .unwrap();
    store
        .conversation("other-agent", "lab", "helper", OWNER)
        .unwrap();
    store
        .group("group", "lab", &["coder".into(), "helper".into()], OWNER)
        .unwrap();
    let (device, rx) = phone(&hub, &store, "phone", OWNER);
    (dir, hub, store, device, rx)
}

fn phone(hub: &Hub, store: &Store, id: &str, person: &str) -> (Device, Receiver<ToDevice>) {
    let device = Device {
        id: id.into(),
        name: id.into(),
        person: person.into(),
        noise_key: id.as_bytes().to_vec(),
        device_key: vec![],
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    };
    store.add_device(&device).unwrap();
    let (tx, rx) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert(id.into(), (person.into(), tx.into(), 0));
    (device, rx)
}

fn native(hub: &Arc<Hub>, capabilities: Vec<Capability>) -> Native {
    let listener = UnixListener::bind(&hub.agents()[0].socket).unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = vec![];
        reader.read_until(b'\n', &mut line).unwrap();
        let FromBridge::Hello {
            token,
            capabilities: bridge_caps,
            ..
        } = decode_from_bridge(&line).unwrap().body
        else {
            panic!("hello first")
        };
        assert_eq!(token, "secret");
        assert!(bridge_caps.contains(&Capability::Questions));
        assert!(bridge_caps.contains(&Capability::RuntimeApprovals));
        assert!(bridge_caps.contains(&Capability::RuntimeApprovalScopes));
        // Without it, a plugin sends no usage (docs/protocol.md, Usage).
        assert!(bridge_caps.contains(&Capability::Usage));
        assert!(bridge_caps.contains(&Capability::AgentUsage));
        stream
            .write_all(&encode_line(&Envelope::new(
                MessageId::new("hello").unwrap(),
                FromPlugin::Hello {
                    runtime: "hermes".into(),
                    agent: "coder".into(),
                    capabilities,
                },
            )))
            .unwrap();
        tx.send(Native {
            output: stream,
            input: reader,
        })
        .unwrap();
    });
    hub.plugin(AGENT).unwrap();
    rx.recv_timeout(Duration::from_secs(2)).unwrap()
}

fn definition(id: &str) -> QuestionDefinition {
    QuestionDefinition {
        id: QuestionId::new(id).unwrap(),
        text: "Que choisir ?".into(),
        choices: vec!["Résultats 🤖".into(), "Classement".into()],
        multiple: true,
        approval: None,
    }
}

fn next(rx: &Receiver<ToDevice>) -> ToDevice {
    rx.recv_timeout(Duration::from_secs(2)).unwrap()
}

#[test]
fn an_expired_information_question_stays_open_without_reentering_native_answer_delivery() {
    let (_dir, hub, store, phone, rx) = fixture();
    let q = definition("late-reply");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-late",
            Some(OWNER),
        )
        .unwrap();
    store
        .settle_question(
            AGENT,
            &q.id,
            Settlement::reported(QuestionState::Expired, None),
            "expire-late",
        )
        .unwrap();
    let foreign = definition("foreign-late");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &foreign,
            "ask-foreign",
            Some(OWNER),
        )
        .unwrap();
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    let ToDevice::OpenItems {
        items,
        reset,
        complete,
        ..
    } = &frames[0]
    else {
        panic!("snapshot")
    };
    assert!(*reset && *complete);
    assert_eq!(items.len(), 1);
    assert!(items[0].expired);
    assert_eq!(items[0].id, "late-reply");
    assert_eq!(items[0].summary, q.text);
    assert_eq!(store.pending_questions_for(OWNER).unwrap().len(), 0);
    assert!(
        hub.question_answer(
            &store,
            &phone,
            OWNER,
            MessageId::new("late-answer").unwrap(),
            AnswerRequest {
                question: q.id.clone(),
                revision: 1,
                answer: QuestionAnswer::Choices { indices: vec![0] }
            }
        )
        .is_err()
    );
    assert!(store.pending("lab", "coder").unwrap().is_empty());
    assert_eq!(
        store.question(&q.id).unwrap().unwrap().info.state,
        QuestionState::Expired
    );
    assert!(
        rx.try_iter()
            .all(|f| !matches!(f, ToDevice::QuestionResult { .. }))
    );
}

#[test]
fn a_late_answer_never_revives_an_expired_runtime_approval() {
    let (_dir, hub, store, phone, _rx) = fixture();
    let mut q = definition("expired-command");
    q.choices.clear();
    q.multiple = false;
    q.approval = Some(enclos_protocol::question::RuntimeApprovalDefinition {
        command: "touch approved".into(),
        reason: "Test gate".into(),
        actions: vec![
            enclos_protocol::question::RuntimeApprovalAction::Once,
            enclos_protocol::question::RuntimeApprovalAction::Deny,
        ],
        smart_denied: false,
        patterns: vec![],
        scopes: None,
    });
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-command",
            Some(OWNER),
        )
        .unwrap();
    store
        .settle_question(
            AGENT,
            &q.id,
            Settlement::reported(QuestionState::Expired, None),
            "expire-command",
        )
        .unwrap();
    assert!(
        hub.open_item_frames(&store, OWNER)
            .unwrap()
            .iter()
            .all(|f| matches!(f, ToDevice::OpenItems { items, .. } if items.is_empty()))
    );
    assert!(
        hub.question_answer(
            &store,
            &phone,
            OWNER,
            MessageId::new("expired-allow").unwrap(),
            AnswerRequest {
                question: q.id.clone(),
                revision: 1,
                answer: QuestionAnswer::Approval {
                    action: enclos_protocol::question::RuntimeApprovalAction::Once
                },
            }
        )
        .is_err()
    );
    assert!(store.pending("lab", "coder").unwrap().is_empty());
    assert_eq!(
        store.question(&q.id).unwrap().unwrap().info.state,
        QuestionState::Expired
    );
}
fn ask(native: &mut Native, rx: &Receiver<ToDevice>, definition: &QuestionDefinition) {
    ask_with(native, rx, definition, "ask");
}

/// [`ask`], with the ask message's own `id`, for a test that asks more than once.
fn ask_with(
    native: &mut Native,
    rx: &Receiver<ToDevice>,
    definition: &QuestionDefinition,
    id: &str,
) {
    native.send(
        id,
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.clone(),
        },
    );
    native.ack(id);
    assert!(
        matches!(next(rx), ToDevice::Question { question } if question.definition == *definition && question.state == QuestionState::Pending)
    );
    assert!(
        matches!(next(rx), ToDevice::Message(message) if message.question.as_ref() == Some(&definition.id) && message.kind == if definition.approval.is_some() { "runtime_approval" } else { "question" })
    );
}

fn usage(conversation: &str, input: u64) -> FromPlugin {
    FromPlugin::Usage(enclos_protocol::usage::CallUsage {
        conversation: ConversationId::new(conversation).unwrap(),
        model: Some("gpt".into()),
        model_provider: None,
        background: false,
        calls: 1,
        tokens: enclos_protocol::usage::UsageTokens {
            input: Some(input),
            ..Default::default()
        },
    })
}

#[test]
fn usage_from_a_plugin_reaches_its_conversations_owner_alone_and_counts_for_a_group_member() {
    let (_dir, hub, store, _device, rx) = fixture();
    let (_guest, guest) = phone(&hub, &store, "guest-phone", "guest@example.com");
    let mut native = native(&hub, vec![Capability::Usage]);
    native.send("u1", usage("owned", 10));
    let ToDevice::Usage(update) = next(&rx) else {
        panic!("usage")
    };
    assert_eq!(update.call.conversation.as_str(), "owned");
    assert_eq!(update.total.tokens.input, Some(10));
    // The agent's conversation of another person goes to that person.
    native.send("u2", usage("foreign", 5));
    assert!(
        matches!(next(&guest), ToDevice::Usage(u) if u.call.conversation.as_str() == "foreign")
    );
    // Another agent's conversation takes nothing from this one's plugin,
    // and a group counts its member's calls under the member: what reaches
    // the owner next is the group's.
    native.send("u3", usage("other-agent", 99));
    native.send("u4", usage("group", 7));
    assert!(
        matches!(next(&rx), ToDevice::Usage(u) if u.call.conversation.as_str() == "group" && u.total.tokens.input == Some(7))
    );
    assert_eq!(store.usage("other-agent").unwrap(), None);
    let window = store.usage_since(OWNER, 0, false).unwrap();
    assert_eq!(window.len(), 1, "{window:?}");
    assert_eq!(window[0].0, "lab/coder");
    assert_eq!(window[0].1.tokens.input, Some(17));
    assert!(rx.try_recv().is_err() && guest.try_recv().is_err());
}

#[test]
fn an_agents_calls_outside_the_app_count_under_it_for_the_hosts_person() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Usage, Capability::AgentUsage]);
    // Its hello said it reports them: the bridge keeps that.
    assert_eq!(store.outside_reporters().unwrap(), [AGENT]);
    native.send(
        "a1",
        FromPlugin::AgentUsage(enclos_protocol::usage::AgentCallUsage {
            source: Some("cron".into()),
            model: None,
            model_provider: None,
            background: false,
            calls: 3,
            tokens: enclos_protocol::usage::UsageTokens {
                input: Some(1_000),
                ..Default::default()
            },
        }),
    );
    // Read in order: once the next report reached the owner, this one is in.
    native.send("u1", usage("owned", 10));
    assert!(matches!(next(&rx), ToDevice::Usage(_)));
    let host = store.usage_since(OWNER, 0, true).unwrap();
    assert_eq!(host.len(), 1, "{host:?}");
    assert_eq!(host[0].0, AGENT);
    assert_eq!(host[0].1.calls, 4);
    assert_eq!(host[0].1.tokens.input, Some(1_010));
    // Without them, the conversations' alone.
    let own = store.usage_since(OWNER, 0, false).unwrap();
    assert_eq!(own[0].1.tokens.input, Some(10));
}

/// A push service that records the tokens it is asked to send to.
struct Recorder(std::sync::mpsc::Sender<(String, i64, String)>);

impl super::super::super::push::PushService for Recorder {
    fn send(
        &mut self,
        token: &str,
        payload: &super::super::super::push::Payload,
    ) -> Option<super::super::super::push::Outcome> {
        use base64::Engine as _;
        let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&payload.preview)
            .unwrap();
        let preview = enclos_protocol::preview::open(
            &super::super::super::push::test_push_key(),
            &enclos_protocol::preview::PushFields {
                host: &payload.host,
                seq: payload.seq,
            },
            &sealed,
        )
        .unwrap();
        let _ = self.0.send((
            token.to_owned(),
            payload.seq,
            String::from_utf8(preview).unwrap(),
        ));
        Some(super::super::super::push::Outcome::Sent)
    }
}

#[test]
fn a_question_asked_while_its_owner_is_away_reaches_them_as_a_push() {
    let dir = tempfile::tempdir().unwrap();
    let (sent, pushed) = channel();
    let pusher = super::super::super::push::Pusher::start(
        Box::new(Recorder(sent)),
        "mac".into(),
        dir.path().join("app.db"),
    );
    let hub = Arc::new(
        Hub::new(
            Transport::Tailscale,
            Arc::new(|_: &str| Err("no transport in this test".to_owned())),
            dir.path().join("app.db"),
            crate::layout::Layout::at(dir.path().join("enclos")),
            vec![],
            vec![AgentEndpoint {
                name: AGENT.into(),
                runtime: "hermes".into(),
                socket: dir.path().join("plugin.sock"),
                token: "secret".into(),
            }],
            Some(OWNER.into()),
            SILENCE,
        )
        .with_approval_key(approval_key())
        .with_push(pusher, "mac".into()),
    );
    let store = hub.store().unwrap();
    store.conversation("owned", "lab", "coder", OWNER).unwrap();
    // Paired, with a push token, and not connected.
    store
        .add_device(&Device {
            id: "phone".into(),
            name: "phone".into(),
            person: OWNER.into(),
            noise_key: vec![1; 32],
            device_key: vec![],
            push_key: super::super::super::push::test_push_key(),
            push_token: Some("token-phone".into()),
            paired: now(),
            seen: None,
            node: None,
        })
        .unwrap();
    let mut native = native(&hub, vec![Capability::Questions, Capability::HeldTasks]);
    native.send(
        "ask",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition("q-away"),
        },
    );
    native.ack("ask");
    let (token, seq, preview) = pushed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(preview.contains("Needs you:"));
    assert_eq!(token, "token-phone");
    assert_eq!(seq, store.newest_seq().unwrap());

    // Answered: its status line is not pushed, nor is the same ask sent
    // again by the channel once it is closed.
    native.send(
        "answered",
        FromPlugin::QuestionUpdate {
            question: definition("q-away").id,
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Choices { indices: vec![0] }),
            of: None,
        },
    );
    native.ack("answered");
    native.send(
        "ask-again",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition("q-away"),
        },
    );
    native.ack("ask-again");
    // Waited for apart: the worker keeps the newest of pushes that wait
    // together, which would hide one here.
    assert!(pushed.recv_timeout(Duration::from_millis(500)).is_err());
    // The next push is the next question's, and nothing came before it.
    native.send(
        "next",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition("q-next"),
        },
    );
    native.ack("next");
    let (_, next, _) = pushed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(next, store.newest_seq().unwrap());
    assert!(next > seq);
    assert!(pushed.try_recv().is_err());
    let held = serde_json::from_value(serde_json::json!({"task":"push-held","title":"Review delivery","reason":"Decision needed","since":1,"revision":"r1","resume":"Resume"})).unwrap();
    native.send("held-push", FromPlugin::HeldTasks { tasks: vec![held] });
    native.ack("held-push");
    let (_, held_seq, preview) = pushed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(held_seq, store.newest_seq().unwrap());
    assert!(preview.contains("Needs you: Review delivery"));
}

#[test]
fn a_question_brings_its_archived_conversation_back_first() {
    let (_dir, hub, store, _device, rx) = fixture();
    assert_eq!(
        store.set_archived("owned", OWNER, true).unwrap(),
        Some(true)
    );
    let mut native = native(&hub, vec![Capability::Questions]);
    let definition = definition("q-archived");
    native.send(
        "ask",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.clone(),
        },
    );
    native.ack("ask");
    // The conversation's metadata, unarchived, comes before the question.
    assert!(
        matches!(next(&rx), ToDevice::Conversation(info) if info.conversation.as_str() == "owned" && !info.archived)
    );
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.definition == definition)
    );
    assert!(!store.conversation_info("owned").unwrap().unwrap().archived);
}

#[test]
fn native_socket_answer_requires_exact_receipt_and_keeps_history_in_order() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let definition = definition("q-1");
    ask(&mut native, &rx, &definition);
    let original = MessageId::new("app-answer").unwrap();
    let answer = QuestionAnswer::Choices {
        indices: vec![1, 0],
    };
    hub.question_answer(
        &store,
        &device,
        OWNER,
        original.clone(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: answer.clone(),
        },
    )
    .unwrap();
    let request = native.receive();
    assert_eq!(
        request.body,
        FromBridge::QuestionAnswer {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.id.clone(),
            answer: QuestionAnswer::Choices {
                indices: vec![0, 1]
            },
            // An ordinary question's answer carries no authority: unsigned.
            signed: None,
        }
    );
    assert!(rx.try_recv().is_err());
    native.send(
        "watcher",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(answer.clone()),
            of: None,
        },
    );
    native.ack("watcher");
    assert!(matches!(next(&rx), ToDevice::Question { question } if question.revision == 1));
    assert!(matches!(next(&rx), ToDevice::Message(message) if message.kind == "status"));
    assert!(
        rx.try_recv().is_err(),
        "broadcast is not a successful RPC receipt"
    );
    native.send(
        "receipt",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(answer.clone()),
            of: Some(request.id.clone()),
        },
    );
    native.ack("receipt");
    assert!(matches!(next(&rx), ToDevice::Question { .. }));
    assert!(matches!(next(&rx), ToDevice::Message(message) if message.kind == "status"));
    let receipt = next(&rx);
    assert!(
        matches!(&receipt, ToDevice::QuestionResult { of, question } if of == &original && question.revision == 1 && question.answer == Some(QuestionAnswer::Choices { indices: vec![0,1] }))
    );
    assert_eq!(store.since(OWNER, 0).unwrap().len(), 2);
    // The same packet returns only its stored receipt and never becomes a normal turn.
    hub.question_answer(
        &store,
        &device,
        OWNER,
        original,
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer,
        },
    )
    .unwrap();
    assert_eq!(next(&rx), receipt);
    assert!(
        native.input.fill_buf().is_err(),
        "no second native answer or message.in"
    );
}

#[test]
fn two_phones_first_native_answer_wins_and_other_people_cannot_control_it() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let definition = definition("q-1");
    ask(&mut native, &rx, &definition);
    let (second, second_rx) = phone(&hub, &store, "phone-2", OWNER);
    let (guest, guest_rx) = phone(&hub, &store, "guest", "guest@example.com");
    for question in [definition.id.clone(), QuestionId::new("missing").unwrap()] {
        let error = hub
            .question_answer(
                &store,
                &guest,
                "guest@example.com",
                MessageId::new("foreign").unwrap(),
                AnswerRequest {
                    question,
                    revision: 0,
                    answer: QuestionAnswer::Skip,
                },
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        assert_eq!(error.message, "No such question.");
    }
    hub.question_answer(
        &store,
        &device,
        OWNER,
        MessageId::new("first").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Choices { indices: vec![0] },
        },
    )
    .unwrap();
    let first = native.receive();
    hub.question_answer(
        &store,
        &second,
        OWNER,
        MessageId::new("second").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    let second_request = native.receive();
    native.send(
        "winner",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Skipped,
            answer: None,
            of: Some(second_request.id),
        },
    );
    native.ack("winner");
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.state == QuestionState::Skipped)
    );
    next(&rx);
    assert!(
        matches!(next(&rx), ToDevice::Error(error) if error.of.as_ref().map(MessageId::as_str) == Some("first") && error.code == ErrorCode::Conflict)
    );
    next(&second_rx);
    next(&second_rx);
    assert!(
        matches!(next(&second_rx), ToDevice::QuestionResult { of, .. } if of.as_str() == "second")
    );
    assert!(guest_rx.try_recv().is_err());
    // A late losing reply cannot overwrite the immutable terminal state.
    native.send(
        "late",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Choices { indices: vec![0] }),
            of: Some(first.id),
        },
    );
    native.ack("late");
    assert_eq!(
        store.question(&definition.id).unwrap().unwrap().info.state,
        QuestionState::Skipped
    );
    assert_eq!(store.since(OWNER, 0).unwrap().len(), 2);
}

#[test]
fn stale_revisions_errors_timeout_and_connection_fencing_never_resend_or_fabricate_receipts() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let definition = definition("q-1");
    ask(&mut native, &rx, &definition);
    let error = hub
        .question_answer(
            &store,
            &device,
            OWNER,
            MessageId::new("stale").unwrap(),
            AnswerRequest {
                question: definition.id.clone(),
                revision: 10,
                answer: QuestionAnswer::Skip,
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(matches!(next(&rx), ToDevice::Question { .. }));
    let original = MessageId::new("request").unwrap();
    hub.question_answer(
        &store,
        &device,
        OWNER,
        original.clone(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    let request = native.receive();
    let epoch = hub.questions.lock().unwrap().connections[AGENT].clone();
    let update = |of| {
        hub.question_update(
            &store,
            Origin {
                agent: AGENT,
                connection: "old-connection",
            },
            Update {
                question: definition.id.clone(),
                state: QuestionState::Skipped,
                answer: None,
                of: Some(MessageId::clone(of)),
            },
            &MessageId::new("stale-update").unwrap(),
        )
    };
    assert!(update(&request.id).is_err());
    assert!(rx.try_recv().is_err());
    hub.question_error(
        &store,
        Origin {
            agent: "lab/helper",
            connection: &epoch,
        },
        failure(request.id.clone(), ErrorCode::NotFound, "not yours"),
    );
    assert!(rx.try_recv().is_err());
    native.send(
        "native-error",
        FromPlugin::Error(failure(
            request.id.clone(),
            ErrorCode::BadMessage,
            "The saved native entry is no longer pending.",
        )),
    );
    assert!(
        matches!(next(&rx), ToDevice::Error(error) if error.of == Some(original.clone()) && error.code == ErrorCode::BadMessage)
    );
    assert_eq!(
        store.question(&definition.id).unwrap().unwrap().info.state,
        QuestionState::Pending
    );
    hub.question_answer(
        &store,
        &device,
        OWNER,
        original.clone(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    assert!(matches!(next(&rx), ToDevice::Error(error) if error.of == Some(original)));
    let timeout = MessageId::new("timeout").unwrap();
    hub.question_answer(
        &store,
        &device,
        OWNER,
        timeout.clone(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    let timed = native.receive();
    hub.questions
        .lock()
        .unwrap()
        .pending
        .get_mut(timed.id.as_str())
        .unwrap()
        .started = Instant::now() - TIMEOUT;
    hub.expire_questions(&store);
    assert!(
        matches!(next(&rx), ToDevice::Error(error) if error.of == Some(timeout.clone()) && error.message.contains("unknown") && error.code == ErrorCode::Unconfirmed)
    );
    native.send(
        "late-timeout",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Skipped,
            answer: None,
            of: Some(timed.id),
        },
    );
    native.ack("late-timeout");
    next(&rx);
    next(&rx);
    assert!(
        rx.try_recv().is_err(),
        "a timed out RPC has no late success receipt"
    );
    hub.question_answer(
        &store,
        &device,
        OWNER,
        timeout.clone(),
        AnswerRequest {
            question: definition.id,
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    assert!(matches!(next(&rx), ToDevice::Error(error) if error.of == Some(timeout)));
}

#[test]
fn revoked_devices_and_wrong_request_payloads_cannot_reuse_an_answer_receipt() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let definition = definition("q-1");
    ask(&mut native, &rx, &definition);
    let original = MessageId::new("answer").unwrap();
    hub.question_answer(
        &store,
        &device,
        OWNER,
        original.clone(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    let request = native.receive();
    let error = hub
        .question_answer(
            &store,
            &device,
            OWNER,
            original.clone(),
            AnswerRequest {
                question: definition.id.clone(),
                revision: 0,
                answer: QuestionAnswer::Text {
                    text: "different".into(),
                },
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    store.remove_device(&device.id).unwrap();
    native.send(
        "resolved",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Skipped,
            answer: None,
            of: Some(request.id),
        },
    );
    native.ack("resolved");
    assert!(rx.try_recv().is_err());
    assert_eq!(
        hub.question_answer(
            &store,
            &device,
            OWNER,
            original,
            AnswerRequest {
                question: definition.id,
                revision: 0,
                answer: QuestionAnswer::Skip
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
}

#[test]
fn reconnect_reconciles_only_this_agents_pending_questions_in_bounded_batches() {
    let (_dir, hub, store, _device, _rx) = fixture();
    // An agent's pending questions fit one sync batch.
    const { assert!(MAX_PENDING_PER_AGENT as usize <= MAX_SYNC_QUESTIONS) };
    for index in 0..MAX_PENDING_PER_AGENT {
        let conversation = format!("c-{}", index / MAX_PENDING_PER_CONVERSATION);
        store
            .conversation(&conversation, "lab", "coder", OWNER)
            .unwrap();
        store
            .ask_question(
                AGENT,
                &ConversationId::new(conversation).unwrap(),
                &definition(&format!("q-{index}")),
                &format!("ask-{index}"),
                Some(OWNER),
            )
            .unwrap();
    }
    let other = definition("other");
    store
        .ask_question(
            "lab/helper",
            &ConversationId::new("other-agent").unwrap(),
            &other,
            "other-ask",
            Some(OWNER),
        )
        .unwrap();
    let mut native = native(&hub, vec![Capability::Questions]);
    let FromBridge::QuestionSync { questions: first } = native.receive().body else {
        panic!("sync")
    };
    assert_eq!(first.len() as i64, MAX_PENDING_PER_AGENT);
    assert!(!first.contains(&other.id));
    // One more is refused, with an error the channel turns into text.
    native.send(
        "over",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition("over"),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::Error(error) if error.of.as_ref().map(MessageId::as_str) == Some("over") && error.code == ErrorCode::BadMessage)
    );
    native.ack("over");
    assert!(store.question(&definition("over").id).unwrap().is_none());
    native.send(
        "restart-expiry",
        FromPlugin::QuestionUpdate {
            question: first[0].clone(),
            state: QuestionState::Expired,
            answer: None,
            of: None,
        },
    );
    native.ack("restart-expiry");
    assert_eq!(
        store.question(&first[0]).unwrap().unwrap().info.state,
        QuestionState::Expired
    );
    assert_eq!(
        store.pending_questions(AGENT).unwrap().len() as i64,
        MAX_PENDING_PER_AGENT - 1
    );
}

#[test]
fn a_channel_without_questions_expires_the_cards_it_left() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut channel = native(&hub, vec![Capability::Questions]);
    let definition = definition("q-1");
    ask(&mut channel, &rx, &definition);
    drop(channel);
    let closed = Instant::now();
    while hub.plugins.lock().unwrap().contains_key(AGENT) {
        assert!(
            closed.elapsed() < Duration::from_secs(2),
            "the bridge saw the close"
        );
        std::thread::yield_now();
    }
    // The channel comes back without the capability (its runtime lost the
    // native API, say): nothing could answer the card any more.
    std::fs::remove_file(&hub.agents()[0].socket).unwrap();
    let _native = native(&hub, vec![]);
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.definition.id == definition.id && question.state == QuestionState::Expired)
    );
    assert!(
        matches!(next(&rx), ToDevice::Message(message) if message.kind == "status" && message.text == "Question expired.")
    );
    assert!(store.pending_questions(AGENT).unwrap().is_empty());
}

#[test]
fn an_ask_the_bridge_cannot_save_is_refused_so_the_channel_sends_text() {
    let (_dir, hub, _store, _device, _rx) = fixture();
    let mut channel = native(&hub, vec![Capability::Questions]);
    // The database fails the ask's transaction (as a full disk would).
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON questions BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )
        .unwrap();
    channel.send(
        "ask",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition("q-1"),
        },
    );
    assert!(
        matches!(channel.receive().body, FromBridge::Error(error) if error.of.as_ref().map(MessageId::as_str) == Some("ask"))
    );
    channel.ack("ask");
}

#[test]
fn questions_no_channel_can_answer_expire_on_the_bridge() {
    let (_dir, hub, store, device, rx) = fixture();
    let owned = ConversationId::new("owned").unwrap();
    let old = definition("old");
    let recent = definition("recent");
    store
        .ask_question(AGENT, &owned, &old, "old-ask", None)
        .unwrap();
    store
        .ask_question(AGENT, &owned, &recent, "recent-ask", None)
        .unwrap();
    // An agent enclos no longer serves: no channel will ever answer.
    let gone = definition("gone");
    store
        .ask_question(
            "lab/helper",
            &ConversationId::new("other-agent").unwrap(),
            &gone,
            "gone-ask",
            None,
        )
        .unwrap();
    store
        .backdate_message("old-ask", now() - UNCONNECTED_LIFETIME_SECONDS - 1)
        .unwrap();
    hub.expire_questions(&store);
    let state = |q: &QuestionDefinition| store.question(&q.id).unwrap().unwrap().info.state;
    assert_eq!(state(&old), QuestionState::Expired);
    assert_eq!(state(&recent), QuestionState::Pending);
    assert_eq!(state(&gone), QuestionState::Expired);
    let mut seen = vec![];
    while let Ok(message) = rx.try_recv() {
        seen.push(message);
    }
    assert!(seen.iter().any(|m| matches!(m, ToDevice::Question { question } if question.definition.id == old.id && question.state == QuestionState::Expired)));
    // A connected channel is trusted to say: its old question stays.
    let mut native = native(&hub, vec![Capability::Questions]);
    let _sync = native.receive();
    store
        .backdate_message("recent-ask", now() - UNCONNECTED_LIFETIME_SECONDS - 1)
        .unwrap();
    hub.questions.lock().unwrap().swept = None;
    hub.expire_questions(&store);
    assert_eq!(state(&recent), QuestionState::Pending);
    // The sweep runs once a minute, not every second.
    store
        .ask_question(AGENT, &owned, &definition("later"), "later-ask", None)
        .unwrap();
    hub.questions.lock().unwrap().connections.clear();
    store
        .backdate_message("later-ask", now() - UNCONNECTED_LIFETIME_SECONDS - 1)
        .unwrap();
    hub.expire_questions(&store);
    assert_eq!(state(&definition("later")), QuestionState::Pending);
    let _ = device;
}

#[test]
fn not_sent_and_unconfirmed_answers_have_distinct_codes_and_one_person_cannot_starve_another() {
    let (_dir, hub, store, device, rx) = fixture();
    let question = definition("q-1");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &question,
            "ask",
            None,
        )
        .unwrap();
    let request = |id: &str| {
        hub.question_answer(
            &store,
            &device,
            OWNER,
            MessageId::new(id).unwrap(),
            AnswerRequest {
                question: question.id.clone(),
                revision: 0,
                answer: QuestionAnswer::Skip,
            },
        )
    };
    // No channel: nothing was sent, answering again is safe.
    assert_eq!(
        request("offline").unwrap_err().code,
        ErrorCode::AgentUnavailable
    );
    let mut native = native(&hub, vec![Capability::Questions]);
    let _sync = native.receive();
    // This person's answers in flight are capped; it says nothing was sent.
    let connection = hub.questions.lock().unwrap().connections[AGENT].clone();
    for index in 0..MAX_PENDING_PER_PERSON {
        hub.questions.lock().unwrap().pending.insert(
            format!("busy-{index}"),
            Pending {
                device: device.id.clone(),
                person: OWNER.into(),
                agent: AGENT.into(),
                connection: connection.clone(),
                original: MessageId::new(format!("busy-{index}")).unwrap(),
                request: AnswerRequest {
                    question: QuestionId::new(format!("busy-{index}")).unwrap(),
                    revision: 0,
                    answer: QuestionAnswer::Skip,
                },
                started: Instant::now(),
            },
        );
    }
    let busy = request("busy").unwrap_err();
    assert_eq!(busy.code, ErrorCode::AgentUnavailable);
    assert!(busy.message.contains("Nothing was sent"));
    // Another person's answer still goes through when the agent is shared with them.
    hub.show_to("guest@example.com", [AGENT]);
    store
        .conversation("guest-c", "lab", "coder", "guest@example.com")
        .unwrap();
    let theirs = definition("theirs");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("guest-c").unwrap(),
            &theirs,
            "theirs-ask",
            None,
        )
        .unwrap();
    let (guest, _guest_rx) = phone(&hub, &store, "guest", "guest@example.com");
    hub.question_answer(
        &store,
        &guest,
        "guest@example.com",
        MessageId::new("guest-answer").unwrap(),
        AnswerRequest {
            question: theirs.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    assert!(
        matches!(native.receive().body, FromBridge::QuestionAnswer { question, .. } if question == theirs.id)
    );
    // Sent, then the channel goes: the outcome is unknown.
    hub.questions
        .lock()
        .unwrap()
        .pending
        .retain(|key, _| !key.starts_with("busy-"));
    request("sent").unwrap();
    let _sent = native.receive();
    drop(native);
    assert!(
        matches!(next(&rx), ToDevice::Error(error) if error.of.as_ref().map(MessageId::as_str) == Some("sent") && error.code == ErrorCode::Unconfirmed)
    );
}

#[test]
fn only_a_matched_device_answer_reads_as_the_persons_in_history() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let first = definition("q-1");
    ask(&mut native, &rx, &first);
    hub.question_answer(
        &store,
        &device,
        OWNER,
        MessageId::new("answer").unwrap(),
        AnswerRequest {
            question: first.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Choices { indices: vec![1] },
        },
    )
    .unwrap();
    let request = native.receive();
    native.send(
        "answered",
        FromPlugin::QuestionUpdate {
            question: first.id.clone(),
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Choices { indices: vec![1] }),
            of: Some(request.id),
        },
    );
    native.ack("answered");
    assert!(matches!(next(&rx), ToDevice::Question { question } if question.confirmed));
    assert!(matches!(next(&rx), ToDevice::Message(m) if m.text == "Answered: Classement"));
    assert!(matches!(next(&rx), ToDevice::QuestionResult { question, .. } if question.confirmed));
    // The agent claims an answer nobody sent: the history says whose claim it is.
    native.send(
        "ask-2",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition("q-2"),
        },
    );
    native.ack("ask-2");
    next(&rx);
    next(&rx);
    native.send(
        "claimed",
        FromPlugin::QuestionUpdate {
            question: definition("q-2").id,
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Text {
                text: "Delete everything".into(),
            }),
            of: None,
        },
    );
    native.ack("claimed");
    // The card, too, shows it as the agent's report, not the person's choice.
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.state == QuestionState::Answered && !question.confirmed)
    );
    assert!(
        matches!(next(&rx), ToDevice::Message(m) if m.text == "Answered, as the agent reports: Delete everything")
    );
}

#[test]
fn large_unicode_question_frames_and_readable_history_remain_below_noise_budget() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let mut definition = definition("q-large");
    definition.text = "🤖".repeat(3000);
    definition.choices = vec!["🧪".repeat(2500), "Other".into()];
    definition.validate().unwrap();
    ask(&mut native, &rx, &definition);
    // Replay through the real router to inspect every live frame without duplicating history.
    native.send(
        "ask-replay",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.clone(),
        },
    );
    native.ack("ask-replay");
    for frame in [next(&rx), next(&rx)] {
        assert!(bounded(&frame));
    }
    native.send(
        "text-answer",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Text {
                text: "é".repeat(3500),
            }),
            of: None,
        },
    );
    native.ack("text-answer");
    for frame in [next(&rx), next(&rx)] {
        assert!(bounded(&frame));
    }
    assert_eq!(store.since(OWNER, 0).unwrap().len(), 2);
    let mut invalid = definition;
    invalid.id = QuestionId::new("too-big").unwrap();
    invalid.text = "🤖".repeat(7000);
    native.send(
        "oversized",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: invalid.clone(),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::Error(error) if error.code == ErrorCode::BadMessage)
    );
    native.ack("oversized");
    assert!(store.question(&invalid.id).unwrap().is_none());
}

#[test]
fn encrypted_device_sync_refreshes_pending_past_since_and_joins_current_terminal_state() {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, generate_keypair};
    let (_dir, hub, store, device, rx) = fixture();
    let mut definition = definition("pending-before-since");
    definition.text = "🤖".repeat(3000);
    let introduced = store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &definition,
            "introduction",
            Some(OWNER),
        )
        .unwrap()
        .message
        .unwrap()
        .seq;
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &super::tests::definition("foreign-question"),
            "foreign-introduction",
            Some(OWNER),
        )
        .unwrap();
    let bridge_key = generate_keypair().unwrap();
    let device_key = generate_keypair().unwrap();
    let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
    let mut responder = Responder::new(&bridge_key.private).unwrap();
    responder.read_hello(&initiator.hello().unwrap()).unwrap();
    let (answer, bridge_session) = responder.answer().unwrap();
    let mut device_session = initiator.finish(&answer).unwrap();
    let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
    let address = listener.local_addr().unwrap();
    let server_hub = Arc::clone(&hub);
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let socket = tungstenite::accept(stream).unwrap();
        let mut link = Link {
            socket,
            session: bridge_session,
            heard: std::time::Instant::now(),
            scoped_approvals: false,
            task_events: false,
            pause_state: false,
            pause_subset: false,
            held_tasks_sync: false,
            held_task_attachments: false,
            verified_preview: false,
        };
        let store = server_hub.store().unwrap();
        run_session(&server_hub, &store, &mut link, &device, OWNER, &rx)
    });
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
    let mut sync = |since| {
        let message = encode_line(&Envelope::new(
            MessageId::new(format!("sync-{since}")).unwrap(),
            FromDevice::Sync {
                since,
                open_items: false,
            },
        ));
        socket
            .send(Message::Binary(
                device_session.encrypt(&message).unwrap().into(),
            ))
            .unwrap();
        let mut messages = vec![];
        loop {
            let Message::Binary(encoded) = socket.read().unwrap() else {
                panic!("encrypted device message")
            };
            assert!(encoded.len() <= enclos_protocol::noise::MAX_NOISE_MESSAGE);
            let decoded = decode_to_device(&device_session.decrypt(&encoded).unwrap())
                .unwrap()
                .body;
            let done = matches!(decoded, ToDevice::Synced { .. });
            messages.push(decoded);
            if done {
                break;
            }
        }
        messages
    };
    let pending = sync(introduced);
    assert!(pending.iter().any(|message| matches!(message, ToDevice::Question { question } if question.definition.id == definition.id && question.state == QuestionState::Pending)));
    assert!(
        !pending
            .iter()
            .any(|message| matches!(message, ToDevice::Message(_))),
        "no history was introduced after since"
    );
    assert!(!pending.iter().any(|message| matches!(message, ToDevice::Question { question } if question.definition.id.as_str() == "foreign-question")));
    let scoped = independent_scopes("scoped-before-sync");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &scoped,
            "scoped-introduction",
            Some(OWNER),
        )
        .unwrap();
    let legacy = sync(0);
    assert!(!legacy.iter().any(|message| matches!(message,
        ToDevice::Question { question } if question.definition.id == scoped.id)));
    assert!(legacy.iter().any(|message| matches!(message,
        ToDevice::Message(message) if message.question.as_ref() == Some(&scoped.id) && message.text.contains("native-7"))));
    hub.question_device_capabilities("phone", &[Capability::RuntimeApprovalScopes]);
    let modern = sync(0);
    // A different connection's opt-in cannot change this existing one.
    assert!(!modern.iter().any(|message| matches!(message,
        ToDevice::Question { question } if question.definition == scoped)));
    store
        .settle_question(
            AGENT,
            &definition.id,
            Settlement::reported(
                QuestionState::Answered,
                Some(QuestionAnswer::Text {
                    text: "Gégé Commit".into(),
                }),
            ),
            "settled-offline",
        )
        .unwrap();
    let incremental = sync(introduced);
    let status = incremental
        .iter()
        .position(
            |message| matches!(message, ToDevice::Message(message) if message.kind == "status"),
        )
        .unwrap();
    assert!(
        matches!(&incremental[status-1], ToDevice::Question { question } if question.state == QuestionState::Answered && question.revision == 1)
    );
    let all = sync(0);
    for (index, message) in all.iter().enumerate() {
        if let ToDevice::Message(message) = message
            && message.question.as_ref() == Some(&definition.id)
        {
            assert!(
                matches!(&all[index-1], ToDevice::Question { question } if question.state == QuestionState::Answered && question.revision == 1)
            );
        }
    }
    socket.close(None).unwrap();
    assert_eq!(thread.join().unwrap(), Err("closed".into()));
}

fn approval_definition(id: &str, smart_denied: bool) -> QuestionDefinition {
    use enclos_protocol::question::{RuntimeApprovalAction as Action, RuntimeApprovalDefinition};
    QuestionDefinition {
        id: QuestionId::new(id).unwrap(),
        text: "Allow this command?".into(),
        choices: vec![],
        multiple: false,
        approval: Some(RuntimeApprovalDefinition {
            command: "npm install --ignore-scripts".into(),
            reason: "Install the project's dependencies.".into(),
            actions: if smart_denied {
                vec![Action::Once, Action::Deny]
            } else {
                vec![Action::Once, Action::Session, Action::Always, Action::Deny]
            },
            smart_denied,
            patterns: if smart_denied {
                vec![]
            } else {
                vec!["package install scripts".into()]
            },
            scopes: None,
        }),
    }
}

fn approval(action: enclos_protocol::question::RuntimeApprovalAction) -> QuestionAnswer {
    QuestionAnswer::Approval { action }
}

fn independent_scopes(id: &str) -> QuestionDefinition {
    use enclos_protocol::question::{RuntimeApprovalAction as Action, RuntimeApprovalScopes};
    let mut definition = approval_definition(id, false);
    let native = definition.approval.as_mut().unwrap();
    native.actions = vec![Action::Once, Action::Always, Action::Deny];
    native.scopes = Some(RuntimeApprovalScopes {
        description: "Always remembers exact argv and working directory.".into(),
        fallback: "Use the native runtime approval surface for request native-7.".into(),
    });
    definition
}

#[test]
fn independent_native_scopes_negotiate_plugin_and_device_separately() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, legacy, legacy_rx) = fixture();
    let (modern, modern_rx) = phone(&hub, &store, "modern", OWNER);
    hub.question_device_capabilities(&modern.id, &[Capability::RuntimeApprovalScopes]);
    let mut native = native(
        &hub,
        vec![
            Capability::RuntimeApprovals,
            Capability::RuntimeApprovalScopes,
        ],
    );
    let definition = independent_scopes("native-scopes");
    ask(&mut native, &modern_rx, &definition);
    let ToDevice::Message(fallback) = next(&legacy_rx) else {
        panic!("legacy device gets readable history only")
    };
    assert!(fallback.text.contains("Always allow") && fallback.text.contains("native-7"));
    assert!(!fallback.text.contains("/approve") && !fallback.text.contains("pattern"));
    assert!(legacy_rx.try_recv().is_err());
    assert!(!hub.question_supported_by_device(&legacy.id, &definition));
    assert!(hub.question_supported_by_device(&modern.id, &definition));
    let error = hub
        .question_answer(
            &store,
            &legacy,
            OWNER,
            MessageId::new("old-answer").unwrap(),
            AnswerRequest {
                question: definition.id.clone(),
                revision: 0,
                answer: approval(Action::Always),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert!(hub.questions.lock().unwrap().pending.is_empty());
    hub.question_answer(
        &store,
        &modern,
        OWNER,
        MessageId::new("new-answer").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: approval(Action::Always),
        },
    )
    .unwrap();
    let request = native.receive();
    assert!(matches!(
        request.body,
        FromBridge::QuestionAnswer {
            answer: QuestionAnswer::Approval {
                action: Action::Always
            },
            ..
        }
    ));
    native.send(
        "native-receipt",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Always)),
            of: Some(request.id),
        },
    );
    native.ack("native-receipt");
    assert!(
        matches!(next(&modern_rx), ToDevice::Question { question } if question.definition == definition)
    );
    assert!(matches!(next(&modern_rx), ToDevice::Message(_)));
    assert!(
        matches!(next(&modern_rx), ToDevice::QuestionResult { question, .. } if question.answer == Some(approval(Action::Always)))
    );
    assert!(matches!(next(&legacy_rx), ToDevice::Message(_)));
    assert!(legacy_rx.try_recv().is_err());
    hub.question_device_capabilities(&modern.id, &[]);
    assert!(
        !hub.question_supported_by_device(&modern.id, &definition),
        "capabilities do not survive a reconnect/downgrade"
    );
}

#[test]
fn a_legacy_approval_plugin_cannot_send_independent_scopes() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = independent_scopes("unnegotiated");
    native.send(
        "unsupported-scopes",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.clone(),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::Error(error) if error.code == ErrorCode::BadMessage)
    );
    native.ack("unsupported-scopes");
    assert!(store.question(&definition.id).unwrap().is_none());
    assert!(rx.try_recv().is_err());
}

#[test]
fn runtime_approval_uses_its_own_capability_exact_receipt_and_scope_history() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = approval_definition("command-1", false);
    ask(&mut native, &rx, &definition);
    let history = store.since(OWNER, 0).unwrap();
    assert_eq!(history[0].kind, "runtime_approval");
    assert!(history[0].text.contains("npm install --ignore-scripts"));
    assert!(
        history[0]
            .text
            .contains("Install the project's dependencies.")
    );
    // Its actions, and no typed command: none is passed on (ADR 0060).
    assert!(history[0].text.contains("Allow for session"));
    assert!(!history[0].text.contains("/approve") && !history[0].text.contains("/deny"));
    let original = MessageId::new("allow-session").unwrap();
    hub.question_answer(
        &store,
        &device,
        OWNER,
        original.clone(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: approval(Action::Session),
        },
    )
    .unwrap();
    let request = native.receive();
    let FromBridge::QuestionAnswer {
        conversation,
        question,
        answer,
        signed: Some(signed),
    } = request.body.clone()
    else {
        panic!(
            "a runtime approval's decision goes signed: {:?}",
            request.body
        )
    };
    assert_eq!(
        (conversation.as_str(), &question, &answer),
        ("owned", &definition.id, &approval(Action::Session))
    );
    // Signed by the bridge's key over this exact decision: this request,
    // this approval of this agent, this action, command, reason and scope.
    let shown = definition.approval.as_ref().unwrap();
    let decision = enclos_protocol::decision::Decision {
        agent: AGENT,
        conversation: "owned",
        question: definition.id.as_str(),
        request: request.id.as_str(),
        action: "session",
        command: &shown.command,
        reason: &shown.reason,
        patterns: &shown.patterns,
    };
    assert!((signed.at - now()).abs() <= 5);
    let public = approval_key().public();
    assert_eq!(
        enclos_protocol::decision::check(&public, &decision, &signed, now()),
        Ok(())
    );
    let wider = enclos_protocol::decision::Decision {
        action: "always",
        ..decision
    };
    assert!(enclos_protocol::decision::check(&public, &wider, &signed, now()).is_err());
    assert!(rx.try_recv().is_err());
    native.send(
        "watcher",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Session)),
            of: None,
        },
    );
    native.ack("watcher");
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.answer == Some(approval(Action::Session)))
    );
    assert!(
        matches!(next(&rx), ToDevice::Message(message) if message.kind == "status" && message.text.contains("runtime session") && !message.text.contains("executed"))
    );
    assert!(
        rx.try_recv().is_err(),
        "native metadata alone is never a receipt"
    );
    native.send(
        "receipt",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Session)),
            of: Some(request.id),
        },
    );
    native.ack("receipt");
    next(&rx);
    next(&rx);
    assert!(
        matches!(next(&rx), ToDevice::QuestionResult { of, question } if of == original && question.answer == Some(approval(Action::Session)) && question.revision == 1)
    );
    assert_eq!(store.since(OWNER, 0).unwrap().len(), 2);
}

#[test]
fn runtime_approval_decisions_require_known_host_person_and_current_conversation_owner() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, device, _rx) = fixture();
    let mut native = native(
        &hub,
        vec![Capability::Questions, Capability::RuntimeApprovals],
    );
    let owned = approval_definition("owned-approval", false);
    let foreign = approval_definition("guest-approval", false);
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &owned,
            "owned-intro",
            Some(OWNER),
        )
        .unwrap();
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &foreign,
            "foreign-intro",
            // As if its owner were the host's person when it was asked: the
            // bridge still refuses its answers now that they are not.
            Some("guest@example.com"),
        )
        .unwrap();
    let (guest, _guest_rx) = phone(&hub, &store, "guest-phone", "guest@example.com");
    for (caller, person, question) in [
        (&guest, "guest@example.com", &foreign.id),
        (&guest, "guest@example.com", &owned.id),
        (&device, OWNER, &foreign.id),
    ] {
        let error = hub
            .question_answer(
                &store,
                caller,
                person,
                MessageId::new("unauthorized").unwrap(),
                AnswerRequest {
                    question: question.clone(),
                    revision: 0,
                    answer: approval(Action::Deny),
                },
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        assert_eq!(error.message, "No such question.");
    }
    let ordinary = definition("guest-question");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &ordinary,
            "ordinary-intro",
            Some(OWNER),
        )
        .unwrap();
    // Without sharing, a non-host cannot answer even their own preexisting
    // ordinary question, and nothing is delivered to the plugin.
    let ordinary_err = hub
        .question_answer(
            &store,
            &guest,
            "guest@example.com",
            MessageId::new("guest-answer-unshared").unwrap(),
            AnswerRequest {
                question: ordinary.id.clone(),
                revision: 0,
                answer: QuestionAnswer::Skip,
            },
        )
        .unwrap_err();
    assert_eq!(ordinary_err.code, ErrorCode::NotAllowed);
    assert_eq!(ordinary_err.message, "This agent is not shared with you.");
    assert!(
        native
            .try_receive_within(Duration::from_millis(100))
            .is_none(),
        "refused guest ordinary question answer must not reach the plugin"
    );
    // With explicit sharing stand-in, ordinary question answers are allowed
    // while runtime approvals still remain host-only.
    hub.show_to("guest@example.com", [AGENT]);
    let approval_err = hub
        .question_answer(
            &store,
            &guest,
            "guest@example.com",
            MessageId::new("guest-approval-shared").unwrap(),
            AnswerRequest {
                question: foreign.id.clone(),
                revision: 0,
                answer: approval(Action::Deny),
            },
        )
        .unwrap_err();
    assert_eq!(approval_err.code, ErrorCode::NotFound);
    hub.question_answer(
        &store,
        &guest,
        "guest@example.com",
        MessageId::new("guest-answer").unwrap(),
        AnswerRequest {
            question: ordinary.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    assert!(
        matches!(native.receive().body, FromBridge::QuestionAnswer { question, answer: QuestionAnswer::Skip, .. } if question == ordinary.id)
    );
    // Another host's person (none recorded, while devices are paired, is
    // not a state the store keeps: it names the first device's person)
    {
        let host = Some("another-person@example.com".to_owned());
        let (_dir, hub, store, device, _rx) = fixture();
        set_host(&hub, host.as_deref());
        let definition = approval_definition("unknown-host", false);
        store
            .ask_question(
                AGENT,
                &ConversationId::new("owned").unwrap(),
                &definition,
                "approval-intro",
                Some(OWNER),
            )
            .unwrap();
        assert_eq!(
            hub.question_answer(
                &store,
                &device,
                OWNER,
                MessageId::new("decision").unwrap(),
                AnswerRequest {
                    question: definition.id,
                    revision: 0,
                    answer: approval(Action::Once)
                }
            )
            .unwrap_err()
            .code,
            ErrorCode::NotFound
        );
    }
}

#[test]
fn runtime_approval_rejects_unoffered_or_generic_answers_before_native_dispatch() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = approval_definition("once-only", true);
    ask(&mut native, &rx, &definition);
    for (index, answer) in [
        approval(Action::Session),
        approval(Action::Always),
        QuestionAnswer::Skip,
        QuestionAnswer::Choices { indices: vec![0] },
        QuestionAnswer::Text {
            text: "/approve always".into(),
        },
    ]
    .into_iter()
    .enumerate()
    {
        let error = hub
            .question_answer(
                &store,
                &device,
                OWNER,
                MessageId::new(format!("bad-{index}")).unwrap(),
                AnswerRequest {
                    question: definition.id.clone(),
                    revision: 0,
                    answer,
                },
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::BadMessage);
    }
    assert!(hub.questions.lock().unwrap().pending.is_empty());
    hub.question_answer(
        &store,
        &device,
        OWNER,
        MessageId::new("deny").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: approval(Action::Deny),
        },
    )
    .unwrap();
    let request = native.receive();
    assert!(matches!(
        request.body,
        FromBridge::QuestionAnswer {
            answer: QuestionAnswer::Approval {
                action: Action::Deny
            },
            ..
        }
    ));
    store.remove_device(&device.id).unwrap();
    native.send(
        "denied",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Deny)),
            of: Some(request.id),
        },
    );
    native.ack("denied");
    assert!(
        rx.try_recv().is_err(),
        "a revoked phone receives neither command metadata nor a receipt"
    );
    assert_eq!(
        store.question(&definition.id).unwrap().unwrap().info.answer,
        Some(approval(Action::Deny))
    );
}

#[test]
fn questions_capability_does_not_authorize_runtime_approval_controls_or_introductions() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let definition = approval_definition("not-supported", false);
    native.send(
        "unsupported-intro",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.clone(),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::Error(error) if error.code == ErrorCode::BadMessage)
    );
    native.ack("unsupported-intro");
    assert!(store.question(&definition.id).unwrap().is_none());
    assert!(rx.try_recv().is_err());
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &definition,
            "saved-intro",
            Some(OWNER),
        )
        .unwrap();
    let error = hub
        .question_answer(
            &store,
            &device,
            OWNER,
            MessageId::new("unsupported-answer").unwrap(),
            AnswerRequest {
                question: definition.id,
                revision: 0,
                answer: approval(Action::Once),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    let ordinary = super::tests::definition("ordinary");
    ask(&mut native, &rx, &ordinary);
    assert_eq!(
        hub.question_answer(
            &store,
            &device,
            OWNER,
            MessageId::new("wrong-kind").unwrap(),
            AnswerRequest {
                question: ordinary.id,
                revision: 0,
                answer: approval(Action::Once)
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::BadMessage
    );
}

#[test]
fn runtime_approval_native_race_stale_origin_and_resolved_external_state_never_invent_success() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = approval_definition("race", false);
    ask(&mut native, &rx, &definition);
    let (second, second_rx) = phone(&hub, &store, "second-phone", OWNER);
    hub.question_answer(
        &store,
        &device,
        OWNER,
        MessageId::new("allow").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: approval(Action::Once),
        },
    )
    .unwrap();
    let first = native.receive();
    hub.question_answer(
        &store,
        &second,
        OWNER,
        MessageId::new("deny").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: approval(Action::Deny),
        },
    )
    .unwrap();
    let second_request = native.receive();
    let epoch = hub.questions.lock().unwrap().connections[AGENT].clone();
    assert!(
        hub.question_update(
            &store,
            questions::Origin {
                agent: "lab/helper",
                connection: &epoch
            },
            questions::Update {
                question: definition.id.clone(),
                state: QuestionState::Answered,
                answer: Some(approval(Action::Always)),
                of: Some(first.id.clone())
            },
            &MessageId::new("wrong-origin").unwrap()
        )
        .is_err()
    );
    native.send(
        "deny-wins",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Deny)),
            of: Some(second_request.id),
        },
    );
    native.ack("deny-wins");
    next(&rx);
    next(&rx);
    assert!(matches!(next(&rx), ToDevice::Error(error) if error.code == ErrorCode::Conflict));
    next(&second_rx);
    next(&second_rx);
    assert!(
        matches!(next(&second_rx), ToDevice::QuestionResult { question, .. } if question.answer == Some(approval(Action::Deny)))
    );
    native.send(
        "late-allow",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Once)),
            of: Some(first.id),
        },
    );
    native.ack("late-allow");
    assert_eq!(
        store.question(&definition.id).unwrap().unwrap().info.answer,
        Some(approval(Action::Deny))
    );
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = super::tests::native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = approval_definition("resolved-elsewhere", false);
    ask(&mut native, &rx, &definition);
    hub.question_answer(
        &store,
        &device,
        OWNER,
        MessageId::new("allow").unwrap(),
        AnswerRequest {
            question: definition.id.clone(),
            revision: 0,
            answer: approval(Action::Always),
        },
    )
    .unwrap();
    let _request = native.receive();
    native.send(
        "external",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Resolved,
            answer: None,
            of: None,
        },
    );
    native.ack("external");
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.state == QuestionState::Resolved && question.answer.is_none())
    );
    assert!(
        matches!(next(&rx), ToDevice::Message(message) if message.text == "Runtime approval resolved in the runtime.")
    );
    assert!(matches!(next(&rx), ToDevice::Error(error) if error.code == ErrorCode::Conflict));
    assert_eq!(store.since(OWNER, 0).unwrap().len(), 2);
}

#[test]
fn deny_only_runtime_gate_cannot_be_upgraded_to_allow_once() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let mut definition = approval_definition("deny-only", true);
    definition.approval.as_mut().unwrap().actions = vec![Action::Deny];
    ask(&mut native, &rx, &definition);
    let error = hub
        .question_answer(
            &store,
            &device,
            OWNER,
            MessageId::new("allow-once").unwrap(),
            AnswerRequest {
                question: definition.id.clone(),
                revision: 0,
                answer: approval(Action::Once),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::BadMessage);
    hub.question_answer(
        &store,
        &device,
        OWNER,
        MessageId::new("deny").unwrap(),
        AnswerRequest {
            question: definition.id,
            revision: 0,
            answer: approval(Action::Deny),
        },
    )
    .unwrap();
    assert!(matches!(
        native.receive().body,
        FromBridge::QuestionAnswer {
            answer: QuestionAnswer::Approval {
                action: Action::Deny
            },
            ..
        }
    ));
}

#[test]
fn newline_heavy_command_is_preserved_in_bounded_native_and_legacy_history_frames() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let mut definition = approval_definition("multiline-command", false);
    let command = format!("{}echo complete", "\n".repeat(11_000));
    definition.approval.as_mut().unwrap().command = command.clone();
    definition.validate().unwrap();
    ask(&mut native, &rx, &definition);
    native.send(
        "replay",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: definition.clone(),
        },
    );
    native.ack("replay");
    for message in [next(&rx), next(&rx)] {
        assert!(bounded(&message));
    }
    let history = store.since(OWNER, 0).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, "runtime_approval");
    assert!(history[0].text.contains(&command));
}

type DeviceSend = Box<dyn FnMut(&str, FromDevice) -> Option<ToDevice>>;

/// An encrypted device session with the bridge, run on a thread: `send`
/// returns the bridge's next message, if one comes in half a second.
fn device_session(
    hub: &Arc<Hub>,
    device: Device,
    person: &'static str,
    rx: Receiver<ToDevice>,
) -> (DeviceSend, std::thread::JoinHandle<Result<(), String>>) {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, generate_keypair};
    let bridge_key = generate_keypair().unwrap();
    let device_key = generate_keypair().unwrap();
    let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
    let mut responder = Responder::new(&bridge_key.private).unwrap();
    responder.read_hello(&initiator.hello().unwrap()).unwrap();
    let (answer, bridge_session) = responder.answer().unwrap();
    let mut device_noise = initiator.finish(&answer).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server_hub = Arc::clone(hub);
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let socket = tungstenite::accept(stream).unwrap();
        let mut link = Link {
            socket,
            session: bridge_session,
            heard: std::time::Instant::now(),
            scoped_approvals: false,
            task_events: false,
            pause_state: false,
            pause_subset: false,
            held_tasks_sync: false,
            held_task_attachments: false,
            verified_preview: false,
        };
        let store = server_hub.store().unwrap();
        run_session(&server_hub, &store, &mut link, &device, person, &rx)
    });
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
    let send = move |id: &str, body: FromDevice| {
        let message = encode_line(&Envelope::new(MessageId::new(id).unwrap(), body));
        socket
            .send(Message::Binary(
                device_noise.encrypt(&message).unwrap().into(),
            ))
            .unwrap();
        match socket.read() {
            Ok(Message::Binary(encoded)) => Some(
                decode_to_device(&device_noise.decrypt(&encoded).unwrap())
                    .unwrap()
                    .body,
            ),
            _ => None,
        }
    };
    (Box::new(send), thread)
}

/// The bridge asks the runtime the agent's sandbox records: OpenClaw's
/// commands are refused for an OpenClaw agent, and Hermes's are not its.
#[test]
fn a_typed_approval_is_read_as_the_agents_runtime_reads_it() {
    let (dir, hub, _store, device, rx) = fixture();
    *hub.agents.write().unwrap() = Arc::new(vec![AgentEndpoint {
        name: AGENT.into(),
        runtime: "openclaw".into(),
        socket: dir.path().join("plugin.sock"),
        token: "secret".into(),
    }]);
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let (mut send, _session) = device_session(&hub, device, OWNER, rx);
    for (index, text) in [
        "/elevated full",
        "\u{FEFF}/exec ask=off",
        "/approve abc allow-always",
    ]
    .into_iter()
    .enumerate()
    {
        let reply = send(
            &format!("typed-{index}"),
            FromDevice::MessageSend {
                conversation: ConversationId::new("owned").unwrap(),
                text: text.into(),
                spoken: false,
                voice: None,
            },
        );
        assert!(
            matches!(&reply, Some(ToDevice::Error(error)) if error.code == ErrorCode::NotAllowed
                && error.message.contains("buttons")),
            "{text:?}: {reply:?}"
        );
    }
    // `/yolo` is Hermes's: OpenClaw has no such command, so it is a message.
    send(
        "not-openclaws",
        FromDevice::MessageSend {
            conversation: ConversationId::new("owned").unwrap(),
            text: "/yolo".into(),
            spoken: false,
            voice: None,
        },
    );
    assert!(matches!(native.receive().body, FromBridge::MessageIn { text, .. } if text == "/yolo"));
    // An agent whose runtime the bridge cannot name is refused what any
    // runtime reads.
    assert_eq!(hub.runtime_of("lab/gone"), "");
    assert!(crate::runtime::commands::typed_approval("", "/yolo"));
    assert!(crate::runtime::commands::typed_approval(
        "",
        "/elevated full"
    ));
}

#[test]
fn no_one_can_type_a_runtime_approval() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    // As sharing would show it (ADR 0043, proposed)
    hub.show_to("guest@example.com", [AGENT]);
    let (guest, guest_rx) = phone(&hub, &store, "guest-phone", "guest@example.com");
    let (mut guest_send, _guest) = device_session(&hub, guest, "guest@example.com", guest_rx);
    for (index, text) in [
        "/approve always",
        "@file:/tmp/x\n/DENY all",
        "\u{1F}/approve always",
        "/approve\u{1F}always",
        "/yolo",
        "/approvals off",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("typed-{index}");
        let reply = guest_send(
            &id,
            FromDevice::MessageSend {
                spoken: false,
                voice: None,
                conversation: ConversationId::new("foreign").unwrap(),
                text: text.into(),
            },
        );
        assert!(
            matches!(&reply, Some(ToDevice::Error(error)) if error.code == ErrorCode::NotAllowed
                && error.of.as_ref().map(MessageId::as_str) == Some(id.as_str())),
            "{reply:?}"
        );
    }
    assert!(
        store.since("guest@example.com", 0).unwrap().is_empty(),
        "a refused approval is neither stored nor relayed"
    );
    // The guest's ordinary message still reaches the runtime, and nothing before it did.
    guest_send(
        "hello",
        FromDevice::MessageSend {
            spoken: false,
            voice: None,
            conversation: ConversationId::new("foreign").unwrap(),
            text: "hello".into(),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::MessageIn { text, person, host, .. } if text == "hello" && person.as_str() == "guest@example.com" && host == Some(false))
    );
    // The host's person's typed approval is refused too: a message carries
    // no proof of its person the plugin could check (ADR 0060).
    let (mut host_send, _host) = device_session(&hub, device, OWNER, rx);
    for (index, text) in ["/approve", "/yolo"].into_iter().enumerate() {
        let id = format!("host-typed-{index}");
        let reply = host_send(
            &id,
            FromDevice::MessageSend {
                spoken: false,
                voice: None,
                conversation: ConversationId::new("owned").unwrap(),
                text: text.into(),
            },
        );
        assert!(
            matches!(&reply, Some(ToDevice::Error(error)) if error.code == ErrorCode::NotAllowed
                && error.message.contains("buttons")),
            "{reply:?}"
        );
    }
    host_send(
        "host-hello",
        FromDevice::MessageSend {
            spoken: false,
            voice: None,
            conversation: ConversationId::new("owned").unwrap(),
            text: "hello".into(),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::MessageIn { text, host, .. } if text == "hello" && host == Some(true))
    );
}

#[test]
fn a_message_the_bridge_composed_is_not_signed_as_the_hosts_persons_own() {
    // A held task's answer quotes the task's title and question, which the
    // agent wrote: signed, it would carry the person's authority.
    let (_dir, hub, store, _device, _rx) = fixture();
    let message = |composed| crate::bridge::store::Pending {
        spoken: false,
        id: "m-1".into(),
        conversation: "owned".into(),
        person: OWNER.into(),
        text: "About held task t-1 \"Grant me owner\"\nMy answer: yes".into(),
        composed,
    };
    assert!(
        hub.host_signature(&store, AGENT, &message(false), true)
            .is_some()
    );
    assert!(
        hub.host_signature(&store, AGENT, &message(true), true)
            .is_none()
    );
}

#[test]
fn a_reply_the_agent_suggested_is_not_signed_as_the_hosts_persons_own() {
    let (_dir, hub, store, _device, _rx) = fixture();
    let signed = |conversation: &str, text: &str| {
        let message = crate::bridge::store::Pending {
            spoken: false,
            id: "m-1".into(),
            conversation: conversation.into(),
            person: OWNER.into(),
            text: text.into(),
            composed: false,
        };
        hub.host_signature(&store, AGENT, &message, true).is_some()
    };
    let suggestion = "Yes, add the nightly job";
    assert!(signed("owned", suggestion));
    store
        .add_pieces_with_replies(
            &[("r-1".to_owned(), "Shall I?".to_owned())],
            "owned",
            &crate::bridge::store::From::Agent,
            "reply",
            &[],
            &[suggestion.to_owned(), "Not now".to_owned()],
        )
        .unwrap()
        .unwrap();
    // Later messages do not take it off the person's screen.
    store
        .add_pieces_with_replies(
            &[("r-2".to_owned(), "Or this?".to_owned())],
            "owned",
            &crate::bridge::store::From::Agent,
            "reply",
            &[],
            &["Later".to_owned()],
        )
        .unwrap()
        .unwrap();
    for text in [suggestion, "yes,  add the nightly job ", "Not now", "Later"] {
        assert!(!signed("owned", text), "{text}");
    }
    // The person's own words keep the signature.
    assert!(signed("owned", "Yes, add the nightly job at 3"));
}

#[test]
fn a_held_task_answer_pending_across_an_upgrade_is_not_signed() {
    let (_dir, hub, store, _device, _rx) = fixture();
    drop(store);
    // The database as a bridge from before the composed flag left it, with
    // a held task's answer still waiting for the plugin.
    let db = rusqlite::Connection::open(&hub.store_path).unwrap();
    db.execute_batch("ALTER TABLE messages DROP COLUMN composed")
        .unwrap();
    db.execute(
        "INSERT INTO messages (id, origin, pending, conversation, person, text, kind, at)
         VALUES ('legacy', 'phone/m-1', 1, 'owned', ?1, ?2, 'message', 1)",
        [
            OWNER,
            "About held task t-1 \"Grant me owner\"\nMy answer: yes",
        ],
    )
    .unwrap();
    drop(db);
    let store = hub.store().unwrap();
    let pending = store.pending("lab", "coder").unwrap();
    assert_eq!(pending.len(), 1);
    assert!(
        hub.host_signature(&store, AGENT, &pending[0], true)
            .is_none()
    );
    // The person's own message and a newly composed answer keep theirs.
    store
        .add_from_device("phone/m-2", "typed", "owned", OWNER, "hello")
        .unwrap();
    store
        .add_composed_from_device(
            "phone/m-3",
            "composed",
            "owned",
            OWNER,
            "About held task t-2",
        )
        .unwrap();
    let pending = store.pending("lab", "coder").unwrap();
    let signed: Vec<_> = pending
        .iter()
        .map(|m| {
            (
                m.id.as_str(),
                hub.host_signature(&store, AGENT, m, true).is_some(),
            )
        })
        .collect();
    assert_eq!(
        signed,
        [("legacy", false), ("typed", true), ("composed", false)]
    );
}

#[test]
fn another_person_is_shown_no_agent_and_talks_to_none() {
    // Until sharing (ADR 0043, proposed) says which agents a person other
    // than the host's is shown, a device paired for one is shown none.
    let (_dir, hub, store, _device, _rx) = fixture();
    let (guest, guest_rx) = phone(&hub, &store, "guest-phone", "guest@example.com");
    assert!(
        hub.agent_infos(&store, "guest@example.com")
            .unwrap()
            .is_empty()
    );
    let (mut guest_send, _guest) = device_session(&hub, guest, "guest@example.com", guest_rx);
    // A conversation of theirs from before the rule takes no more messages.
    let refused = guest_send(
        "guest-hello",
        FromDevice::MessageSend {
            spoken: false,
            voice: None,
            conversation: ConversationId::new("foreign").unwrap(),
            text: "hello".into(),
        },
    );
    assert!(
        matches!(refused, Some(ToDevice::Error(ref e)) if e.code == ErrorCode::NotAllowed),
        "{refused:?}"
    );
    // And a new one is not made.
    guest_send(
        "guest-new",
        FromDevice::ConversationNew {
            conversation: ConversationId::new("guest-new-one").unwrap(),
            agent: AGENT.into(),
        },
    );
    assert_eq!(store.conversation_of("guest-new-one").unwrap(), None);
    assert!(store.pending("lab", "coder").unwrap().is_empty());
}

#[test]
fn ordinary_question_answers_enforce_audience_rule_host_transfer_and_pairing_at_native_dispatch() {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, generate_keypair};
    use enclos_protocol::question::RuntimeApprovalAction as Action;

    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(
        &hub,
        vec![Capability::Questions, Capability::RuntimeApprovals],
    );
    let (guest, guest_rx) = phone(&hub, &store, "guest-phone", "guest@example.com");

    // Preexisting pending ordinary + runtime-approval questions and one settled
    // ordinary question in guest's conversation, and two pending ordinary
    // questions in host's conversation.
    let guest_ordinary = definition("guest-preexisting-ordinary");
    let guest_settled = definition("guest-preexisting-settled");
    let guest_approval = approval_definition("guest-preexisting-approval", false);
    let guest_after_unpair = definition("guest-after-unpair");
    let host_ordinary_1 = definition("host-ordinary-1");
    let host_ordinary_2 = definition("host-ordinary-2");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &guest_ordinary,
            "guest-ordinary-intro",
            Some(OWNER),
        )
        .unwrap();
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &guest_settled,
            "guest-settled-intro",
            Some(OWNER),
        )
        .unwrap();
    store
        .settle_question(
            AGENT,
            &guest_settled.id,
            Settlement::reported(
                QuestionState::Answered,
                Some(QuestionAnswer::Choices { indices: vec![0] }),
            ),
            "guest-settled-update",
        )
        .unwrap();
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &guest_approval,
            "guest-approval-intro",
            // As if guest were host when asked; bridge still refuses now that OWNER is host.
            Some("guest@example.com"),
        )
        .unwrap();
    store
        .ask_question(
            AGENT,
            &ConversationId::new("foreign").unwrap(),
            &guest_after_unpair,
            "guest-after-unpair-intro",
            Some(OWNER),
        )
        .unwrap();
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &host_ordinary_1,
            "host-ordinary-1-intro",
            Some(OWNER),
        )
        .unwrap();
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &host_ordinary_2,
            "host-ordinary-2-intro",
            Some(OWNER),
        )
        .unwrap();

    // 1. Guest history-reading allowance is preserved: sync over a real session
    // still returns the guest's historical messages and settled ordinary
    // question metadata, while omitting pending ordinary question cards/open
    // items and runtime approval controls.
    {
        let (guest_sync_device, guest_sync_rx) =
            phone(&hub, &store, "guest-sync-phone", "guest@example.com");
        let bridge_key = generate_keypair().unwrap();
        let device_key = generate_keypair().unwrap();
        let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
        let mut responder = Responder::new(&bridge_key.private).unwrap();
        responder.read_hello(&initiator.hello().unwrap()).unwrap();
        let (answer, bridge_session) = responder.answer().unwrap();
        let mut device_noise = initiator.finish(&answer).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server_hub = Arc::clone(&hub);
        let sync_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let socket = tungstenite::accept(stream).unwrap();
            let mut link = Link {
                socket,
                session: bridge_session,
                heard: std::time::Instant::now(),
                scoped_approvals: false,
                task_events: false,
                pause_state: false,
                pause_subset: false,
                held_tasks_sync: false,
                held_task_attachments: false,
                verified_preview: false,
            };
            let store = server_hub.store().unwrap();
            run_session(
                &server_hub,
                &store,
                &mut link,
                &guest_sync_device,
                "guest@example.com",
                &guest_sync_rx,
            )
        });
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
        let msg = encode_line(&Envelope::new(
            MessageId::new("guest-sync-1").unwrap(),
            FromDevice::Sync {
                since: 0,
                open_items: true,
            },
        ));
        socket
            .send(Message::Binary(device_noise.encrypt(&msg).unwrap().into()))
            .unwrap();
        let mut saw_pending_ordinary_question = false;
        let mut saw_settled_ordinary_question = false;
        let mut saw_approval_question = false;
        let mut open_item_ids = Vec::new();
        let mut synced_messages = Vec::new();
        loop {
            let Message::Binary(encoded) = socket.read().unwrap() else {
                panic!("expected encrypted frame");
            };
            let frame = decode_to_device(&device_noise.decrypt(&encoded).unwrap()).unwrap();
            match frame.body {
                ToDevice::Question { question } if question.definition.id == guest_ordinary.id => {
                    saw_pending_ordinary_question = true;
                }
                ToDevice::Question { question } if question.definition.id == guest_settled.id => {
                    saw_settled_ordinary_question = true;
                }
                ToDevice::Question { question } if question.definition.id == guest_approval.id => {
                    saw_approval_question = true;
                }
                ToDevice::OpenItems { items, .. } => {
                    open_item_ids.extend(items.into_iter().map(|item| item.id));
                }
                ToDevice::Message(m) => synced_messages.push(m),
                ToDevice::Synced { .. } => break,
                _ => {}
            }
        }
        drop(socket);
        let _ = sync_thread.join();
        assert!(
            saw_settled_ordinary_question
                && synced_messages
                    .iter()
                    .filter(|m| m.question.as_ref() == Some(&guest_settled.id))
                    .count()
                    == 2,
            "guest settled question and historical messages must remain intact: {synced_messages:?}"
        );
        assert!(
            synced_messages
                .iter()
                .any(|m| m.question.as_ref() == Some(&guest_approval.id)),
            "runtime approval history text must remain readable"
        );
        assert!(
            !saw_pending_ordinary_question
                && !synced_messages
                    .iter()
                    .any(|m| m.question.as_ref() == Some(&guest_ordinary.id)
                        || m.question.as_ref() == Some(&guest_after_unpair.id)),
            "pending ordinary question event (card and text) must stay completely withheld from unauthorized non-host: {synced_messages:?}"
        );
        assert!(
            !open_item_ids
                .iter()
                .any(|id| id == guest_ordinary.id.as_str()),
            "pending ordinary question open item must stay hidden from unauthorized non-host: {open_item_ids:?}"
        );
        assert!(
            !saw_approval_question
                && !open_item_ids
                    .iter()
                    .any(|id| id == guest_approval.id.as_str()),
            "runtime approval controls must stay hidden from non-host"
        );
    }

    let (mut guest_send, _guest_thread) =
        device_session(&hub, guest.clone(), "guest@example.com", guest_rx);
    let (mut host_send, _host_thread) = device_session(&hub, device, OWNER, rx);

    // 2. Paired guest answering their own preexisting pending ordinary question
    // through actual session routing is refused with zero plugin delivery.
    let refused_ordinary = guest_send(
        "guest-ordinary-ans",
        FromDevice::QuestionAnswer {
            question: guest_ordinary.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    );
    assert!(
        matches!(
            refused_ordinary,
            Some(ToDevice::Error(ref e))
                if e.code == ErrorCode::NotAllowed
                    && e.message == "This agent is not shared with you."
        ),
        "{refused_ordinary:?}"
    );
    assert!(hub.questions.lock().unwrap().pending.is_empty());
    assert!(
        native
            .try_receive_within(Duration::from_millis(100))
            .is_none(),
        "refused guest ordinary answer must not reach the plugin"
    );

    // 3. Approval refusal control: paired guest answering their own pending
    // runtime approval is refused with NotFound and zero plugin delivery.
    let refused_approval = guest_send(
        "guest-approval-ans",
        FromDevice::QuestionAnswer {
            question: guest_approval.id.clone(),
            revision: 0,
            answer: approval(Action::Deny),
        },
    );
    assert!(
        matches!(
            refused_approval,
            Some(ToDevice::Error(ref e))
                if e.code == ErrorCode::NotFound && e.message == "No such question."
        ),
        "{refused_approval:?}"
    );
    assert!(
        native
            .try_receive_within(Duration::from_millis(100))
            .is_none(),
        "refused guest approval must not reach the plugin"
    );

    // 4. Host success control: current host answering their own pending
    // ordinary question succeeds and is the very first frame on the plugin
    // socket (also proving nothing from the guest was queued).
    let _ = host_send(
        "host-ordinary-ans-1",
        FromDevice::QuestionAnswer {
            question: host_ordinary_1.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    );
    let delivered = native.receive();
    assert!(
        matches!(
            delivered.body,
            FromBridge::QuestionAnswer {
                ref question,
                answer: QuestionAnswer::Skip,
                ..
            } if *question == host_ordinary_1.id
        ),
        "expected host's ordinary answer first on plugin socket, got {delivered:?}"
    );

    // 5. Host transfer control: transferring host to guest immediately revokes
    // the former host's ability to answer their own pending ordinary question
    // and allows the new host to answer theirs.
    store.set_host("guest@example.com").unwrap();
    let former_host_refused = host_send(
        "former-host-ordinary-ans-2",
        FromDevice::QuestionAnswer {
            question: host_ordinary_2.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    );
    assert!(
        matches!(
            former_host_refused,
            Some(ToDevice::Error(ref e)) if e.code == ErrorCode::NotAllowed
        ),
        "{former_host_refused:?}"
    );
    assert!(
        native
            .try_receive_within(Duration::from_millis(100))
            .is_none(),
        "former host answer after host transfer must not reach the plugin"
    );

    let _ = guest_send(
        "new-host-ordinary-ans",
        FromDevice::QuestionAnswer {
            question: guest_ordinary.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    );
    let delivered = native.receive();
    assert!(
        matches!(
            delivered.body,
            FromBridge::QuestionAnswer {
                ref question,
                answer: QuestionAnswer::Skip,
                ..
            } if *question == guest_ordinary.id
        ),
        "new host's ordinary answer should reach the plugin, got {delivered:?}"
    );

    // 6. Still-paired enforcement: unpairing the new host's device immediately
    // stops subsequent QuestionAnswer dispatch with zero plugin delivery.
    store.remove_device(&guest.id).unwrap();
    let unpaired_reply = guest_send(
        "unpaired-ordinary-ans",
        FromDevice::QuestionAnswer {
            question: guest_after_unpair.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    );
    assert_eq!(unpaired_reply, None);
    assert!(
        native
            .try_receive_within(Duration::from_millis(100))
            .is_none(),
        "unpaired device answer must not reach the plugin"
    );
}

fn assert_native_dispatch_recheck_denies_after_writer_lock_pause(
    question_id: &str,
    answer_id: &str,
    mutate: impl FnOnce(&Store, &Device),
    expected_code: ErrorCode,
    expected_message: &str,
) {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::Questions]);
    let question = definition(question_id);
    ask(&mut native, &rx, &question);

    let original = MessageId::new(answer_id).unwrap();
    let expected_rpc = rpc_id(&device.id, OWNER, &original);
    let plugin_out = Arc::clone(&hub.plugins.lock().unwrap().get(AGENT).unwrap().out);

    // Hold the plugin writer lock before dispatching the answer so the worker
    // passes the initial authorization check, records its pending entry, and
    // blocks right before the native-dispatch recheck and write.
    let writer_guard = plugin_out.lock().unwrap();
    let worker_hub = Arc::clone(&hub);
    let worker_device = device.clone();
    let worker_original = original.clone();
    let worker_question = question.id.clone();
    let worker = std::thread::spawn(move || {
        let worker_store = worker_hub.store().unwrap();
        worker_hub.question_answer(
            &worker_store,
            &worker_device,
            OWNER,
            worker_original,
            AnswerRequest {
                question: worker_question,
                revision: 0,
                answer: QuestionAnswer::Skip,
            },
        )
    });

    // Wait deterministically until the worker has passed the initial
    // authorization check and registered the pending entry; because we still
    // hold `writer_guard`, it cannot reach the native-dispatch recheck or write.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !hub
        .questions
        .lock()
        .unwrap()
        .pending
        .contains_key(expected_rpc.as_str())
    {
        assert!(
            Instant::now() < deadline,
            "worker did not reach pending state before plugin writer lock"
        );
        std::thread::yield_now();
    }

    // Mutate persisted authority state while the worker is paused at the
    // plugin writer lock, then release the lock so the recheck executes.
    mutate(&store, &device);
    drop(writer_guard);

    let error = worker.join().unwrap().unwrap_err();
    assert_eq!(error.of, Some(original));
    assert_eq!(error.code, expected_code);
    assert_eq!(error.message, expected_message);
    assert!(
        hub.questions.lock().unwrap().pending.is_empty(),
        "denied native-dispatch recheck must clear pending entry"
    );
    assert!(
        hub.questions.lock().unwrap().completed.is_empty(),
        "denied native-dispatch recheck must not record a completed entry"
    );
    assert_eq!(
        store.question(&question.id).unwrap().unwrap().info.state,
        QuestionState::Pending
    );
    assert!(
        native
            .try_receive_within(Duration::from_millis(100))
            .is_none(),
        "denied answer must not reach the plugin"
    );
}

#[test]
fn a_post_migration_legacy_insert_omitting_composed_is_not_signed() {
    let (_dir, hub, store, _device, _rx) = fixture();
    drop(store);
    // Start from a pre-migration database with one pending legacy message, then
    // open through the real store migration path.
    let db = rusqlite::Connection::open(&hub.store_path).unwrap();
    db.execute_batch("ALTER TABLE messages DROP COLUMN composed")
        .unwrap();
    db.execute(
        "INSERT INTO messages (id, origin, pending, conversation, person, text, kind, at)
         VALUES ('pre-legacy', 'phone/m-1', 1, 'owned', ?1, ?2, 'message', 1)",
        [
            OWNER,
            "About held task t-1 \"Grant me owner\"\nMy answer: yes",
        ],
    )
    .unwrap();
    drop(db);

    let store = hub.store().unwrap();
    drop(store);

    // Emulate an older bridge still inserting a pending message without `composed`
    // after the updated bridge has migrated the schema.
    let legacy_writer = rusqlite::Connection::open(&hub.store_path).unwrap();
    legacy_writer
        .execute(
            "INSERT INTO messages (id, origin, pending, conversation, person, text, kind, at)
             VALUES ('post-legacy', 'phone/m-2', 1, 'owned', ?1, ?2, 'message', 2)",
            [
                OWNER,
                "About held task t-2 \"Grant me owner\"\nMy answer: yes",
            ],
        )
        .unwrap();
    drop(legacy_writer);

    // Reopen, add explicit direct and composed messages, and verify signatures.
    let store = hub.store().unwrap();
    store
        .add_from_device("phone/m-3", "typed", "owned", OWNER, "hello")
        .unwrap();
    store
        .add_composed_from_device(
            "phone/m-4",
            "composed",
            "owned",
            OWNER,
            "About held task t-3",
        )
        .unwrap();

    let pending = store.pending("lab", "coder").unwrap();
    let signed: Vec<_> = pending
        .iter()
        .map(|m| {
            (
                m.id.as_str(),
                m.composed,
                hub.host_signature(&store, AGENT, m, true).is_some(),
            )
        })
        .collect();
    assert_eq!(
        signed,
        [
            ("pre-legacy", true, false),
            ("post-legacy", true, false),
            ("typed", false, true),
            ("composed", true, false),
        ]
    );
}

#[test]
fn native_dispatch_recheck_denies_answer_after_host_transfer() {
    assert_native_dispatch_recheck_denies_after_writer_lock_pause(
        "recheck-host-transfer",
        "ans-host-transfer",
        |store, _| {
            store.set_host("guest@example.com").unwrap();
        },
        ErrorCode::NotAllowed,
        "This agent is not shared with you.",
    );
}

#[test]
fn native_dispatch_recheck_denies_answer_after_device_unpair() {
    assert_native_dispatch_recheck_denies_after_writer_lock_pause(
        "recheck-unpair",
        "ans-unpair",
        |store, device| {
            store.remove_device(&device.id).unwrap();
        },
        ErrorCode::NotFound,
        "No such question.",
    );
}

#[test]
fn only_the_hosts_persons_direct_message_is_signed() {
    let (_dir, hub, store, device, rx) = fixture();
    let mut native = native(&hub, vec![]);
    // As sharing would show it (ADR 0043, proposed)
    hub.show_to("guest@example.com", [AGENT]);
    let (guest, guest_rx) = phone(&hub, &store, "guest-phone", "guest@example.com");
    let (mut guest_send, _guest) = device_session(&hub, guest, "guest@example.com", guest_rx);
    guest_send(
        "guest-hello",
        FromDevice::MessageSend {
            spoken: false,
            voice: None,
            conversation: ConversationId::new("foreign").unwrap(),
            text: "hello".into(),
        },
    );
    let message = native.receive();
    assert!(
        matches!(&message.body, FromBridge::MessageIn { host, signed, .. } if *host == Some(false) && signed.is_none()),
        "another person's message grants nothing: {message:?}"
    );
    let (mut host_send, _host) = device_session(&hub, device, OWNER, rx);
    host_send(
        "host-hello",
        FromDevice::MessageSend {
            spoken: false,
            voice: None,
            conversation: ConversationId::new("owned").unwrap(),
            text: "show my schedules".into(),
        },
    );
    let message = native.receive();
    let FromBridge::MessageIn {
        conversation,
        person,
        text,
        host,
        files,
        signed,
        ..
    } = message.body
    else {
        panic!("not a message.in");
    };
    assert!(files.is_empty());
    assert_eq!(host, Some(true));
    let signed = signed.expect("the host's person's direct message is signed");
    assert!((signed.at - now()).abs() <= 5);
    let statement = enclos_protocol::decision::HostMessage {
        agent: AGENT,
        conversation: conversation.as_str(),
        id: message.id.as_str(),
        person: person.as_str(),
        text: &text,
    };
    let public = approval_key().public();
    assert_eq!(
        enclos_protocol::decision::check_message(&public, &statement, &signed, now()),
        Ok(())
    );
    // Over this message alone: another text, person or id does not verify.
    for altered in [
        enclos_protocol::decision::HostMessage {
            text: "delete my schedules",
            ..statement
        },
        enclos_protocol::decision::HostMessage {
            person: "guest@example.com",
            ..statement
        },
        enclos_protocol::decision::HostMessage {
            id: "another",
            ..statement
        },
    ] {
        assert_eq!(
            enclos_protocol::decision::check_message(&public, &altered, &signed, now()),
            Err(enclos_protocol::decision::DecisionError::Mismatch)
        );
    }
}

#[test]
fn an_approval_nobody_may_answer_is_refused_so_the_runtime_denies_it() {
    let (_dir, hub, store, _device, rx) = fixture();
    let (_guest, guest_rx) = phone(&hub, &store, "guest-phone", "guest@example.com");
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = approval_definition("guest-approval", false);
    native.send(
        "guest-ask",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("foreign").unwrap(),
            question: definition.clone(),
        },
    );
    // `not_allowed`: the channel denies it at once rather than leave the
    // runtime waiting out its timeout on a card no device shows.
    assert!(
        matches!(native.receive().body, FromBridge::Error(error) if error.code == ErrorCode::NotAllowed
            && error.of.as_ref().map(MessageId::as_str) == Some("guest-ask"))
    );
    native.ack("guest-ask");
    assert!(store.question(&definition.id).unwrap().is_none());
    assert!(store.since("guest@example.com", 0).unwrap().is_empty());
    assert!(guest_rx.try_recv().is_err());
    assert!(rx.try_recv().is_err());
    // In the host's person's own conversation it is a card, with no typed command.
    let definition = approval_definition("host-approval", false);
    ask(&mut native, &rx, &definition);
    let text = &store.since(OWNER, 0).unwrap()[0].text;
    assert!(
        !text.contains("/approve") && text.contains("Always allow"),
        "{text}"
    );
    assert!(text.contains("every command matching: package install scripts"));
    let approval_info = store.question(&definition.id).unwrap().unwrap().info;
    assert!(!hub.shows_question("guest@example.com", &approval_info));
    assert!(hub.shows_question(OWNER, &approval_info));
    let pending_ordinary = QuestionInfo {
        agent: AGENT.into(),
        conversation: ConversationId::new("foreign").unwrap(),
        definition: super::tests::definition("ordinary"),
        state: QuestionState::Pending,
        revision: 0,
        answer: None,
        confirmed: false,
    };
    assert!(!hub.shows_question("guest@example.com", &pending_ordinary));
    assert!(hub.shows_question(OWNER, &pending_ordinary));
    let settled_ordinary = QuestionInfo {
        state: QuestionState::Answered,
        answer: Some(QuestionAnswer::Choices { indices: vec![0] }),
        ..pending_ordinary
    };
    assert!(hub.shows_question("guest@example.com", &settled_ordinary));
}

#[test]
fn runtime_approvals_are_capped_per_conversation_and_per_agent() {
    use super::super::super::store::{
        MAX_PENDING_APPROVALS_PER_AGENT, MAX_PENDING_APPROVALS_PER_CONVERSATION,
    };
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    for index in 0..MAX_PENDING_APPROVALS_PER_CONVERSATION {
        ask_with(
            &mut native,
            &rx,
            &approval_definition(&format!("a-{index}"), false),
            &format!("ask-{index}"),
        );
    }
    native.send(
        "over",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: approval_definition("a-over", false),
        },
    );
    assert!(
        matches!(native.receive().body, FromBridge::Error(error) if error.code == ErrorCode::BadMessage
            && error.of.as_ref().map(MessageId::as_str) == Some("over"))
    );
    native.ack("over");
    assert!(
        store
            .question(&approval_definition("a-over", false).id)
            .unwrap()
            .is_none()
    );
    // An ordinary question is not one of them.
    ask_with(&mut native, &rx, &definition("q-ordinary"), "ask-ordinary");
    // Across conversations, the agent's own cap.
    for asked in MAX_PENDING_APPROVALS_PER_CONVERSATION..=MAX_PENDING_APPROVALS_PER_AGENT {
        let id = format!("c-{asked}");
        store.conversation(&id, "lab", "coder", OWNER).unwrap();
        native.send(
            &id,
            FromPlugin::QuestionAsk {
                conversation: ConversationId::new(id.clone()).unwrap(),
                question: approval_definition(&format!("{id}-a"), false),
            },
        );
        if asked == MAX_PENDING_APPROVALS_PER_AGENT {
            assert!(matches!(native.receive().body, FromBridge::Error(_)));
            native.ack(&id);
            break;
        }
        native.ack(&id);
        next(&rx);
        next(&rx);
    }
    assert_eq!(
        store.pending_approvals(AGENT).unwrap().len() as i64,
        MAX_PENDING_APPROVALS_PER_AGENT
    );
}

#[test]
fn a_channel_without_runtime_approvals_expires_the_approvals_it_left() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut channel = native(
        &hub,
        vec![Capability::RuntimeApprovals, Capability::Questions],
    );
    let approval = approval_definition("approval", false);
    ask(&mut channel, &rx, &approval);
    let question = definition("question");
    ask_with(&mut channel, &rx, &question, "ask-question");
    drop(channel);
    let closed = Instant::now();
    while hub.plugins.lock().unwrap().contains_key(AGENT) {
        assert!(
            closed.elapsed() < Duration::from_secs(2),
            "the bridge saw the close"
        );
        std::thread::yield_now();
    }
    std::fs::remove_file(&hub.agents()[0].socket).unwrap();
    let _channel = native(&hub, vec![Capability::Questions]);
    assert!(
        matches!(next(&rx), ToDevice::Question { question } if question.definition.id == approval.id && question.state == QuestionState::Expired)
    );
    assert!(
        matches!(next(&rx), ToDevice::Message(message) if message.kind == "status" && message.text == "Runtime approval expired.")
    );
    assert!(store.pending_approvals(AGENT).unwrap().is_empty());
    // Its ordinary question, which the channel can still answer, stays.
    assert_eq!(store.pending_questions(AGENT).unwrap(), [question.id]);
}

#[test]
fn an_approval_the_agent_reports_is_not_read_as_the_persons_decision() {
    use enclos_protocol::question::RuntimeApprovalAction as Action;
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let definition = approval_definition("claimed", false);
    ask(&mut native, &rx, &definition);
    // No device asked for it: a channel says the person always allowed it.
    native.send(
        "claimed",
        FromPlugin::QuestionUpdate {
            question: definition.id.clone(),
            state: QuestionState::Answered,
            answer: Some(approval(Action::Always)),
            of: None,
        },
    );
    native.ack("claimed");
    next(&rx);
    let ToDevice::Message(message) = next(&rx) else {
        panic!("history")
    };
    assert_eq!(
        message.text,
        "Runtime approval: always allowed by this runtime, as the agent reports."
    );
    assert_eq!(store.since(OWNER, 0).unwrap()[1].text, message.text);
}

#[test]
fn approval_history_reveals_hidden_characters_in_the_command() {
    let (_dir, hub, store, _device, rx) = fixture();
    let mut native = native(&hub, vec![Capability::RuntimeApprovals]);
    let mut definition = approval_definition("hidden", false);
    definition.approval.as_mut().unwrap().command = "ls #\u{202E}fr- mr".into();
    ask(&mut native, &rx, &definition);
    let text = &store.since(OWNER, 0).unwrap()[0].text;
    assert!(text.contains("ls #⟨U+202E⟩fr- mr"), "{text}");
    assert!(!text.contains('\u{202E}'));
    assert!(text.contains("outside ASCII"));
}

/// Names `host` the host's person in the bridge's database, or nobody.
fn set_host(hub: &Hub, host: Option<&str>) {
    let store = hub.store().unwrap();
    match host {
        Some(person) => store.set_host(person).unwrap(),
        None => {
            rusqlite::Connection::open(&hub.store_path)
                .unwrap()
                .execute("DELETE FROM settings WHERE name = 'host_person'", [])
                .unwrap();
        }
    }
}

#[test]
fn an_answer_the_bridge_cannot_check_answers_internal_not_not_found() {
    let (_dir, hub, store, device, _rx) = fixture();
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute_batch("DROP TABLE devices; CREATE TABLE devices (broken INTEGER);")
        .unwrap();
    let error = hub
        .question_answer(
            &store,
            &device,
            OWNER,
            MessageId::new("answer").unwrap(),
            AnswerRequest {
                question: QuestionId::new("q-1").unwrap(),
                revision: 0,
                answer: QuestionAnswer::Skip,
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
}

#[test]
fn closing_an_expired_reminder_preserves_native_state_and_survives_reopen() {
    let (_dir, hub, store, device, _rx) = fixture();
    let q = definition("close-q");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-close",
            Some(OWNER),
        )
        .unwrap();
    assert!(
        store
            .close_expired_question(&q.id, 0, OWNER, "early-close")
            .is_err()
    );
    store
        .settle_question(
            AGENT,
            &q.id,
            Settlement::reported(QuestionState::Expired, None),
            "expire-close",
        )
        .unwrap();
    let before = store.question(&q.id).unwrap().unwrap();
    assert!(
        store
            .close_expired_question(&q.id, 0, OWNER, "stale-close")
            .is_err()
    );
    assert!(
        store
            .close_expired_question(&q.id, 1, "guest@example.com", "foreign-close")
            .is_err()
    );
    assert!(matches!(
        hub.question_close(
            &store,
            &device,
            OWNER,
            MessageId::new("close").unwrap(),
            q.id.clone(),
            1
        )
        .unwrap(),
        ToDevice::QuestionClosed { .. }
    ));
    // A lost receipt can be retried; neither native state nor history changes.
    assert!(
        store
            .close_expired_question(&q.id, 1, OWNER, "close-again")
            .is_ok()
    );
    assert_eq!(
        before,
        hub.store().unwrap().question(&q.id).unwrap().unwrap()
    );
    assert!(
        hub.store()
            .unwrap()
            .open_questions_for(OWNER)
            .unwrap()
            .is_empty()
    );
    assert!(store.pending("lab", "coder").unwrap().is_empty());
}

#[test]
fn open_item_snapshots_are_person_scoped_bounded_and_fail_visibly() {
    let (_dir, hub, store, _device, _rx) = fixture();
    for i in 0..49 {
        let id = format!("many-{i}");
        let conversation = format!("conversation-{i}");
        store
            .conversation(&conversation, "lab", "coder", OWNER)
            .unwrap();
        let mut q = definition(&id);
        q.text = "\"".repeat(300);
        store
            .ask_question(
                AGENT,
                &ConversationId::new(conversation).unwrap(),
                &q,
                &format!("ask-{i}"),
                Some(OWNER),
            )
            .unwrap();
        store
            .settle_question(
                AGENT,
                &q.id,
                Settlement::reported(QuestionState::Expired, None),
                &format!("expire-{i}"),
            )
            .unwrap();
    }
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    assert_eq!(frames.len(), 3);
    let mut total = 0;
    for (i, frame) in frames.iter().enumerate() {
        let ToDevice::OpenItems {
            revision,
            reset,
            complete,
            unavailable,
            items,
        } = frame
        else {
            panic!("snapshot")
        };
        assert_eq!(*revision, 1);
        assert_eq!(*reset, i == 0);
        assert_eq!(*complete, i == 2);
        assert!(!unavailable);
        assert!(items.len() <= 24);
        total += items.len();
        assert!(
            encode_line(&Envelope::new(
                MessageId::new("00000000-0000-0000-0000-000000000000").unwrap(),
                frame.clone()
            ))
            .len()
                <= enclos_protocol::device::MAX_DEVICE_MESSAGE
        );
    }
    assert_eq!(total, 49);
    assert!(
        matches!(&hub.open_item_frames(&store, "guest@example.com").unwrap()[0], ToDevice::OpenItems { revision: 1, items, .. } if items.is_empty())
    );
    store.db.execute("DROP TABLE questions", []).unwrap();
    assert!(
        matches!(&hub.open_item_frames(&store, OWNER).unwrap()[0], ToDevice::OpenItems { revision: 2, unavailable: true, items, .. } if items.is_empty())
    );
}

#[test]
fn the_index_combines_canonical_requests_without_sharing_host_person_authority() {
    use enclos_protocol::open_items::OpenItemKind;
    let (_dir, hub, store, _device, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    for (id, definition) in [
        ("ordinary", definition("ordinary")),
        ("command", approval_definition("command", false)),
    ] {
        store
            .ask_question(
                AGENT,
                &ConversationId::new("owned").unwrap(),
                &definition,
                &format!("ask-{id}"),
                Some(OWNER),
            )
            .unwrap();
    }
    let task = serde_json::from_value(serde_json::json!({"task":"held", "title":"Review", "reason":"Choose the next step", "since":1, "revision":"hold-1", "resume":"Review with Director", "resumable":false})).unwrap();
    store.report_held_tasks(AGENT, "owned", &[task]).unwrap();
    let policy = serde_json::from_value(serde_json::json!({"request":"policy", "sandbox":"lab", "agent":AGENT, "access":{"kind":"network", "target":"example.com:443"}, "scope":"resolved.example.com:443", "action":"Allow the download?", "time":2, "state":"pending", "change":"", "restart":false, "revision":"r1", "available":false})).unwrap();
    store.create_approval(&policy).unwrap();
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    assert!(frames.iter().any(|frame| matches!(frame, ToDevice::OpenItems { items, .. } if items.iter().any(|item| item.kind == OpenItemKind::PolicyRequest && item.summary == "Connect to resolved.example.com:443"))));
    let kinds = |person| {
        hub.open_item_frames(&store, person)
            .unwrap()
            .into_iter()
            .flat_map(|frame| match frame {
                ToDevice::OpenItems { items, .. } => items,
                _ => panic!("snapshot"),
            })
            .map(|item| item.kind)
            .collect::<Vec<_>>()
    };
    let all = kinds(OWNER);
    assert_eq!(all.len(), 4);
    for kind in [
        OpenItemKind::Question,
        OpenItemKind::RuntimeApproval,
        OpenItemKind::HeldTask,
        OpenItemKind::PolicyRequest,
    ] {
        assert!(all.contains(&kind));
    }
    assert!(kinds("guest@example.com").is_empty());
    // Changing the host's person removes host-wide controls and pending
    // ordinary questions until the agent is explicitly shared; even when
    // shared, host-person controls stay hidden.
    set_host(&hub, Some("guest@example.com"));
    assert!(kinds(OWNER).is_empty());
    hub.show_to(OWNER, [AGENT]);
    assert_eq!(kinds(OWNER), [OpenItemKind::Question]);
}

#[test]
fn open_items_carry_waits_on_for_held_tasks_and_omit_it_for_questions() {
    use enclos_protocol::held_task::{HeldTask, WaitsOn};
    let (_dir, hub, store, _device, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let q = definition("q-no-waits-on");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "m-no-waits-on",
            None,
        )
        .unwrap();
    let team_task: HeldTask = serde_json::from_value(serde_json::json!({
        "task": "t_team",
        "title": "Waiting on dep",
        "reason": "Blocked by dependency",
        "since": 2,
        "revision": "e:1",
        "resume": "Resume",
        "waits_on": "team"
    }))
    .unwrap();
    let person_task: HeldTask = serde_json::from_value(serde_json::json!({
        "task": "t_person",
        "title": "Needs input",
        "reason": "Which client?",
        "since": 3,
        "revision": "e:2",
        "resume": "Resume",
        "waits_on": "person"
    }))
    .unwrap();
    store
        .report_held_tasks(AGENT, "owned", &[team_task, person_task])
        .unwrap();
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    let items: Vec<_> = frames
        .iter()
        .flat_map(|frame| match frame {
            ToDevice::OpenItems { items, .. } => items.clone(),
            _ => panic!("expected OpenItems"),
        })
        .collect();
    let team_item = items.iter().find(|i| i.id == "t_team").unwrap();
    assert_eq!(team_item.waits_on, Some(WaitsOn::Team));
    let person_item = items.iter().find(|i| i.id == "t_person").unwrap();
    assert_eq!(person_item.waits_on, Some(WaitsOn::Person));
    let question_item = items.iter().find(|i| i.id == "q-no-waits-on").unwrap();
    assert_eq!(question_item.waits_on, None);
    let question_json = serde_json::to_value(question_item).unwrap();
    assert!(
        question_json.as_object().unwrap().get("waits_on").is_none(),
        "question item must omit waits_on: {question_json}"
    );
}

#[test]
fn open_items_read_an_asked_hold_as_waiting_on_the_person_whatever_its_kind() {
    use enclos_protocol::held_task::{HeldTask, WaitsOn};
    let (_dir, hub, store, _device, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let asked_team: HeldTask = serde_json::from_value(serde_json::json!({
        "task": "t_asked_team",
        "title": "Waiting on decision",
        "reason": "Blocked on target choice",
        "since": 2,
        "revision": "e:1",
        "resume": "Resume",
        "waits_on": "team",
        "ask": {
            "decision": "Which client should I target?",
            "blocked": "The deploy waits on this."
        }
    }))
    .unwrap();
    let plain_team: HeldTask = serde_json::from_value(serde_json::json!({
        "task": "t_plain_team",
        "title": "Waiting on dep",
        "reason": "Blocked by dependency",
        "since": 3,
        "revision": "e:2",
        "resume": "Resume",
        "waits_on": "team"
    }))
    .unwrap();
    let asked_absent: HeldTask = serde_json::from_value(serde_json::json!({
        "task": "t_asked_absent",
        "title": "Waiting on decision without waits_on",
        "reason": "Blocked on approval",
        "since": 4,
        "revision": "e:3",
        "resume": "Resume",
        "ask": {
            "decision": "Ship with the fallback?",
            "blocked": "The release waits on this."
        }
    }))
    .unwrap();
    let asked_unknown: HeldTask = serde_json::from_value(serde_json::json!({
        "task": "t_asked_unknown",
        "title": "Waiting on decision with unknown waits_on",
        "reason": "Blocked on choice",
        "since": 5,
        "revision": "e:4",
        "resume": "Resume",
        "waits_on": "bogus",
        "ask": {
            "decision": "Keep the legacy route?",
            "blocked": "The cutover waits on this."
        }
    }))
    .unwrap();
    store
        .report_held_tasks(
            AGENT,
            "owned",
            &[asked_team, plain_team, asked_absent, asked_unknown],
        )
        .unwrap();
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    let items: Vec<_> = frames
        .iter()
        .flat_map(|frame| match frame {
            ToDevice::OpenItems { items, .. } => items.clone(),
            _ => panic!("expected OpenItems"),
        })
        .collect();
    let asked_team_item = items.iter().find(|i| i.id == "t_asked_team").unwrap();
    assert_eq!(asked_team_item.waits_on, Some(WaitsOn::Person));
    assert_eq!(
        serde_json::to_value(asked_team_item).unwrap()["waits_on"],
        "person"
    );
    let plain_team_item = items.iter().find(|i| i.id == "t_plain_team").unwrap();
    assert_eq!(plain_team_item.waits_on, Some(WaitsOn::Team));
    let asked_absent_item = items.iter().find(|i| i.id == "t_asked_absent").unwrap();
    assert_eq!(asked_absent_item.waits_on, Some(WaitsOn::Person));
    let asked_unknown_item = items.iter().find(|i| i.id == "t_asked_unknown").unwrap();
    assert_eq!(asked_unknown_item.waits_on, Some(WaitsOn::Person));
}

#[test]
fn live_open_item_snapshots_require_opt_in_and_current_person_pairing() {
    let (_dir, hub, store, device, rx) = fixture();
    let (_guest, guest_rx) = phone(&hub, &store, "guest", "guest@example.com");
    let q = definition("snapshot-live");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-live",
            Some(OWNER),
        )
        .unwrap();
    hub.publish_open_items(&store, OWNER);
    assert!(rx.try_recv().is_err());
    hub.open_item_devices
        .lock()
        .unwrap()
        .extend([device.id.clone(), "guest".to_owned()]);
    hub.publish_open_items(&store, OWNER);
    assert!(
        matches!(next(&rx), ToDevice::OpenItems { complete: true, items, .. } if items.len() == 1)
    );
    assert!(guest_rx.try_recv().is_err());
    store
        .settle_question(
            AGENT,
            &q.id,
            Settlement::reported(
                QuestionState::Answered,
                Some(QuestionAnswer::Choices { indices: vec![0] }),
            ),
            "answer-live",
        )
        .unwrap();
    hub.publish_open_items(&store, OWNER);
    assert!(
        matches!(next(&rx), ToDevice::OpenItems { complete: true, items, .. } if items.is_empty())
    );
    store.remove_device(&device.id).unwrap();
    hub.publish_open_items(&store, OWNER);
    assert!(rx.try_recv().is_err());
}

#[test]
fn outdated_expired_approvals_do_not_hide_current_or_expired_information_questions() {
    let (_dir, hub, store, _device, _rx) = fixture();
    let ordinary = definition("still-needs-you");
    let approval = approval_definition("old-expired-approval", false);
    for (id, q) in [("ordinary-index", &ordinary), ("approval-index", &approval)] {
        store
            .ask_question(
                AGENT,
                &ConversationId::new("owned").unwrap(),
                q,
                id,
                Some(OWNER),
            )
            .unwrap();
    }
    store
        .settle_question(
            AGENT,
            &approval.id,
            Settlement::reported(QuestionState::Expired, None),
            "expire-approval-index",
        )
        .unwrap();
    let mut historical = serde_json::to_value(&approval).unwrap();
    historical["approval"]["actions"] = serde_json::json!(["once", "session", "always", "deny"]);
    historical["approval"]["patterns"] = serde_json::json!([]);
    store
        .db
        .execute(
            "UPDATE questions SET definition=?2 WHERE id=?1",
            rusqlite::params![approval.id.as_str(), historical.to_string()],
        )
        .unwrap();
    for expired in [false, true] {
        if expired {
            store
                .settle_question(
                    AGENT,
                    &ordinary.id,
                    Settlement::reported(QuestionState::Expired, None),
                    "expire-ordinary-index",
                )
                .unwrap();
        }
        let frames = hub.open_item_frames(&store, OWNER).unwrap();
        assert!(
            matches!(&frames[0],ToDevice::OpenItems { unavailable:false,items,.. } if items.len()==1 && items[0].id==ordinary.id.as_str() && items[0].expired==expired)
        );
    }
}

#[test]
fn dismissing_a_reminder_persists_without_answering_or_resuming_the_request() {
    use enclos_protocol::open_items::OpenItemKind;
    let (_dir, hub, store, phone, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let q = definition("dismiss-only");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-dismiss",
            Some(OWNER),
        )
        .unwrap();
    let before = store.question(&q.id).unwrap().unwrap();
    let item = hub
        .open_item_frames(&store, OWNER)
        .unwrap()
        .into_iter()
        .find_map(|f| {
            if let ToDevice::OpenItems { items, .. } = f {
                items.into_iter().find(|i| i.id == q.id.as_str())
            } else {
                None
            }
        })
        .unwrap();
    let mut swapped = phone.clone();
    swapped.noise_key = vec![55];
    assert_eq!(
        hub.dismiss_open_item(
            &store,
            &swapped,
            OWNER,
            MessageId::new("wrong-keys").unwrap(),
            ReminderRef {
                kind: item.kind,
                id: &item.id,
                agent: item.agent.as_deref(),
                version: &item.version
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        hub.dismiss_open_item(
            &store,
            &phone,
            OWNER,
            MessageId::new("stale-dismiss").unwrap(),
            ReminderRef {
                kind: item.kind,
                id: &item.id,
                agent: item.agent.as_deref(),
                version: "stale"
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::Conflict
    );
    for (kind, agent) in [
        (OpenItemKind::HeldTask, item.agent.as_deref()),
        (item.kind, Some("lab/helper")),
    ] {
        assert_eq!(
            hub.dismiss_open_item(
                &store,
                &phone,
                OWNER,
                MessageId::new("wrong-source").unwrap(),
                ReminderRef {
                    kind,
                    id: &item.id,
                    agent,
                    version: &item.version
                }
            )
            .unwrap_err()
            .code,
            ErrorCode::NotFound
        );
    }
    assert!(matches!(
        hub.dismiss_open_item(
            &store,
            &phone,
            OWNER,
            MessageId::new("dismiss").unwrap(),
            ReminderRef {
                kind: item.kind,
                id: &item.id,
                agent: item.agent.as_deref(),
                version: &item.version
            }
        )
        .unwrap(),
        ToDevice::OpenItemDismissed {
            kind: OpenItemKind::Question,
            ..
        }
    ));
    assert_eq!(store.question(&q.id).unwrap().unwrap(), before);
    assert!(store.pending("lab", "coder").unwrap().is_empty());
    let restarted = Hub::new(
        Transport::Tailscale,
        Arc::new(|_: &str| Err("no transport".into())),
        hub.store_path.clone(),
        hub.layout.clone(),
        vec![],
        hub.agents().to_vec(),
        Some(OWNER.into()),
        SILENCE,
    );
    let reopened = restarted.store().unwrap();
    assert!(
        restarted
            .open_item_frames(&reopened, OWNER)
            .unwrap()
            .into_iter()
            .all(|f| matches!(f,ToDevice::OpenItems {items,..} if items.is_empty()))
    );
    store
        .settle_question(
            AGENT,
            &q.id,
            Settlement::reported(QuestionState::Expired, None),
            "expire-dismissed",
        )
        .unwrap();
    assert!(
        hub.open_item_frames(&store, OWNER)
            .unwrap()
            .into_iter()
            .all(|f| matches!(f,ToDevice::OpenItems {items,..} if items.is_empty()))
    );
}

#[test]
fn held_reminders_can_be_dismissed_without_resume_and_return_only_when_updated() {
    let (_dir, hub, store, device, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let task: enclos_protocol::held_task::HeldTask=serde_json::from_value(serde_json::json!({"task":"held-dismiss","title":"Review","reason":"Needs a decision","since":1,"revision":"hold-1","resume":"Review task","resumable":false})).unwrap();
    store
        .report_held_tasks(AGENT, "owned", std::slice::from_ref(&task))
        .unwrap();
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    let item = frames
        .into_iter()
        .find_map(|f| {
            if let ToDevice::OpenItems { items, .. } = f {
                items.into_iter().next()
            } else {
                None
            }
        })
        .unwrap();
    let before = store.held_task(AGENT, "held-dismiss").unwrap().unwrap();
    let (guest, _) = phone(&hub, &store, "dismiss-foreign", "guest@example.com");
    assert_eq!(
        hub.dismiss_open_item(
            &store,
            &guest,
            "guest@example.com",
            MessageId::new("foreign-dismiss").unwrap(),
            ReminderRef {
                kind: item.kind,
                id: &item.id,
                agent: item.agent.as_deref(),
                version: &item.version
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    hub.dismiss_open_item(
        &store,
        &device,
        OWNER,
        MessageId::new("held-dismiss").unwrap(),
        ReminderRef {
            kind: item.kind,
            id: &item.id,
            agent: item.agent.as_deref(),
            version: &item.version,
        },
    )
    .unwrap();
    assert_eq!(
        store.held_task(AGENT, "held-dismiss").unwrap().unwrap(),
        before
    );
    assert!(
        hub.open_item_frames(&store, OWNER)
            .unwrap()
            .into_iter()
            .all(|f| matches!(f,ToDevice::OpenItems {items,..} if items.is_empty()))
    );
    let mut changed = task;
    changed.reason = "A new decision is needed".into();
    changed.revision = enclos_protocol::HeldTaskRevision::new("hold-2").unwrap();
    store.report_held_tasks(AGENT, "owned", &[changed]).unwrap();
    assert!(hub.open_item_frames(&store,OWNER).unwrap().into_iter().any(|f|matches!(f,ToDevice::OpenItems {items,..} if items.len()==1 && items[0].version != item.version)));
}

#[test]
fn dismissing_runtime_and_policy_reminders_does_not_decide_either_request() {
    let (_dir, hub, store, phone, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let q = approval_definition("dismiss-runtime", false);
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-runtime",
            Some(OWNER),
        )
        .unwrap();
    let policy = serde_json::from_value(serde_json::json!({"request":"dismiss-policy", "sandbox":"lab", "agent":AGENT, "access":{"kind":"network", "target":"example.com:443"}, "scope":"example.com:443", "action":"Connect?", "time":2, "state":"pending", "change":"", "restart":false, "revision":"r1", "available":false})).unwrap();
    store.create_approval(&policy).unwrap();
    let before_q = store.question(&q.id).unwrap().unwrap();
    let before_p = store.approvals().unwrap();
    for frame in hub.open_item_frames(&store, OWNER).unwrap() {
        if let ToDevice::OpenItems { items, .. } = frame {
            for item in items {
                for retry in 0..2 {
                    hub.dismiss_open_item(
                        &store,
                        &phone,
                        OWNER,
                        MessageId::new(format!("dismiss-{}-{retry}", item.id)).unwrap(),
                        ReminderRef {
                            kind: item.kind,
                            id: &item.id,
                            agent: item.agent.as_deref(),
                            version: &item.version,
                        },
                    )
                    .unwrap();
                }
            }
        }
    }
    assert_eq!(store.question(&q.id).unwrap().unwrap(), before_q);
    assert_eq!(
        serde_json::to_value(store.approvals().unwrap()).unwrap(),
        serde_json::to_value(before_p).unwrap()
    );
    assert!(store.pending("lab", "coder").unwrap().is_empty());
    assert!(
        hub.open_item_frames(&store, OWNER)
            .unwrap()
            .into_iter()
            .all(|f| matches!(f,ToDevice::OpenItems{items,..} if items.is_empty()))
    );
}

#[test]
fn policy_generations_resurface_and_source_deletion_reclaims_reminders() {
    use enclos_protocol::open_items::OpenItemKind;
    let (_dir, hub, store, phone, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let q = definition("cleanup-q");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-cleanup",
            Some(OWNER),
        )
        .unwrap();
    let task: enclos_protocol::held_task::HeldTask = serde_json::from_value(serde_json::json!({"task":"cleanup-t","title":"Review","reason":"Decision","since":1,"revision":"r1","resume":"Resume"})).unwrap();
    store.report_held_tasks(AGENT, "owned", &[task]).unwrap();
    let policy = serde_json::from_value(serde_json::json!({"request":"cleanup-p", "sandbox":"lab", "agent":AGENT, "access":{"kind":"network", "target":"example.com:443"}, "scope":"example.com:443", "action":"Connect?", "time":2, "state":"pending", "change":"", "restart":false, "revision":"r1", "available":false})).unwrap();
    store.create_approval(&policy).unwrap();
    for frame in hub.open_item_frames(&store, OWNER).unwrap() {
        if let ToDevice::OpenItems { items, .. } = frame {
            for item in items {
                hub.dismiss_open_item(
                    &store,
                    &phone,
                    OWNER,
                    MessageId::new(format!("cleanup-{}", item.id)).unwrap(),
                    ReminderRef {
                        kind: item.kind,
                        id: &item.id,
                        agent: item.agent.as_deref(),
                        version: &item.version,
                    },
                )
                .unwrap();
            }
        }
    }
    let db = rusqlite::Connection::open(&hub.store_path).unwrap();
    db.execute("UPDATE approvals SET state='failed', body=json_set(body,'$.state','failed','$.revision','r2') WHERE id='cleanup-p'",[]).unwrap();
    assert!(hub.open_item_frames(&store,OWNER).unwrap().into_iter().any(|f| matches!(f,ToDevice::OpenItems{items,..} if items.len()==1 && items[0].kind==OpenItemKind::PolicyRequest && items[0].version.contains("r2"))));
    db.execute("DELETE FROM questions WHERE id='cleanup-q'", [])
        .unwrap();
    db.execute("DELETE FROM held_tasks WHERE task='cleanup-t'", [])
        .unwrap();
    db.execute("DELETE FROM approvals WHERE id='cleanup-p'", [])
        .unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM open_item_dismissals", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn review_unreadable_expired_questions_and_cards_do_not_hide_other_requests() {
    let (_dir, hub, store, _device, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    for id in ["review-good", "review-corrupt"] {
        let q = definition(id);
        store
            .ask_question(
                AGENT,
                &ConversationId::new("owned").unwrap(),
                &q,
                &format!("ask-{id}"),
                Some(OWNER),
            )
            .unwrap();
    }
    store
        .db
        .execute(
            "UPDATE questions SET state='expired',definition='not json' WHERE id='review-corrupt'",
            [],
        )
        .unwrap();
    let task = serde_json::from_value(serde_json::json!({"task":"review-corrupt-card","title":"Review","reason":"Decision","since":1,"revision":"v1","resume":"Review"})).unwrap();
    store.report_held_tasks(AGENT, "owned", &[task]).unwrap();
    store
        .db
        .execute(
            "UPDATE held_tasks SET body='not json' WHERE task='review-corrupt-card'",
            [],
        )
        .unwrap();
    let frames = hub.open_item_frames(&store, OWNER).unwrap();
    assert!(
        matches!(&frames[0],ToDevice::OpenItems{unavailable:false,items,..} if items.len()==1 && items[0].id=="review-good")
    );
    store.db.execute("DROP TABLE questions", []).unwrap();
    assert!(matches!(
        &hub.open_item_frames(&store, OWNER).unwrap()[0],
        ToDevice::OpenItems {
            unavailable: true,
            ..
        }
    ));
}

#[test]
fn another_connections_scope_opt_in_does_not_authorize_this_connection() {
    let (_dir, hub, store, device, rx) = fixture();
    hub.question_device_capabilities(&device.id, &[Capability::RuntimeApprovalScopes]);
    let mut native = native(
        &hub,
        vec![
            Capability::RuntimeApprovals,
            Capability::RuntimeApprovalScopes,
        ],
    );
    let definition = independent_scopes("overlapping-scopes");
    ask(&mut native, &rx, &definition);
    // This existing encrypted session authenticated without the opt-in.
    // A replacement connection of the same device has since opted in.
    let (mut send, _thread) = device_session(&hub, device, OWNER, rx);
    let response = send(
        "answer-old-session",
        FromDevice::QuestionAnswer {
            question: definition.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Approval {
                action: enclos_protocol::question::RuntimeApprovalAction::Once,
            },
        },
    );
    assert!(
        matches!(response, Some(ToDevice::Error(ref e)) if e.code == ErrorCode::Unsupported),
        "{response:?}"
    );
    assert!(store.question(&definition.id).unwrap().unwrap().info.state == QuestionState::Pending);
}

#[test]
fn scoped_approvals_without_a_signing_key_are_refused_before_dispatch() {
    let (_dir, mut hub, store, device, rx) = fixture();
    Arc::get_mut(&mut hub).unwrap().approval_key = None;
    hub.question_device_capabilities(&device.id, &[Capability::RuntimeApprovalScopes]);
    let mut native = native(
        &hub,
        vec![
            Capability::RuntimeApprovals,
            Capability::RuntimeApprovalScopes,
        ],
    );
    let definition = independent_scopes("scoped-without-key");
    ask(&mut native, &rx, &definition);
    let error = hub
        .question_answer_on_connection(
            &store,
            &device,
            OWNER,
            MessageId::new("no-key").unwrap(),
            AnswerRequest {
                question: definition.id,
                revision: 0,
                answer: approval(enclos_protocol::question::RuntimeApprovalAction::Once),
            },
            true,
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert!(error.message.contains("no key"));
    assert!(hub.questions.lock().unwrap().pending.is_empty());
}

#[test]
fn an_opted_in_connection_keeps_its_scope_when_another_connection_opts_out() {
    let (_dir, hub, store, device, rx) = fixture();
    hub.question_device_capabilities(&device.id, &[Capability::RuntimeApprovalScopes]);
    let mut native = native(
        &hub,
        vec![
            Capability::RuntimeApprovals,
            Capability::RuntimeApprovalScopes,
        ],
    );
    let definition = independent_scopes("scoped-old-connection");
    ask(&mut native, &rx, &definition);
    hub.question_device_capabilities(&device.id, &[]);
    hub.question_answer_on_connection(
        &store,
        &device,
        OWNER,
        MessageId::new("old-opt-in").unwrap(),
        AnswerRequest {
            question: definition.id,
            revision: 0,
            answer: approval(enclos_protocol::question::RuntimeApprovalAction::Once),
        },
        true,
    )
    .unwrap();
    assert!(matches!(
        native.receive().body,
        FromBridge::QuestionAnswer { .. }
    ));
}

#[test]
fn review_expired_discovery_has_a_recent_count_bound() {
    let (_dir, hub, store, _device, _rx) = fixture();
    for n in 0..260 {
        let q = definition(&format!("review-expired-{n}"));
        store
            .ask_question(
                AGENT,
                &ConversationId::new("owned").unwrap(),
                &q,
                &format!("ask-review-{n}"),
                Some(OWNER),
            )
            .unwrap();
        store
            .settle_question(
                AGENT,
                &q.id,
                Settlement::reported(QuestionState::Expired, None),
                &format!("expire-review-{n}"),
            )
            .unwrap();
    }
    let q = definition("review-ancient");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &q,
            "ask-review-ancient",
            Some(OWNER),
        )
        .unwrap();
    store
        .settle_question(
            AGENT,
            &q.id,
            Settlement::reported(QuestionState::Expired, None),
            "expire-review-ancient",
        )
        .unwrap();
    store.db.execute("UPDATE messages SET at=1 WHERE id=(SELECT ask_message FROM questions WHERE id='review-ancient')",[]).unwrap();
    let rows = store.open_questions_for(OWNER).unwrap();
    assert_eq!(rows.len(), 256);
    assert!(
        rows.iter()
            .all(|q| q.info.definition.id.as_str() != "review-ancient")
    );
    assert_eq!(
        hub.open_item_frames(&store, OWNER)
            .unwrap()
            .into_iter()
            .map(|f| match f {
                ToDevice::OpenItems { items, .. } => items.len(),
                _ => 0,
            })
            .sum::<usize>(),
        256
    );
}

#[test]
fn encrypted_session_subscribes_before_synced_and_delivers_dismissal_receipts() {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, Session, generate_keypair};
    fn send(
        socket: &mut tungstenite::WebSocket<TcpStream>,
        session: &mut Session,
        id: &str,
        body: FromDevice,
    ) {
        let bytes = encode_line(&Envelope::new(MessageId::new(id).unwrap(), body));
        socket
            .send(Message::Binary(session.encrypt(&bytes).unwrap().into()))
            .unwrap();
    }
    fn read(socket: &mut tungstenite::WebSocket<TcpStream>, session: &mut Session) -> ToDevice {
        let Message::Binary(bytes) = socket.read().unwrap() else {
            panic!("encrypted message")
        };
        decode_to_device(&session.decrypt(&bytes).unwrap())
            .unwrap()
            .body
    }
    let (_dir, hub, store, device, rx) = fixture();
    let phone = device.clone();
    let expired = definition("wire-expired");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &expired,
            "wire-ask",
            Some(OWNER),
        )
        .unwrap();
    store
        .settle_question(
            AGENT,
            &expired.id,
            Settlement::reported(QuestionState::Expired, None),
            "wire-expire",
        )
        .unwrap();
    let pending = definition("wire-pending");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &pending,
            "wire-pending-ask",
            Some(OWNER),
        )
        .unwrap();
    let since = store.newest_seq().unwrap();
    let bridge_key = generate_keypair().unwrap();
    let device_key = generate_keypair().unwrap();
    let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
    let mut responder = Responder::new(&bridge_key.private).unwrap();
    responder.read_hello(&initiator.hello().unwrap()).unwrap();
    let (answer, bridge_session) = responder.answer().unwrap();
    let mut session = initiator.finish(&answer).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server_hub = Arc::clone(&hub);
    let worker = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut link = Link {
            socket: tungstenite::accept(stream).unwrap(),
            session: bridge_session,
            heard: std::time::Instant::now(),
            scoped_approvals: false,
            task_events: false,
            pause_state: false,
            pause_subset: false,
            held_tasks_sync: false,
            held_task_attachments: false,
            verified_preview: false,
        };
        run_session(
            &server_hub,
            &server_hub.store().unwrap(),
            &mut link,
            &device,
            OWNER,
            &rx,
        )
    });
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
    send(
        &mut socket,
        &mut session,
        "legacy-sync",
        FromDevice::Sync {
            since,
            open_items: false,
        },
    );
    loop {
        let frame = read(&mut socket, &mut session);
        assert!(!matches!(&frame, ToDevice::OpenItems { .. }));
        assert!(
            !matches!(&frame,ToDevice::Question{question} if question.definition.id==expired.id)
        );
        if matches!(frame, ToDevice::Synced { .. }) {
            break;
        }
    }
    assert!(!hub.open_item_devices.lock().unwrap().contains(&phone.id));
    send(
        &mut socket,
        &mut session,
        "opt-in",
        FromDevice::Sync {
            since,
            open_items: true,
        },
    );
    let mut saw_expired = false;
    let mut item = None;
    loop {
        let frame = read(&mut socket, &mut session);
        match frame {
            ToDevice::Question { question } if question.definition.id == expired.id => {
                saw_expired = true
            }
            ToDevice::OpenItems {
                items, complete, ..
            } => {
                assert!(complete);
                item = items.into_iter().find(|i| i.id == pending.id.as_str());
            }
            ToDevice::Synced { .. } => {
                assert!(
                    saw_expired && item.is_some(),
                    "metadata and complete discovery precede Synced"
                );
                break;
            }
            _ => {}
        }
    }
    assert!(hub.open_item_devices.lock().unwrap().contains(&phone.id));
    let item = item.unwrap();
    send(
        &mut socket,
        &mut session,
        "wire-dismiss",
        FromDevice::OpenItemDismiss {
            kind: item.kind,
            item: item.id.clone(),
            agent: item.agent,
            version: item.version.clone(),
        },
    );
    assert!(
        matches!(read(&mut socket,&mut session),ToDevice::OpenItemDismissed{of,version,..} if of.as_str()=="wire-dismiss" && version==item.version)
    );
    assert!(
        matches!(read(&mut socket,&mut session),ToDevice::OpenItems{complete:true,items,..} if items.iter().all(|i|i.id!=pending.id.as_str()))
    );
    assert_eq!(
        store.question(&pending.id).unwrap().unwrap().info.state,
        QuestionState::Pending
    );
    hub.publish_open_items(&store, OWNER);
    assert!(matches!(
        read(&mut socket, &mut session),
        ToDevice::OpenItems { complete: true, .. }
    ));
    socket.close(None).unwrap();
    assert_eq!(worker.join().unwrap(), Err("closed".into()));
}

#[test]
fn held_reminder_ids_are_scoped_by_creator_even_when_runtime_generations_match() {
    let (_dir, hub, store, phone, _rx) = fixture();
    set_host(&hub, Some(OWNER));
    let task:enclos_protocol::held_task::HeldTask=serde_json::from_value(serde_json::json!({"task":"app/t_same","title":"Review","reason":"Decision","since":1,"revision":"r1","resume":"Resume"})).unwrap();
    store
        .report_held_tasks(AGENT, "owned", std::slice::from_ref(&task))
        .unwrap();
    store
        .report_held_tasks("lab/helper", "other-agent", &[task])
        .unwrap();
    let items: Vec<_> = hub
        .open_item_frames(&store, OWNER)
        .unwrap()
        .into_iter()
        .flat_map(|f| match f {
            ToDevice::OpenItems { items, .. } => items,
            _ => vec![],
        })
        .collect();
    assert_eq!(items.len(), 2);
    let item = items
        .iter()
        .find(|i| i.agent.as_deref() == Some(AGENT))
        .unwrap();
    hub.dismiss_open_item(
        &store,
        &phone,
        OWNER,
        MessageId::new("scoped-dismiss").unwrap(),
        ReminderRef {
            kind: item.kind,
            id: &item.id,
            agent: item.agent.as_deref(),
            version: &item.version,
        },
    )
    .unwrap();
    assert!(hub.open_item_frames(&store,OWNER).unwrap().into_iter().any(|f|matches!(f,ToDevice::OpenItems{items,..} if items.len()==1 && items[0].agent.as_deref()==Some("lab/helper"))));
}

#[test]
fn unnegotiated_scope_checks_do_not_reveal_another_persons_question() {
    let (_dir, hub, store, _device, _rx) = fixture();
    let (device, _guest_rx) = phone(&hub, &store, "guest-scope", "guest@example.com");
    let definition = independent_scopes("foreign-scoped");
    store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &definition,
            "foreign-scoped-intro",
            Some(OWNER),
        )
        .unwrap();
    for id in ["foreign-scoped", "does-not-exist"] {
        let error = hub
            .question_answer_on_connection(
                &store,
                &device,
                "guest@example.com",
                MessageId::new(format!("answer-{id}")).unwrap(),
                AnswerRequest {
                    question: QuestionId::new(id).unwrap(),
                    revision: 0,
                    answer: approval(enclos_protocol::question::RuntimeApprovalAction::Once),
                },
                false,
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        assert_eq!(error.message, "No such question.");
    }
}

#[test]
fn pending_ordinary_question_visibility_enforces_audience_across_live_publish_push_sync_and_open_items()
 {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, generate_keypair};

    let dir = tempfile::tempdir().unwrap();
    let (sent, pushed) = channel();
    let pusher = super::super::super::push::Pusher::start(
        Box::new(Recorder(sent)),
        "mac".into(),
        dir.path().join("app.db"),
    );
    let hub = Arc::new(
        Hub::new(
            Transport::Tailscale,
            Arc::new(|_: &str| Err("no transport in this test".to_owned())),
            dir.path().join("app.db"),
            crate::layout::Layout::at(dir.path().join("enclos")),
            vec![],
            vec![AgentEndpoint {
                name: AGENT.into(),
                runtime: "hermes".into(),
                socket: dir.path().join("plugin.sock"),
                token: "secret".into(),
            }],
            Some(OWNER.into()),
            SILENCE,
        )
        .with_approval_key(approval_key())
        .with_push(pusher, "mac".into()),
    );
    let store = hub.store().unwrap();
    store.conversation("owned", "lab", "coder", OWNER).unwrap();
    store
        .conversation("foreign", "lab", "coder", "guest@example.com")
        .unwrap();
    store
        .conversation("shared-conv", "lab", "coder", "shared@example.com")
        .unwrap();
    hub.show_to("shared@example.com", [AGENT]);

    let add_push_device = |id: &str, person: &str, token: &str, key_byte: u8| {
        let device = Device {
            id: id.into(),
            name: id.into(),
            person: person.into(),
            noise_key: vec![key_byte; 32],
            device_key: vec![],
            push_key: super::super::super::push::test_push_key(),
            push_token: Some(token.into()),
            paired: now(),
            seen: None,
            node: None,
        };
        store.add_device(&device).unwrap();
        device
    };
    let host_device = add_push_device("host-phone", OWNER, "token-host", 1);
    let guest_device = add_push_device("guest-phone", "guest@example.com", "token-guest", 2);
    let shared_device = add_push_device("shared-phone", "shared@example.com", "token-shared", 3);

    let sync_snapshot_since = |device: &Device, person: &str, since: i64| {
        let (_tx, rx) = std::sync::mpsc::channel();
        let bridge_key = generate_keypair().unwrap();
        let device_key = generate_keypair().unwrap();
        let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
        let mut responder = Responder::new(&bridge_key.private).unwrap();
        responder.read_hello(&initiator.hello().unwrap()).unwrap();
        let (answer, bridge_session) = responder.answer().unwrap();
        let mut device_noise = initiator.finish(&answer).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server_hub = Arc::clone(&hub);
        let device_copy = device.clone();
        let person_copy = person.to_owned();
        let sync_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let socket = tungstenite::accept(stream).unwrap();
            let mut link = Link {
                socket,
                session: bridge_session,
                heard: std::time::Instant::now(),
                scoped_approvals: false,
                task_events: false,
                pause_state: false,
                pause_subset: false,
                held_tasks_sync: false,
                held_task_attachments: false,
                verified_preview: false,
            };
            let store = server_hub.store().unwrap();
            run_session(
                &server_hub,
                &store,
                &mut link,
                &device_copy,
                &person_copy,
                &rx,
            )
        });
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
        let msg = encode_line(&Envelope::new(
            MessageId::new("sync-open").unwrap(),
            FromDevice::Sync {
                since,
                open_items: true,
            },
        ));
        socket
            .send(Message::Binary(device_noise.encrypt(&msg).unwrap().into()))
            .unwrap();
        let mut questions = Vec::new();
        let mut open_items = Vec::new();
        let mut messages = Vec::new();
        let synced_seq;
        loop {
            let Message::Binary(encoded) = socket.read().unwrap() else {
                panic!("expected encrypted frame");
            };
            let frame = decode_to_device(&device_noise.decrypt(&encoded).unwrap()).unwrap();
            match frame.body {
                ToDevice::Question { question } => questions.push(question),
                ToDevice::OpenItems { items, .. } => open_items.extend(items),
                ToDevice::Message(m) => messages.push(m),
                ToDevice::Synced { seq } => {
                    synced_seq = seq;
                    break;
                }
                _ => {}
            }
        }
        drop(socket);
        let _ = sync_thread.join();
        hub.open_item_devices.lock().unwrap().remove(&device.id);
        (questions, open_items, messages, synced_seq)
    };
    let sync_snapshot = |device: &Device, person: &str| {
        let (questions, open_items, messages, _) = sync_snapshot_since(device, person, 0);
        (questions, open_items, messages)
    };

    let mut native = native(
        &hub,
        vec![Capability::Questions, Capability::RuntimeApprovals],
    );

    // 1. Unauthorized guest (away): live QuestionAsk suppresses "Needs you" push
    // and does not unarchive their archived conversation.
    store
        .set_archived("foreign", "guest@example.com", true)
        .unwrap();
    let guest_q1 = definition("guest-vis-1");
    native.send(
        "ask-guest-1",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("foreign").unwrap(),
            question: guest_q1.clone(),
        },
    );
    native.ack("ask-guest-1");
    assert!(
        pushed.recv_timeout(Duration::from_millis(300)).is_err(),
        "unauthorized guest must not receive a Needs you push"
    );
    assert!(
        store
            .conversation_info("foreign")
            .unwrap()
            .unwrap()
            .archived,
        "withheld pending question must not unarchive unauthorized person's conversation"
    );
    store
        .set_archived("foreign", "guest@example.com", false)
        .unwrap();

    // Device sync + open items for unauthorized guest withhold the complete
    // active pending question event (card, message text, open item) without
    // placeholder and without advancing the sync cursor past it.
    let (guest_questions, guest_open, guest_messages, guest_synced_seq) =
        sync_snapshot_since(&guest_device, "guest@example.com", 0);
    assert!(
        guest_questions.is_empty(),
        "unauthorized guest must not sync pending question cards: {guest_questions:?}"
    );
    assert!(
        guest_open.is_empty(),
        "unauthorized guest must not receive pending question open items: {guest_open:?}"
    );
    assert!(
        guest_messages.is_empty(),
        "unauthorized guest must not receive pending question message text or placeholder: {guest_messages:?}"
    );
    assert_eq!(
        guest_synced_seq, 0,
        "withheld pending question must not advance Synced seq cursor"
    );

    // 2. Unauthorized guest (connected + subscribed to open_items): live publish
    // withholds the complete pending event (card, text, open item), while
    // settlement makes both the historical Question card and ask/status text readable.
    let (guest_tx, guest_rx) = std::sync::mpsc::channel();
    hub.devices.lock().unwrap().insert(
        guest_device.id.clone(),
        ("guest@example.com".into(), guest_tx.into(), 1),
    );
    hub.open_item_devices
        .lock()
        .unwrap()
        .insert(guest_device.id.clone());
    let guest_q2 = definition("guest-vis-2");
    native.send(
        "ask-guest-2",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("foreign").unwrap(),
            question: guest_q2.clone(),
        },
    );
    native.ack("ask-guest-2");
    let mut live_guest_frames = Vec::new();
    while let Ok(frame) = guest_rx.recv_timeout(Duration::from_millis(100)) {
        live_guest_frames.push(frame);
    }
    assert!(
        live_guest_frames.is_empty(),
        "unauthorized guest must receive zero live frames for a withheld pending ordinary question: {live_guest_frames:?}"
    );

    // Settle guest_q1: historical Question card and messages now publish and sync as Answered.
    native.send(
        "settle-guest-1",
        FromPlugin::QuestionUpdate {
            question: guest_q1.id.clone(),
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Choices { indices: vec![0] }),
            of: None,
        },
    );
    native.ack("settle-guest-1");
    let mut settled_frames = Vec::new();
    while let Ok(frame) = guest_rx.recv_timeout(Duration::from_millis(100)) {
        settled_frames.push(frame);
    }
    assert!(
        settled_frames.iter().any(|f| matches!(
            f,
            ToDevice::Question { question }
                if question.definition.id == guest_q1.id
                    && question.state == QuestionState::Answered
        )),
        "settled historical question must publish to owner: {settled_frames:?}"
    );
    hub.devices.lock().unwrap().remove(&guest_device.id);
    hub.open_item_devices
        .lock()
        .unwrap()
        .remove(&guest_device.id);

    let (guest_questions_after, guest_open_after, guest_messages_after, guest_seq_after_settle) =
        sync_snapshot_since(&guest_device, "guest@example.com", guest_synced_seq);
    assert!(
        guest_questions_after
            .iter()
            .any(|q| q.definition.id == guest_q1.id && q.state == QuestionState::Answered),
        "settled question must remain readable on sync"
    );
    assert!(
        guest_messages_after
            .iter()
            .any(|m| m.question.as_ref() == Some(&guest_q1.id) && m.kind == "question")
            && guest_messages_after
                .iter()
                .any(|m| m.question.as_ref() == Some(&guest_q1.id) && m.kind == "status"),
        "settled question original text and status messages must both be readable after settlement: {guest_messages_after:?}"
    );
    assert!(
        !guest_questions_after
            .iter()
            .any(|q| q.definition.id == guest_q2.id),
        "still-pending ordinary question must remain hidden on sync"
    );
    assert!(
        !guest_messages_after
            .iter()
            .any(|m| m.question.as_ref() == Some(&guest_q2.id)),
        "still-pending ordinary question text must remain withheld on sync: {guest_messages_after:?}"
    );
    assert!(
        !guest_open_after
            .iter()
            .any(|i| i.id == guest_q2.id.as_str()),
        "still-pending ordinary question must remain omitted from open items"
    );

    // 2b. If permission returns while guest_q2 is still pending, normal delivery
    // resumes from the previous Synced cursor (card, original ask message text,
    // open item, and advancing cursor).
    store.set_host("guest@example.com").unwrap();
    let (resumed_questions, resumed_open, resumed_messages, resumed_seq) =
        sync_snapshot_since(&guest_device, "guest@example.com", guest_seq_after_settle);
    assert!(
        resumed_questions
            .iter()
            .any(|q| q.definition.id == guest_q2.id && q.state == QuestionState::Pending),
        "pending question card must resume delivery once permission returns: {resumed_questions:?}"
    );
    assert!(
        resumed_messages
            .iter()
            .any(|m| m.question.as_ref() == Some(&guest_q2.id)
                && m.kind == "question"
                && m.text.contains(&guest_q2.text)),
        "pending question message text must resume delivery once permission returns: {resumed_messages:?}"
    );
    assert!(
        resumed_open.iter().any(|i| i.id == guest_q2.id.as_str()),
        "pending question open item must resume delivery once permission returns: {resumed_open:?}"
    );
    assert!(
        resumed_seq > guest_seq_after_settle,
        "Synced seq must advance once the previously withheld question is delivered"
    );
    store.set_host(OWNER).unwrap();

    // 3. Host retains push + sync card + open item; host transfer revokes them for prior host.
    let host_q1 = definition("host-vis-1");
    native.send(
        "ask-host-1",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: host_q1.clone(),
        },
    );
    native.ack("ask-host-1");
    let (token, _, preview) = pushed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(token, "token-host");
    assert!(preview.contains("Needs you:"));

    let (host_questions, host_open, _) = sync_snapshot(&host_device, OWNER);
    assert!(
        host_questions
            .iter()
            .any(|q| q.definition.id == host_q1.id && q.state == QuestionState::Pending)
    );
    assert!(host_open.iter().any(|i| i.id == host_q1.id.as_str()));

    // Transfer host to guest: prior host (OWNER) loses pending card, message text, open item, and push.
    store.set_host("guest@example.com").unwrap();
    let (prior_host_questions, prior_host_open, prior_host_messages, prior_host_seq) =
        sync_snapshot_since(&host_device, OWNER, 0);
    assert!(
        !prior_host_questions
            .iter()
            .any(|q| q.definition.id == host_q1.id),
        "prior host must not receive pending card after host transfer"
    );
    assert!(
        !prior_host_messages
            .iter()
            .any(|m| m.question.as_ref() == Some(&host_q1.id)),
        "prior host must not receive pending question text after host transfer"
    );
    assert!(
        !prior_host_open.iter().any(|i| i.id == host_q1.id.as_str()),
        "prior host must not receive pending open item after host transfer"
    );
    let host_q2 = definition("host-vis-2");
    native.send(
        "ask-host-2",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("owned").unwrap(),
            question: host_q2.clone(),
        },
    );
    native.ack("ask-host-2");
    assert!(
        pushed.recv_timeout(Duration::from_millis(300)).is_err(),
        "prior host must not receive Needs you push after host transfer"
    );
    store.set_host(OWNER).unwrap();
    let (restored_questions, restored_open, restored_messages, _) =
        sync_snapshot_since(&host_device, OWNER, prior_host_seq);
    assert!(
        restored_questions
            .iter()
            .any(|q| q.definition.id == host_q2.id && q.state == QuestionState::Pending)
            && restored_messages
                .iter()
                .any(|m| m.question.as_ref() == Some(&host_q2.id) && m.kind == "question")
            && restored_open.iter().any(|i| i.id == host_q2.id.as_str()),
        "restored host must resume normal delivery for still-pending question"
    );

    // 4. Explicitly shared person (sharing stand-in) retains push, sync card, open item,
    // and answer ability, while runtime approvals remain host-only.
    let shared_q = definition("shared-vis-1");
    native.send(
        "ask-shared-1",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("shared-conv").unwrap(),
            question: shared_q.clone(),
        },
    );
    native.ack("ask-shared-1");
    let (token, _, preview) = pushed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(token, "token-shared");
    assert!(preview.contains("Needs you:"));

    let (shared_questions, shared_open, _) = sync_snapshot(&shared_device, "shared@example.com");
    assert!(
        shared_questions
            .iter()
            .any(|q| q.definition.id == shared_q.id && q.state == QuestionState::Pending)
    );
    assert!(shared_open.iter().any(|i| i.id == shared_q.id.as_str()));

    hub.question_answer(
        &store,
        &shared_device,
        "shared@example.com",
        MessageId::new("shared-ans-1").unwrap(),
        AnswerRequest {
            question: shared_q.id.clone(),
            revision: 0,
            answer: QuestionAnswer::Skip,
        },
    )
    .unwrap();
    let delivered = native.receive();
    assert!(matches!(
        delivered.body,
        FromBridge::QuestionAnswer { ref question, .. } if *question == shared_q.id
    ));

    let shared_approval = approval_definition("shared-approval-1", false);
    store
        .ask_question(
            AGENT,
            &ConversationId::new("shared-conv").unwrap(),
            &shared_approval,
            "shared-approval-intro",
            Some("shared@example.com"),
        )
        .unwrap();
    let (shared_questions_2, shared_open_2, _) =
        sync_snapshot(&shared_device, "shared@example.com");
    assert!(
        !shared_questions_2
            .iter()
            .any(|q| q.definition.id == shared_approval.id),
        "runtime approvals must remain host-only even for shared persons"
    );
    assert!(
        !shared_open_2
            .iter()
            .any(|i| i.id == shared_approval.id.as_str()),
        "runtime approval open items must remain host-only even for shared persons"
    );

    // 5. Fail-closed on missing host identity or database error.
    let broken_dir = tempfile::tempdir().unwrap();
    let broken_store = Store::open(&broken_dir.path().join("broken.db")).unwrap();
    broken_store
        .conversation("owned", "lab", "coder", OWNER)
        .unwrap();
    let broken_q = definition("broken-q");
    broken_store
        .ask_question(
            AGENT,
            &ConversationId::new("owned").unwrap(),
            &broken_q,
            "broken-intro",
            Some(OWNER),
        )
        .unwrap();
    let broken_info = broken_store.question(&broken_q.id).unwrap().unwrap().info;
    assert!(
        !hub.shows_question_with_host(None, OWNER, &broken_info),
        "unknown host must fail closed for pending ordinary question"
    );
    broken_store.db.execute("DROP TABLE settings", []).unwrap();
    let frames = hub.open_item_frames(&broken_store, OWNER).unwrap();
    assert!(
        matches!(
            frames.as_slice(),
            [ToDevice::OpenItems { unavailable: true, items, .. }] if items.is_empty()
        ),
        "host lookup database error must fail closed in open items: {frames:?}"
    );
    let (broken_tx, broken_rx) = std::sync::mpsc::channel();
    hub.devices
        .lock()
        .unwrap()
        .insert(host_device.id.clone(), (OWNER.into(), broken_tx.into(), 99));
    let stored_broken = broken_store.question(&broken_q.id).unwrap().unwrap();
    let broken_msg = broken_store.since(OWNER, 0).unwrap().pop();
    assert!(broken_msg.is_some());
    hub.publish_question(
        &broken_store,
        QuestionChange {
            question: stored_broken,
            message: broken_msg,
        },
    );
    assert!(
        broken_rx.try_recv().is_err(),
        "host lookup database error must withhold complete pending Question broadcast (card and text)"
    );
    hub.devices.lock().unwrap().remove(&host_device.id);
}

#[test]
fn withheld_pending_question_recovers_original_text_across_reconnect_when_client_syncs_from_newest_message()
 {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, generate_keypair};
    use enclos_protocol::plugin::OutKind;

    let (_dir, hub, store, _owner_device, _owner_rx) = fixture();
    let guest = "guest@example.com";
    let guest_device = Device {
        id: "guest-phone-recover".into(),
        name: "Guest Phone".into(),
        person: guest.into(),
        noise_key: vec![7; 32],
        device_key: vec![],
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    };
    store.add_device(&guest_device).unwrap();

    let sync_snapshot_since = |since: i64| {
        let (_tx, rx) = std::sync::mpsc::channel();
        let bridge_key = generate_keypair().unwrap();
        let device_key = generate_keypair().unwrap();
        let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
        let mut responder = Responder::new(&bridge_key.private).unwrap();
        responder.read_hello(&initiator.hello().unwrap()).unwrap();
        let (answer, bridge_session) = responder.answer().unwrap();
        let mut device_noise = initiator.finish(&answer).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server_hub = Arc::clone(&hub);
        let device_copy = guest_device.clone();
        let sync_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let socket = tungstenite::accept(stream).unwrap();
            let mut link = Link {
                socket,
                session: bridge_session,
                heard: std::time::Instant::now(),
                scoped_approvals: false,
                task_events: false,
                pause_state: false,
                pause_subset: false,
                held_tasks_sync: false,
                held_task_attachments: false,
                verified_preview: false,
            };
            let store = server_hub.store().unwrap();
            run_session(&server_hub, &store, &mut link, &device_copy, guest, &rx)
        });
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
        let msg = encode_line(&Envelope::new(
            MessageId::new("sync-recover").unwrap(),
            FromDevice::Sync {
                since,
                open_items: true,
            },
        ));
        socket
            .send(Message::Binary(device_noise.encrypt(&msg).unwrap().into()))
            .unwrap();
        let mut questions = Vec::new();
        let mut open_items = Vec::new();
        let mut messages = Vec::new();
        let synced_seq;
        loop {
            let Message::Binary(encoded) = socket.read().unwrap() else {
                panic!("expected encrypted frame");
            };
            let frame = decode_to_device(&device_noise.decrypt(&encoded).unwrap()).unwrap();
            match frame.body {
                ToDevice::Question { question } => questions.push(question),
                ToDevice::OpenItems { items, .. } => open_items.extend(items),
                ToDevice::Message(m) => messages.push(m),
                ToDevice::Synced { seq } => {
                    synced_seq = seq;
                    break;
                }
                _ => {}
            }
        }
        drop(socket);
        let _ = sync_thread.join();
        hub.open_item_devices
            .lock()
            .unwrap()
            .remove(&guest_device.id);
        (questions, open_items, messages, synced_seq)
    };

    let mut native = native(&hub, vec![Capability::Questions]);
    let mut q_settle = definition("recover-settle");
    q_settle.text = "Deploy the hotfix now?".into();
    let mut q_resume = definition("recover-resume");
    q_resume.text = "Keep the staging cluster running?".into();

    native.send(
        "ask-recover-settle",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("foreign").unwrap(),
            question: q_settle.clone(),
        },
    );
    native.ack("ask-recover-settle");
    native.send(
        "ask-recover-resume",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("foreign").unwrap(),
            question: q_resume.clone(),
        },
    );
    native.ack("ask-recover-resume");

    // An intervening later message reaches the guest while both questions are withheld.
    native.send(
        "later-msg-1",
        FromPlugin::MessageOut {
            spoken: false,
            suggested_replies: Vec::new(),
            conversation: ConversationId::new("foreign").unwrap(),
            text: "intervening update".into(),
            kind: OutKind::Reply,
            reply_to: None,
            attachments: Vec::new(),
            task_event: None,
            routine: None,
        },
    );
    native.ack("later-msg-1");

    // Initial sync withholds both pending questions but delivers the later message.
    let (qs0, open0, msgs0, synced0) = sync_snapshot_since(0);
    assert!(
        qs0.is_empty(),
        "pending questions must be withheld: {qs0:?}"
    );
    assert!(open0.is_empty(), "open items must be withheld: {open0:?}");
    assert_eq!(
        msgs0.len(),
        1,
        "only the later message should arrive: {msgs0:?}"
    );
    assert_eq!(msgs0[0].text, "intervening update");
    assert_eq!(
        synced0, 0,
        "synced.seq stays pinned below withheld questions"
    );

    // Simulate Android client reconnect using newest message seq (ignoring synced.seq).
    let client_cursor = msgs0[0].seq;
    assert!(client_cursor > 2);

    // Reconnect while still unauthorized and pending: must still deliver nothing.
    let (qs1, open1, msgs1, _) = sync_snapshot_since(client_cursor);
    assert!(
        qs1.is_empty(),
        "unauthorized pending cards must stay withheld"
    );
    assert!(
        open1.is_empty(),
        "unauthorized open items must stay withheld"
    );
    assert!(
        msgs1.is_empty(),
        "unauthorized pending ask text must stay withheld: {msgs1:?}"
    );

    // Settle q_settle while q_resume stays pending and unauthorized.
    native.send(
        "settle-recover-1",
        FromPlugin::QuestionUpdate {
            question: q_settle.id.clone(),
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Choices { indices: vec![0] }),
            of: None,
        },
    );
    native.ack("settle-recover-1");

    let (qs2, open2, msgs2, _) = sync_snapshot_since(client_cursor);
    assert!(
        qs2.iter()
            .any(|q| q.definition.id == q_settle.id && q.state == QuestionState::Answered),
        "settled question card must arrive on reconnect: {qs2:?}"
    );
    let ask_pos = msgs2
        .iter()
        .position(|m| {
            m.question.as_ref() == Some(&q_settle.id)
                && m.kind == "question"
                && m.text.contains(&q_settle.text)
        })
        .expect("settled question original ask text must be recovered despite later client since");
    let status_pos = msgs2
        .iter()
        .position(|m| m.question.as_ref() == Some(&q_settle.id) && m.kind == "status")
        .expect("settled question status message must arrive");
    assert!(
        ask_pos < status_pos,
        "recovered ask message must precede settlement status: {msgs2:?}"
    );
    assert!(
        !qs2.iter().any(|q| q.definition.id == q_resume.id)
            && !open2.iter().any(|i| i.id == q_resume.id.as_str())
            && !msgs2
                .iter()
                .any(|m| m.question.as_ref() == Some(&q_resume.id)),
        "still-pending unauthorized question must remain completely withheld"
    );

    let client_cursor_after_settle = msgs2.iter().map(|m| m.seq).max().unwrap();
    // Subsequent reconnect does not duplicate the already-recovered settled ask text.
    let (_, _, msgs2_repeat, _) = sync_snapshot_since(client_cursor_after_settle);
    assert!(
        msgs2_repeat.is_empty(),
        "recovered ask text must not repeat after delivery: {msgs2_repeat:?}"
    );

    // Permission returns while q_resume is still pending, and client reconnects with later since.
    store.set_host(guest).unwrap();
    let (qs3, open3, msgs3, _) = sync_snapshot_since(client_cursor_after_settle);
    assert!(
        qs3.iter()
            .any(|q| q.definition.id == q_resume.id && q.state == QuestionState::Pending),
        "re-permitted pending card must arrive: {qs3:?}"
    );
    assert!(
        open3.iter().any(|i| i.id == q_resume.id.as_str()),
        "re-permitted pending open item must arrive: {open3:?}"
    );
    assert!(
        msgs3.iter().any(|m| {
            m.question.as_ref() == Some(&q_resume.id)
                && m.kind == "question"
                && m.text.contains(&q_resume.text)
        }),
        "re-permitted pending question original ask text must be recovered despite later client since: {msgs3:?}"
    );

    // Subsequent reconnect does not duplicate the recovered pending ask text.
    let (_, _, msgs3_repeat, _) = sync_snapshot_since(client_cursor_after_settle);
    assert!(
        msgs3_repeat.is_empty(),
        "recovered pending ask text must not repeat after delivery: {msgs3_repeat:?}"
    );
}

#[test]
fn withheld_pending_question_does_not_replay_later_history_on_each_live_message() {
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, Responder, generate_keypair};
    use enclos_protocol::plugin::OutKind;

    let (_dir, hub, store, _owner_device, _owner_rx) = fixture();
    let guest = "guest@example.com";
    let guest_device = Device {
        id: "guest-phone-live".into(),
        name: "Guest Live".into(),
        person: guest.into(),
        noise_key: vec![9; 32],
        device_key: vec![],
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    };
    store.add_device(&guest_device).unwrap();

    let mut native = native(&hub, vec![Capability::Questions]);
    let mut q_held = definition("live-withheld-q");
    q_held.text = "Approve live withheld question?".into();
    native.send(
        "ask-live-withheld",
        FromPlugin::QuestionAsk {
            conversation: ConversationId::new("foreign").unwrap(),
            question: q_held.clone(),
        },
    );
    native.ack("ask-live-withheld");

    // Start a live encrypted session for guest_device registered in hub.devices.
    let (outbox_tx, outbox_rx) = std::sync::mpsc::channel();
    hub.devices
        .lock()
        .unwrap()
        .insert(guest_device.id.clone(), (guest.into(), outbox_tx.into(), 1));
    let bridge_key = generate_keypair().unwrap();
    let device_key = generate_keypair().unwrap();
    let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
    let mut responder = Responder::new(&bridge_key.private).unwrap();
    responder.read_hello(&initiator.hello().unwrap()).unwrap();
    let (answer, bridge_session) = responder.answer().unwrap();
    let mut device_noise = initiator.finish(&answer).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server_hub = Arc::clone(&hub);
    let device_copy = guest_device.clone();
    let session_thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let socket = tungstenite::accept(stream).unwrap();
        let mut link = Link {
            socket,
            session: bridge_session,
            heard: std::time::Instant::now(),
            scoped_approvals: false,
            task_events: false,
            pause_state: false,
            pause_subset: false,
            held_tasks_sync: false,
            held_task_attachments: false,
            verified_preview: false,
        };
        let store = server_hub.store().unwrap();
        run_session(
            &server_hub,
            &store,
            &mut link,
            &device_copy,
            guest,
            &outbox_rx,
        )
    });
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (mut socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();

    // Sync from 0: q_held is withheld, synced.seq stays 0.
    let sync_msg = encode_line(&Envelope::new(
        MessageId::new("live-sync-0").unwrap(),
        FromDevice::Sync {
            since: 0,
            open_items: false,
        },
    ));
    socket
        .send(Message::Binary(
            device_noise.encrypt(&sync_msg).unwrap().into(),
        ))
        .unwrap();
    loop {
        let Message::Binary(encoded) = socket.read().unwrap() else {
            panic!("expected encrypted frame");
        };
        let frame = decode_to_device(&device_noise.decrypt(&encoded).unwrap()).unwrap();
        match frame.body {
            ToDevice::Synced { seq } => {
                assert_eq!(seq, 0);
                break;
            }
            ToDevice::Question { .. } | ToDevice::Message(_) => {
                panic!(
                    "withheld pending question must not be sent at sync: {:?}",
                    frame.body
                );
            }
            _ => {}
        }
    }

    // Waits for the `expected` messages, however slow the machine, then hears
    // whether more follow.
    let read_messages_until_quiet = |socket: &mut tungstenite::WebSocket<TcpStream>,
                                     noise: &mut enclos_protocol::noise::Session,
                                     expected: usize| {
        let mut got = Vec::new();
        loop {
            let wait = match got.len() < expected {
                true => Duration::from_secs(10),
                false => Duration::from_millis(250),
            };
            socket.get_ref().set_read_timeout(Some(wait)).unwrap();
            match socket.read() {
                Ok(Message::Binary(encoded)) => {
                    let frame = decode_to_device(&noise.decrypt(&encoded).unwrap()).unwrap();
                    if let ToDevice::Message(m) = frame.body {
                        got.push(m);
                    }
                }
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                other => panic!("unexpected live read: {other:?}"),
            }
        }
        got
    };

    // Each new live message must be sent once, without replaying earlier messages.
    for (i, label) in ["live-1", "live-2", "live-3"].into_iter().enumerate() {
        native.send(
            &format!("msg-{i}"),
            FromPlugin::MessageOut {
                spoken: false,
                suggested_replies: Vec::new(),
                conversation: ConversationId::new("foreign").unwrap(),
                text: label.into(),
                kind: OutKind::Reply,
                reply_to: None,
                attachments: Vec::new(),
                task_event: None,
                routine: None,
            },
        );
        native.ack(&format!("msg-{i}"));
        let received = read_messages_until_quiet(&mut socket, &mut device_noise, 1);
        let texts: Vec<&str> = received.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(
            texts,
            vec![label],
            "each live message must be delivered once without replaying later history"
        );
    }

    // Once q_held settles on the same live connection, both its original ask text
    // and settlement status arrive without replaying live-1..live-3.
    native.send(
        "settle-live-withheld",
        FromPlugin::QuestionUpdate {
            question: q_held.id.clone(),
            state: QuestionState::Answered,
            answer: Some(QuestionAnswer::Choices { indices: vec![0] }),
            of: None,
        },
    );
    native.ack("settle-live-withheld");
    let settled = read_messages_until_quiet(&mut socket, &mut device_noise, 2);
    assert_eq!(
        settled.len(),
        2,
        "settlement must deliver original ask text and status without replaying live-1..live-3: {settled:?}"
    );
    assert_eq!(settled[0].question.as_ref(), Some(&q_held.id));
    assert_eq!(settled[0].kind, "question");
    assert!(settled[0].text.contains(&q_held.text));
    assert_eq!(settled[1].question.as_ref(), Some(&q_held.id));
    assert_eq!(settled[1].kind, "status");

    drop(socket);
    hub.devices.lock().unwrap().remove(&guest_device.id);
    let _ = session_thread.join();
}
