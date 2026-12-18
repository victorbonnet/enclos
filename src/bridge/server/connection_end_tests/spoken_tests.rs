//! A spoken turn, from a device through the bridge to the agent's plugin
//! and back (ADR 0085, proposed): a voice clip sent as a message's one
//! file, what the runtime heard, and the reply's audio.

use super::*;
use enclos_protocol::incoming::{Begin, IncomingFile, Part, PartData};
use enclos_protocol::plugin::OutAttachment;
use enclos_protocol::{VoiceId, voice::VoiceConversation};

const CLIP: &[u8] = b"RIFF\x24\x00\x00\x00WAVEfmt ";

/// What a stand-in plugin answers a spoken `message.in` with.
#[derive(Clone, Copy, PartialEq)]
enum Answers {
    Nothing,
    /// What it heard, then a spoken reply whose audio is `reply.mp3` of
    /// its media folder.
    HeardAndReply,
}

/// A stand-in plugin at `socket` that names `voice` when `voice`, keeps
/// every `message.in` and `message.part`, and answers a spoken one.
fn voice_plugin(socket: &Path, voice: bool, answers: Answers) -> Arc<Mutex<Vec<FromBridge>>> {
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(socket).unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&got);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let mut out = stream.try_clone().unwrap();
            let mut say = move |body: FromPlugin| {
                let id = MessageId::new(new_id().unwrap()).unwrap();
                let _ = out.write_all(&encode_line(&Envelope::new(id, body)));
            };
            let mut lines = BufReader::new(stream);
            let mut line = Vec::new();
            while lines.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                let message = decode_from_bridge(&line).unwrap();
                line.clear();
                match &message.body {
                    FromBridge::Hello { capabilities, .. } => {
                        assert!(capabilities.contains(&Capability::Voice));
                        say(FromPlugin::Hello {
                            runtime: "hermes".into(),
                            agent: "main".into(),
                            capabilities: Vec::from_iter(voice.then_some(Capability::Voice)),
                        });
                    }
                    FromBridge::MessageIn {
                        conversation,
                        spoken,
                        files,
                        ..
                    } => {
                        if *spoken && !files.is_empty() && answers == Answers::HeardAndReply {
                            say(FromPlugin::MessageHeard {
                                of: message.id.clone(),
                                text: "  What is the weather?\n".into(),
                            });
                            // A second one changes nothing
                            say(FromPlugin::MessageHeard {
                                of: message.id.clone(),
                                text: "Something else".into(),
                            });
                            say(FromPlugin::Ack {
                                of: message.id.clone(),
                            });
                            say(FromPlugin::MessageOut {
                                routine: None,
                                suggested_replies: vec![],
                                conversation: conversation.clone(),
                                text: "Sunny.".into(),
                                kind: OutKind::Reply,
                                reply_to: Some(message.id.clone()),
                                attachments: vec![OutAttachment {
                                    file: "reply.mp3".into(),
                                    mime: "audio/mpeg".into(),
                                    name: "reply.mp3".into(),
                                    size: 5,
                                }],
                                task_event: None,
                                spoken: true,
                            });
                        }
                        kept.lock().unwrap().push(message.body);
                    }
                    FromBridge::MessagePart(_) => kept.lock().unwrap().push(message.body),
                    _ => {}
                }
            }
        }
    });
    got
}

/// A bridge serving `lab/main` at a socket inside a sandbox home of
/// `folder`, with a paired device of its host's person, synced, and
/// conversation `c-1` started.
fn ready(
    folder: &Path,
    voice: bool,
    answers: Answers,
) -> (Arc<Mutex<Vec<FromBridge>>>, Bridge, PhoneLink) {
    let socket = folder.join("home/.enclos-app/main.sock");
    let got = voice_plugin(&socket, voice, answers);
    let main = vec![AgentEndpoint {
        name: "lab/main".to_owned(),
        runtime: "hermes".to_owned(),
        socket,
        token: TOKEN.to_owned(),
    }];
    let host = Host::new(
        crate::layout::Layout::at(folder.join("enclos")),
        "/unused/enclos".into(),
    );
    let key = enclos_protocol::decision::DecisionKey::from_bytes(&[7u8; 32]).unwrap();
    let bridge = bridge_keyed(folder, SILENCE, host, main, None, Some(key));
    Store::open(&bridge.store)
        .unwrap()
        .set_host(PERSON)
        .unwrap();
    let phone = paired(&bridge, "n-pixel");
    let (mut device, _) = connect(&bridge, &phone);
    start_conversation(&mut device);
    synced(&mut device, 0);
    (got, bridge, device)
}

fn clip() -> IncomingFile {
    IncomingFile::new("turn.wav".into(), "audio/wav".into(), CLIP.len() as u64).unwrap()
}

fn say_clip(device: &mut PhoneLink, id: &str, conversation: &str) {
    device.send(
        id,
        FromDevice::MessageBegin(Begin {
            conversation: ConversationId::new(conversation).unwrap(),
            text: String::new(),
            files: vec![clip()],
            spoken: true,
            voice: None,
        }),
    );
}

fn send_clip(device: &mut PhoneLink, id: &str) {
    device.send(
        &format!("{id}-p1"),
        FromDevice::MessagePart(Part {
            message: MessageId::new(id).unwrap(),
            file: 0,
            offset: 0,
            data: PartData::new(CLIP.to_vec()).unwrap(),
        }),
    );
}

fn answer_to(device: &mut PhoneLink, of: &str) -> Option<ErrorCode> {
    loop {
        match device.receive().expect("closed") {
            ToDevice::Ack { of: acked } if acked.as_str() == of => return None,
            ToDevice::Error(e) if e.of.as_ref().map(MessageId::as_str) == Some(of) => {
                return Some(e.code);
            }
            _ => {}
        }
    }
}

#[test]
fn a_voice_clip_reaches_a_plugin_that_names_voice_and_its_words_and_reply_come_back() {
    let folder = tempfile::tempdir().unwrap();
    let media = folder.path().join("home/.enclos-app/media");
    std::fs::create_dir_all(&media).unwrap();
    std::fs::write(media.join("reply.mp3"), b"audio").unwrap();
    let (got, _bridge, mut device) = ready(folder.path(), true, Answers::HeardAndReply);
    say_clip(&mut device, "m-1", "c-1");
    send_clip(&mut device, "m-1");
    // Its echo says it is spoken, with the clip, then what was heard and
    // the reply said aloud arrive.
    let (mut echo, mut heard, mut reply) = (None, None, None);
    let mut stored = None;
    while echo.is_none() || heard.is_none() || reply.is_none() {
        match device.receive().expect("closed") {
            // Which stored message its clip became, before that message
            ToDevice::MessageStored { of, seq, .. } => {
                assert!(echo.is_none());
                stored = Some((of.as_str().to_owned(), seq));
            }
            // Its first copy: one sent again later carries what was heard
            ToDevice::Message(m) if m.kind == "message" && echo.is_none() => echo = Some(m),
            ToDevice::Message(m) if m.kind == "reply" => reply = Some(m),
            ToDevice::MessageHeard { seq, text, .. } => heard = Some((seq, text)),
            _ => {}
        }
    }
    let (echo, heard, reply) = (echo.unwrap(), heard.unwrap(), reply.unwrap());
    // The plugin may have reported the words before the echo was written
    assert!(echo.spoken && echo.text.is_empty());
    assert_eq!(stored, Some(("m-1".to_owned(), echo.seq)));
    assert!(echo.heard.is_none() || echo.heard.as_deref() == Some("What is the weather?"));
    assert_eq!(echo.attachments[0].mime, "audio/wav");
    // Trimmed, kept once: the second report is dropped
    assert_eq!(heard, (echo.seq, "What is the weather?".to_owned()));
    assert!(reply.spoken && reply.text == "Sunny.", "{reply:?}");
    assert_eq!(reply.attachments.len(), 1);
    assert_eq!(reply.attachments[0].mime, "audio/mpeg");
    // The plugin got it marked spoken, with the clip's bytes, unsigned
    // though the host's person sent it from a paired device.
    let got = got.lock().unwrap();
    assert!(
        matches!(&got[0], FromBridge::MessageIn { spoken: true, files, signed: None, text, .. }
            if files.len() == 1 && files[0].is_voice_clip() && text.is_empty()),
        "{:?}",
        got[0]
    );
    assert!(matches!(&got[1], FromBridge::MessagePart(p) if p.data.bytes() == CLIP));
    drop(got);
    // A later sync carries the words with the message
    let (messages, _) = synced(&mut device, 0);
    let said = messages.iter().find(|m| m.kind == "message").unwrap();
    assert!(said.spoken);
    assert_eq!(said.heard.as_deref(), Some("What is the weather?"));
    let answer = messages.iter().find(|m| m.kind == "reply").unwrap();
    assert!(answer.spoken && answer.heard.is_none());
    // A device that has the message already (it was away when the words
    // came) is told them again at its next sync
    device.send(
        "sync-later",
        FromDevice::Sync {
            since: answer.seq,
            open_items: false,
        },
    );
    let mut again = Vec::new();
    loop {
        match device.receive().expect("closed") {
            ToDevice::MessageHeard { seq, text, .. } => again.push((seq, text)),
            ToDevice::Synced { .. } => break,
            _ => {}
        }
    }
    assert_eq!(again, vec![(said.seq, "What is the weather?".to_owned())]);
}

#[test]
fn spoken_words_sent_again_are_not_refused_as_new_when_the_plugin_is_gone() {
    let folder = tempfile::tempdir().unwrap();
    let (got, bridge, mut device) = ready(folder.path(), true, Answers::Nothing);
    let words = || FromDevice::MessageSend {
        conversation: ConversationId::new("c-1").unwrap(),
        text: "Catch me up.".into(),
        spoken: true,
        voice: None,
    };
    device.send("m-1", words());
    assert!(eventually(|| got.lock().unwrap().len() == 1));
    // Its app channel is gone: one sent for the first time is refused,
    // the one stored already is not told "nothing was sent"
    std::fs::remove_file(folder.path().join("home/.enclos-app/main.sock")).unwrap();
    bridge.hub.plugins.lock().unwrap().clear();
    device.send("m-1", words());
    let mut stored = Vec::new();
    let told = loop {
        match device.receive().expect("closed") {
            ToDevice::MessageStored { of, .. } => stored.push(of.as_str().to_owned()),
            ToDevice::Ack { of } if of.as_str() == "m-1" => break String::new(),
            ToDevice::Error(e) if e.of.as_ref().map(MessageId::as_str) == Some("m-1") => {
                break e.message;
            }
            _ => {}
        }
    };
    assert!(!told.contains("nothing was sent"), "{told}");
    // Told which stored message it is, the first time and again
    assert_eq!(stored, ["m-1", "m-1"]);
    assert_eq!(
        synced(&mut device, 0)
            .0
            .iter()
            .filter(|m| m.kind == "message")
            .count(),
        1
    );
}

#[test]
fn a_plugin_that_does_not_name_voice_or_a_group_is_sent_no_spoken_turn() {
    let folder = tempfile::tempdir().unwrap();
    let (got, bridge, mut device) = ready(folder.path(), false, Answers::Nothing);
    say_clip(&mut device, "m-1", "c-1");
    assert_eq!(answer_to(&mut device, "m-1"), Some(ErrorCode::Unsupported));
    let words = |conversation: &str| FromDevice::MessageSend {
        conversation: ConversationId::new(conversation).unwrap(),
        text: "Catch me up.".into(),
        spoken: true,
        voice: None,
    };
    device.send("m-2", words("c-1"));
    assert_eq!(answer_to(&mut device, "m-2"), Some(ErrorCode::Unsupported));
    Store::open(&bridge.store)
        .unwrap()
        .group("g-1", "lab", &["main".into(), "coder".into()], PERSON)
        .unwrap();
    device.send("m-3", words("g-1"));
    assert_eq!(answer_to(&mut device, "m-3"), Some(ErrorCode::NotAllowed));
    // Nothing stored, nothing given to the agent
    assert!(synced(&mut device, 0).0.is_empty());
    assert!(got.lock().unwrap().is_empty());
}

#[test]
fn words_to_answer_aloud_go_as_a_spoken_message_without_a_file_and_unsigned() {
    let folder = tempfile::tempdir().unwrap();
    let (got, _bridge, mut device) = ready(folder.path(), true, Answers::Nothing);
    device.send(
        "m-1",
        FromDevice::MessageSend {
            conversation: ConversationId::new("c-1").unwrap(),
            text: "Catch me up.".into(),
            spoken: true,
            voice: None,
        },
    );
    assert!(eventually(|| got.lock().unwrap().len() == 1));
    assert!(
        matches!(&got.lock().unwrap()[0], FromBridge::MessageIn { spoken: true, files, signed: None, text, .. }
            if files.is_empty() && text == "Catch me up.")
    );
    let (messages, _) = synced(&mut device, 0);
    assert!(messages[0].spoken && messages[0].text == "Catch me up.");
    // A typed message of the same person is signed, and not spoken
    device.send(
        "m-2",
        FromDevice::MessageSend {
            conversation: ConversationId::new("c-1").unwrap(),
            text: "typed".into(),
            spoken: false,
            voice: None,
        },
    );
    assert!(eventually(|| got.lock().unwrap().len() == 2));
    assert!(matches!(
        &got.lock().unwrap()[1],
        FromBridge::MessageIn {
            spoken: false,
            signed: Some(_),
            ..
        }
    ));
}

#[test]
fn a_voice_clip_is_refused_in_a_message_that_is_not_spoken() {
    let line = br#"{"v":1,"id":"m-1","type":"message.begin","conversation":"c-1","text":"listen","files":[{"name":"turn.wav","mime":"audio/wav","size":4}]}"#;
    assert!(enclos_protocol::device::decode_from_device(line).is_err());
}

fn voice(summary: bool) -> Option<VoiceConversation> {
    Some(VoiceConversation {
        id: VoiceId::new("v-1").unwrap(),
        summary,
    })
}

#[test]
fn what_answers_a_turn_of_a_voice_conversation_is_part_of_it_and_nothing_else_is() {
    let folder = tempfile::tempdir().unwrap();
    let media = folder.path().join("home/.enclos-app/media");
    std::fs::create_dir_all(&media).unwrap();
    std::fs::write(media.join("reply.mp3"), b"audio").unwrap();
    let (_got, _bridge, mut device) = ready(folder.path(), true, Answers::HeardAndReply);
    device.send(
        "m-1",
        FromDevice::MessageBegin(Begin {
            conversation: ConversationId::new("c-1").unwrap(),
            text: String::new(),
            files: vec![clip()],
            spoken: true,
            voice: voice(false),
        }),
    );
    send_clip(&mut device, "m-1");
    let mut live = Vec::new();
    while live.len() < 2 {
        if let ToDevice::Message(m) = device.receive().expect("closed") {
            live.push((m.kind, m.voice));
        }
    }
    assert!(live.iter().all(|(_, v)| *v == voice(false)), "{live:?}");
    // The same after a sync; a turn outside of any has none, nor has its answer
    say_clip(&mut device, "m-2", "c-1");
    send_clip(&mut device, "m-2");
    assert_eq!(answer_to(&mut device, "m-2"), None);
    assert!(eventually(|| synced(&mut device, 0).0.len() == 4));
    let (messages, _) = synced(&mut device, 0);
    let of: Vec<_> = messages.iter().map(|m| m.voice.clone()).collect();
    assert_eq!(of, [voice(false), voice(false), None, None]);
}

#[test]
fn a_summary_is_asked_for_in_writing_unsigned_and_only_of_a_voice_conversation() {
    let folder = tempfile::tempdir().unwrap();
    let (got, bridge, mut device) = ready(folder.path(), true, Answers::Nothing);
    let send = |spoken, voice| FromDevice::MessageSend {
        conversation: ConversationId::new("c-1").unwrap(),
        text: "Sum it up.".into(),
        spoken,
        voice,
    };
    device.send("m-1", send(false, voice(true)));
    assert!(eventually(|| got.lock().unwrap().len() == 1));
    assert!(matches!(
        &got.lock().unwrap()[0],
        FromBridge::MessageIn {
            spoken: false,
            signed: None,
            ..
        }
    ));
    let asked = synced(&mut device, 0).0.remove(0);
    assert!(asked.voice == voice(true) && !asked.spoken);
    // The reply is the summary; a runtime's notice on the way is not
    let store = Store::open(&bridge.store).unwrap();
    let id = store.since(PERSON, 0).unwrap()[0].id.clone();
    let of = store.voice_of(&id, "c-1").unwrap().unwrap();
    assert!(of.clone().answered("reply").summary);
    assert!(!of.answered("status").summary);
    assert_eq!(store.voice_of(&id, "c-2").unwrap(), None);
    // Typed words are part of no voice conversation, and a turn is no summary
    for (id, spoken, voice) in [("m-2", false, voice(false)), ("m-3", true, voice(true))] {
        device.send(id, send(spoken, voice));
        assert_eq!(answer_to(&mut device, id), Some(ErrorCode::BadMessage));
    }
    assert_eq!(got.lock().unwrap().len(), 1);
}

#[test]
fn a_message_with_files_names_a_voice_conversation_only_as_its_turn() {
    for line in [
        br#"{"v":1,"id":"m","type":"message.begin","conversation":"c","text":"","files":[{"name":"a.pdf","mime":"application/pdf","size":4}],"voice":{"id":"v"}}"#.as_slice(),
        br#"{"v":1,"id":"m","type":"message.begin","conversation":"c","text":"","files":[{"name":"t.wav","mime":"audio/wav","size":4}],"spoken":true,"voice":{"id":"v","summary":true}}"#,
    ] {
        assert!(enclos_protocol::device::decode_from_device(line).is_err());
    }
}
