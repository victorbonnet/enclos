use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, OnceLock};

use enclos_protocol::preview::open;
use ring::signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

use super::*;
use crate::bridge::store::Device;

#[test]
fn message_coalescing_preserves_independent_decision_reminders() {
    let job = |seq, decision| Job {
        device: "phone".into(),
        person: "person".into(),
        token: "synthetic-token".into(),
        push_key: vec![],
        seq,
        preview: vec![],
        decision_is_current: if decision {
            Some(Box::new(|| true))
        } else {
            None
        },
    };
    let kept = batch([job(10, true), job(30, false), job(20, false), job(12, true)]);
    assert_eq!(
        kept.iter()
            .map(|job| (job.seq, job.decision_is_current.is_some()))
            .collect::<Vec<_>>(),
        [(10, true), (12, true), (30, false)],
    );
}

/// A PEM PKCS #8 RSA key of `bits`, made by `openssl` for the test: no
/// private key is kept in the repository.
fn rsa_pem(bits: u32) -> String {
    let made = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            &format!("rsa_keygen_bits:{bits}"),
        ])
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    String::from_utf8(made.stdout).unwrap()
}

fn pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| rsa_pem(2048))
}

fn key_json(pem: &str) -> Vec<u8> {
    serde_json::json!({
        "type": "service_account",
        "project_id": "enclos-test",
        "private_key_id": "0123",
        "private_key": pem,
        "client_email": "push@enclos-test.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token",
    })
    .to_string()
    .into_bytes()
}

fn with(field: &str, value: serde_json::Value) -> Vec<u8> {
    let mut json: serde_json::Value = serde_json::from_slice(&key_json(pem())).unwrap();
    json[field] = value;
    json.to_string().into_bytes()
}

#[test]
fn a_device_token_is_kept_only_when_it_is_an_fcm_token() {
    assert!(token_ok("fcm", "dQw4w9WgXcQ:APA91bH-x_y.z"));
    for (kind, token) in [
        ("apns", "abc"),
        ("fcm", ""),
        ("fcm", "has space"),
        ("fcm", "line\nbreak"),
        ("fcm", "é"),
    ] {
        assert!(!token_ok(kind, token), "{kind} {token:?}");
    }
    assert!(token_ok("fcm", &"a".repeat(MAX_TOKEN_BYTES)));
    assert!(!token_ok("fcm", &"a".repeat(MAX_TOKEN_BYTES + 1)));
}

#[test]
fn a_service_account_key_is_read_with_its_project_and_address() {
    let key = PushKey::parse(&key_json(pem())).unwrap();
    assert_eq!(key.project(), "enclos-test");
    assert_eq!(key.email(), "push@enclos-test.iam.gserviceaccount.com");
    // Its debug form names no secret.
    assert!(!format!("{key:?}").contains("PRIVATE"));
}

#[test]
fn anything_but_a_usable_service_account_key_is_refused() {
    let refused = |json: &[u8], why: &str| {
        let e = PushKey::parse(json).unwrap_err();
        assert!(e.contains(why), "{e}");
    };
    refused(b"not json", "not JSON");
    refused(&with("type", "authorized_user".into()), "`type`");
    refused(&with("type", serde_json::Value::Null), "`type`");
    for project in [
        "",
        "Enclos-Test",
        "short",
        "has_underscore",
        "ends-",
        "9starts",
    ] {
        refused(&with("project_id", project.into()), "`project_id`");
    }
    refused(&with("project_id", "../../x".into()), "`project_id`");
    refused(&with("client_email", "".into()), "`client_email`");
    refused(&with("client_email", "no at sign".into()), "`client_email`");
    refused(&with("private_key", "".into()), "`private_key`");
    refused(
        &with(
            "private_key",
            "-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----".into(),
        ),
        "`private_key`",
    );
    // ring signs with RSA keys of 2048 bits or more only.
    refused(&key_json(&rsa_pem(1024)), "RSA key");
}

#[test]
fn the_assertion_asks_for_fcm_alone_for_an_hour_and_is_signed_by_the_key() {
    let key = PushKey::parse(&key_json(pem())).unwrap();
    let jwt = key.assertion(1_000_000).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let decode = |part: &str| -> serde_json::Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    assert_eq!(
        decode(parts[0]),
        serde_json::json!({"alg": "RS256", "typ": "JWT"})
    );
    assert_eq!(
        decode(parts[1]),
        serde_json::json!({
            "iss": "push@enclos-test.iam.gserviceaccount.com",
            "scope": "https://www.googleapis.com/auth/firebase.messaging",
            "aud": "https://oauth2.googleapis.com/token",
            "iat": 1_000_000,
            "exp": 1_003_600,
        })
    );
    let signed = format!("{}.{}", parts[0], parts[1]);
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    UnparsedPublicKey::new(
        &RSA_PKCS1_2048_8192_SHA256,
        key.signer.public_key().as_ref(),
    )
    .verify(signed.as_bytes(), &signature)
    .unwrap();
}

#[test]
fn a_key_is_kept_for_the_user_alone_replaced_whole_and_removed() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app-push-key.json");
    assert!(read_key(&path).unwrap().is_none());
    write_key(&path, &key_json(pem())).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(read_key(&path).unwrap().unwrap().project(), "enclos-test");
    // Another key takes its place.
    write_key(&path, &with("project_id", "enclos-other".into())).unwrap();
    assert_eq!(read_key(&path).unwrap().unwrap().project(), "enclos-other");
    // A refused one leaves it, and nothing beside it.
    assert!(write_key(&path, b"{}").is_err());
    assert_eq!(read_key(&path).unwrap().unwrap().project(), "enclos-other");
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
    assert!(remove_key(&path).unwrap());
    assert!(!remove_key(&path).unwrap());
    assert!(read_key(&path).unwrap().is_none());
}

#[test]
fn a_file_too_large_for_a_key_is_not_read_whole() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("big.json");
    std::fs::write(&path, vec![b' '; MAX_KEY_BYTES as usize + 1]).unwrap();
    assert!(read_bounded(&path).is_err());
    assert!(read_key(&path).is_err());
}

#[test]
fn fcm_answers_are_sorted_into_sent_gone_and_failed() {
    assert_eq!(
        outcome(200, r#"{"name":"projects/p/messages/1"}"#),
        Outcome::Sent
    );
    let fcm_error = |status: u16, code: &str, message: &str| {
        serde_json::json!({"error": {
            "code": status,
            "message": message,
            "status": "NOT_FOUND",
            "details": [{
                "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError",
                "errorCode": code,
            }],
        }})
        .to_string()
    };
    assert_eq!(
        outcome(
            404,
            &fcm_error(404, "UNREGISTERED", "Requested entity was not found.")
        ),
        Outcome::Unregistered
    );
    let Outcome::Failed(why) = outcome(403, &fcm_error(403, "SENDER_ID_MISMATCH", "")) else {
        panic!()
    };
    assert!(why.contains("another Firebase project"), "{why}");
    assert_eq!(
        outcome(503, ""),
        Outcome::Unavailable("FCM answered 503".to_owned())
    );
    assert!(matches!(outcome(429, ""), Outcome::Unavailable(_)));
    assert!(matches!(outcome(400, ""), Outcome::Failed(_)));
    // Google's words are kept on one visible line, and short.
    let Outcome::Unavailable(why) = outcome(
        500,
        &fcm_error(500, "INTERNAL", &format!("a\nb\u{202E}{}", "x".repeat(500))),
    ) else {
        panic!()
    };
    assert!(why.starts_with("FCM answered 500 INTERNAL: a b"), "{why}");
    assert!(!why.contains(['\n', '\u{202E}']));
    assert_eq!(why.chars().count(), MAX_REASON_CHARS + 1);
}

fn job(device: &str, seq: i64) -> Job {
    Job {
        decision_is_current: None,
        device: device.to_owned(),
        person: "alice@example.com".to_owned(),
        token: format!("token-{device}"),
        push_key: test_push_key(),
        seq,
        preview: br#"{"agent":"lab/main","conversation":"c-1","text":"hi"}"#.to_vec(),
    }
}

#[test]
fn a_push_carries_strings_alone_and_a_preview_only_its_device_opens() {
    let push = payload("mac", &job("d-1", 42)).unwrap();
    assert_eq!(
        push.request("token-1"),
        serde_json::json!({"message": {
            "token": "token-1",
            "data": {"v": "1", "host": "mac", "seq": "42", "preview": push.preview},
            "android": {"priority": "HIGH"},
        }})
    );
    let sealed = URL_SAFE_NO_PAD.decode(&push.preview).unwrap();
    // Every preview is the same size, whatever its text.
    assert_eq!(
        sealed.len(),
        URL_SAFE_NO_PAD
            .decode(
                payload(
                    "mac",
                    &Job {
                        preview: vec![b'x'; 900],
                        ..job("d-1", 42)
                    }
                )
                .unwrap()
                .preview
            )
            .unwrap()
            .len()
    );
    let fields = PushFields {
        host: "mac",
        seq: 42,
    };
    assert_eq!(
        open(&test_push_key(), &fields, &sealed).unwrap(),
        job("d-1", 42).preview
    );
    assert!(open(&crate::ids::random_bytes(32).unwrap(), &fields, &sealed).is_err());
    assert!(
        open(
            &test_push_key(),
            &PushFields {
                host: "mac",
                seq: 43
            },
            &sealed
        )
        .is_err()
    );
}

/// A push service that answers from a list and records what it was given.
struct Fake {
    answers: Arc<Mutex<Vec<Option<Outcome>>>>,
    sent: Arc<Mutex<Vec<(String, i64)>>>,
}

impl PushService for Fake {
    fn send(&mut self, token: &str, payload: &Payload) -> Option<Outcome> {
        self.sent
            .lock()
            .unwrap()
            .push((token.to_owned(), payload.seq));
        let mut answers = self.answers.lock().unwrap();
        if answers.is_empty() {
            Some(Outcome::Sent)
        } else {
            answers.remove(0)
        }
    }
}

#[test]
fn push_worker_has_a_descriptive_name_and_sends_normally() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store.add_device(&device("d-1")).unwrap();
    let (observed_name, observed_token) = std::sync::mpsc::channel();
    struct NamedFake {
        observed: std::sync::mpsc::Sender<(Option<String>, String)>,
    }
    impl PushService for NamedFake {
        fn send(&mut self, token: &str, _: &Payload) -> Option<Outcome> {
            let name = std::thread::current().name().map(str::to_owned);
            let _ = self.observed.send((name, token.to_owned()));
            Some(Outcome::Sent)
        }
    }
    let pusher = Pusher::start(
        Box::new(NamedFake {
            observed: observed_name,
        }),
        "mac".to_owned(),
        path,
    );
    pusher.push(job("d-1", 1));
    assert_eq!(
        observed_token.recv_timeout(Duration::from_secs(2)).unwrap(),
        (Some("push-worker".to_owned()), "token-d-1".to_owned())
    );
}

#[test]
fn batched_chat_preserves_each_decisions_pre_transport_check() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store.add_device(&device("d-1")).unwrap();
    store.add_device(&device("d-2")).unwrap();
    for chat_first in [false, true] {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let checks = Arc::new(Mutex::new(Vec::new()));
        let decision = |seq, current| {
            let checks = Arc::clone(&checks);
            Job {
                decision_is_current: Some(Box::new(move || {
                    checks.lock().unwrap().push(seq);
                    current
                })),
                ..job("d-1", seq)
            }
        };
        let (sender, receiver) = channel();
        let mut jobs = vec![decision(1, false), job("d-1", 2), decision(3, true)];
        if chat_first {
            jobs.swap(0, 1);
        }
        jobs.extend([job("d-1", 4), job("d-2", 5)]);
        for job in jobs {
            sender.send(job).unwrap();
        }
        drop(sender);
        work(
            receiver,
            Box::new(Fake {
                answers: Arc::new(Mutex::new(Vec::new())),
                sent: Arc::clone(&sent),
            }),
            "mac",
            &path,
            &RETRY_AFTER,
        );
        assert_eq!(*checks.lock().unwrap(), [1, 3]);
        let mut sent = sent.lock().unwrap().clone();
        sent.sort_unstable();
        assert_eq!(
            sent,
            [
                ("token-d-1".into(), 3),
                ("token-d-1".into(), 4),
                ("token-d-2".into(), 5)
            ]
        );
    }
}

#[test]
fn messages_are_coalesced_per_conversation_and_needs_you_never() {
    let said = |conversation: &str, seq| Job {
        preview: format!(r#"{{"agent":"lab/main","conversation":"{conversation}","text":"hi"}}"#)
            .into_bytes(),
        ..job("d-1", seq)
    };
    let asked = |seq| Job {
        decision_is_current: Some(Box::new(|| true)),
        ..said("c-1", seq)
    };
    let kept = batch([
        asked(1),
        said("c-1", 2),
        said("c-2", 3),
        asked(4),
        said("c-1", 5),
    ]);
    assert_eq!(
        kept.iter().map(|job| job.seq).collect::<Vec<_>>(),
        [1, 4, 3, 5]
    );
}

/// Runs a worker over `jobs` until `count` sends were tried, then a little
/// longer; what it tried, by `seq`.
fn tried(jobs: Vec<Job>, answers: Vec<Outcome>, count: usize) -> Vec<i64> {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app.db");
    Store::open(&path)
        .unwrap()
        .add_device(&device("d-1"))
        .unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let service = Box::new(Fake {
        answers: Arc::new(Mutex::new(answers.into_iter().map(Some).collect())),
        sent: Arc::clone(&sent),
    });
    let (sender, receiver) = channel();
    let worker = std::thread::spawn(move || {
        work(
            receiver,
            service,
            "mac",
            &path,
            &[Duration::from_millis(300); 2],
        )
    });
    for job in jobs {
        sender.send(job).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(eventually(|| sent.lock().unwrap().len() >= count));
    std::thread::sleep(Duration::from_millis(600));
    drop(sender);
    worker.join().unwrap();
    sent.lock().unwrap().iter().map(|(_, seq)| *seq).collect()
}

fn asking(seq: i64, current: impl Fn() -> bool + Send + 'static) -> Job {
    Job {
        decision_is_current: Some(Box::new(current)),
        ..job("d-1", seq)
    }
}

fn busy() -> Outcome {
    Outcome::Unavailable("FCM answered 503".to_owned())
}

#[test]
fn a_needs_you_push_is_tried_again_and_holds_no_other_back() {
    assert_eq!(
        tried(vec![asking(1, || true), job("d-1", 2)], vec![busy()], 3),
        [1, 2, 1]
    );
}

#[test]
fn a_push_is_tried_again_a_bounded_number_of_times() {
    assert_eq!(
        tried(
            vec![asking(1, || true)],
            vec![busy(), busy(), busy(), busy()],
            3
        ),
        [1, 1, 1]
    );
}

#[test]
fn a_refusal_and_an_ordinary_message_are_not_tried_again() {
    let refused = Outcome::Failed("FCM answered 400".to_owned());
    assert_eq!(tried(vec![asking(1, || true)], vec![refused], 1), [1]);
    assert_eq!(tried(vec![job("d-1", 1)], vec![busy()], 1), [1]);
}

#[test]
fn a_push_no_longer_needed_is_not_tried_again() {
    let asked = std::sync::atomic::AtomicBool::new(false);
    let once = move || !asked.swap(true, Ordering::Relaxed);
    assert_eq!(tried(vec![asking(1, once)], vec![busy()], 1), [1]);
}

/// The Android app's handling of a push, as enclos-app has it
/// (`android/app/src/main/kotlin/io/github/victorbonnet/enclos/Push.kt`:
/// `Push.preview`, `Push.decide`, `Push.seen`; `PushService.kt`:
/// `Notifier.received`). It opens the preview under the push's own `host`
/// and `seq`; shows a `held_decision_reminder` whatever its `seq`; drops a
/// preview without `agent` or `conversation`; otherwise drops a `seq` not
/// newer than the last it showed in the preview's conversation, and keeps
/// each it shows as that conversation's last. A synthetic stand-in, written
/// from that code: no app build, phone or FCM is involved.
#[derive(Default)]
struct App {
    last_shown: HashMap<String, i64>,
    /// What it showed: conversation, `seq`, text.
    shown: Vec<(String, i64, String)>,
}

impl App {
    /// Whether it shows `payload`.
    fn receive(&mut self, payload: &Payload) -> bool {
        let sealed = URL_SAFE_NO_PAD.decode(&payload.preview).unwrap();
        let fields = PushFields {
            host: &payload.host,
            seq: payload.seq,
        };
        let plain = open(&test_push_key(), &fields, &sealed).expect("opens under its own seq");
        let preview: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        let text = preview["text"].as_str().unwrap_or_default().to_owned();
        if preview["kind"] == "held_decision_reminder" {
            self.shown.push((String::new(), payload.seq, text));
            return true;
        }
        let nonempty = |field: &str| preview[field].as_str().filter(|s| !s.is_empty());
        let (Some(_), Some(conversation)) = (nonempty("agent"), nonempty("conversation")) else {
            return false;
        };
        if self
            .last_shown
            .get(conversation)
            .is_some_and(|last| payload.seq <= *last)
        {
            return false;
        }
        self.last_shown.insert(conversation.to_owned(), payload.seq);
        self.shown
            .push((conversation.to_owned(), payload.seq, text));
        true
    }
}

/// A push service that answers from a list, then `Sent`, and keeps each
/// payload it was given, with the token it went to.
struct Recorder {
    answers: Vec<Outcome>,
    given: Arc<Mutex<Vec<(String, Payload)>>>,
}

impl PushService for Recorder {
    fn send(&mut self, token: &str, payload: &Payload) -> Option<Outcome> {
        self.given
            .lock()
            .unwrap()
            .push((token.to_owned(), payload.clone()));
        Some(if self.answers.is_empty() {
            Outcome::Sent
        } else {
            self.answers.remove(0)
        })
    }
}

fn preview(kind: &str, conversation: &str, text: &str) -> Vec<u8> {
    serde_json::json!({"kind": kind, "agent": "lab/main", "conversation": conversation, "text": text})
        .to_string()
        .into_bytes()
}

fn question(seq: i64, current: impl Fn() -> bool + Send + 'static) -> Job {
    Job {
        preview: preview("question", "c-1", "Needs you: deploy now?"),
        ..asking(seq, current)
    }
}

fn message(seq: i64) -> Job {
    Job {
        preview: preview("message", "c-1", "build done"),
        ..job("d-1", seq)
    }
}

/// Runs a worker that answers `answers` and retries after 200 ms, handing
/// it each of `steps` once `after` payloads were given; what it was given.
fn given(steps: Vec<(usize, Job)>, answers: Vec<Outcome>) -> Vec<Payload> {
    given_to(&[device("d-1"), device("d-2")], steps, answers)
        .into_iter()
        .map(|(_, payload)| payload)
        .collect()
}

/// [`given`], with `devices` paired: each payload, and the token it went to.
fn given_to(
    devices: &[Device],
    steps: Vec<(usize, Job)>,
    answers: Vec<Outcome>,
) -> Vec<(String, Payload)> {
    given_to_until(devices, steps, answers, || true)
}

/// [`given_to`], which also waits, up to 10 s, until `done` before it waits
/// as long as [`given_to`] does: for a step the worker takes after the last
/// payload, such as a retry it asks about and does not send, which no fixed
/// wait is sure to outlast.
fn given_to_until(
    devices: &[Device],
    steps: Vec<(usize, Job)>,
    answers: Vec<Outcome>,
    done: impl Fn() -> bool,
) -> Vec<(String, Payload)> {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app.db");
    let store = Store::open(&path).unwrap();
    for device in devices {
        store.add_device(device).unwrap();
    }
    let given = Arc::new(Mutex::new(Vec::new()));
    let service = Box::new(Recorder {
        answers,
        given: Arc::clone(&given),
    });
    let (sender, receiver) = channel();
    let worker = std::thread::spawn(move || {
        work(
            receiver,
            service,
            "mac",
            &path,
            &[Duration::from_millis(200); 2],
        )
    });
    for (after, job) in steps {
        assert!(eventually(|| given.lock().unwrap().len() >= after));
        sender.send(job).unwrap();
    }
    assert!(eventually(&done), "the worker did not finish within 10 s");
    std::thread::sleep(Duration::from_millis(600));
    drop(sender);
    worker.join().unwrap();
    given.lock().unwrap().clone()
}

#[test]
fn a_decision_retried_after_a_newer_message_of_its_conversation_is_still_shown() {
    let started = crate::bridge::store::now();
    // The question's push fails in passing; a newer message of its
    // conversation goes through before it is tried again; that message is
    // then pushed once more.
    let given = given(
        vec![
            (0, question(10, || true)),
            (1, message(11)),
            (3, message(11)),
        ],
        vec![busy()],
    );
    assert_eq!(given.len(), 4, "{given:?}");
    let (failed, newer, retried, repeated) = (&given[0], &given[1], &given[2], &given[3]);
    assert_eq!((failed.seq, newer.seq, repeated.seq), (10, 11, 11));

    let mut app = App::default();
    // FCM delivered nothing of the failed attempt.
    assert!(app.receive(newer), "the newer ordinary message is shown");
    // As it was, the retry would have been dropped as already seen.
    assert!(
        !App {
            last_shown: app.last_shown.clone(),
            shown: Vec::new()
        }
        .receive(failed)
    );
    assert!(app.receive(retried), "the decision's retry is shown");
    assert!(!app.receive(repeated), "the repeated message is not");
    assert_eq!(
        app.shown,
        [
            ("c-1".to_owned(), 11, "build done".to_owned()),
            (
                "needs_you".to_owned(),
                retried.seq,
                "Needs you: deploy now?".to_owned()
            ),
        ]
    );
    assert!(retried.seq >= started, "{}", retried.seq);
    // The message's conversation is left to its messages.
    assert_eq!(app.last_shown["c-1"], 11);
}

#[test]
fn a_decision_retried_with_nothing_newer_keeps_its_conversation_and_is_shown_once() {
    let given = given(vec![(0, question(10, || true))], vec![busy()]);
    assert_eq!(
        given.iter().map(|p| p.seq).collect::<Vec<_>>(),
        [10, 10],
        "the same push, tried again"
    );
    // Its first attempt was not confirmed, yet reached the phone.
    let mut app = App::default();
    assert!(app.receive(&given[0]));
    assert!(!app.receive(&given[1]));
    assert_eq!(app.last_shown["c-1"], 10);
}

#[test]
fn a_decision_retry_still_checks_it_is_current_and_paired() {
    // No longer current by its retry: not sent, however readdressed.
    let asked = std::sync::atomic::AtomicBool::new(false);
    let once = move || !asked.swap(true, Ordering::Relaxed);
    let given = given(
        vec![(0, question(10, once)), (1, message(11))],
        vec![busy()],
    );
    assert_eq!(given.iter().map(|p| p.seq).collect::<Vec<_>>(), [10, 11]);
    // For a device unpaired meanwhile: nothing.
    let gone = Job {
        device: "d-9".to_owned(),
        token: "token-d-9".to_owned(),
        ..question(12, || true)
    };
    assert!(self::given(vec![(0, gone)], Vec::new()).is_empty());
}

/// The fixture of a decision's retry, which the app's tests read too: what
/// this worker hands the push service, in order, in one synthetic scenario,
/// as FCM's data and each preview's plaintext. Made by
/// [`write_the_decision_retry_fixture`]; [`the_decision_retry_fixture_is_what_the_bridge_pushes`]
/// keeps it so.
const DECISION_RETRY_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/crates/enclos-protocol/tests/fixtures/push/decision_retry.json"
);

/// The fixture's devices, and the byte each one's synthetic 32-byte push key
/// repeats. The app is paired as `d-1`.
const FIXTURE_KEYS: [(&str, u8); 2] = [("d-1", 7), ("d-2", 9)];

fn fixture_key(device: &str) -> Vec<u8> {
    let (_, byte) = FIXTURE_KEYS.iter().find(|(id, _)| *id == device).unwrap();
    vec![*byte; 32]
}

/// Each push of the scenario: what it is, what the push service answers, and
/// what the app paired as `d-1` is to do with it when it receives the
/// delivered ones in this order (`undelivered`: FCM took none of it). The
/// last column is the contract the app's own test holds its client to: it is
/// not worked out here.
const RETRY_STEPS: [(&str, &str, &str); 6] = [
    ("a question's push fails in passing", "503", "undelivered"),
    (
        "a newer message of its conversation goes through",
        "200",
        "shown",
    ),
    ("the question is tried again", "200", "shown"),
    ("the same message is pushed once more", "200", "dropped"),
    ("a question pushed to another device", "200", "unopened"),
    (
        "a second question's push fails in passing",
        "503",
        "undelivered",
    ),
];

/// What the scenario pushes nothing for, checked by its pushes' count (and,
/// for the settled question, that its retry was asked about).
const NOT_PUSHED: [&str; 2] = [
    "the second question again: it was settled before its retry",
    "a question for a device no longer paired",
];

/// Runs the scenario through the worker: when it started, and each payload
/// handed to the push service with the device it went to.
fn decision_retry_pushes() -> (i64, Vec<(String, Payload)>) {
    let started = crate::bridge::store::now();
    let to = |device: &str, job: Job| Job {
        device: device.to_owned(),
        token: format!("token-{device}"),
        push_key: fixture_key(device),
        ..job
    };
    // Current at its first attempt, settled by its retry.
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let until_settled = {
        let asked = Arc::clone(&asked);
        move || asked.fetch_add(1, Ordering::Relaxed) == 0
    };
    let steps = vec![
        (0, to("d-1", question(10, || true))),
        (1, to("d-1", message(11))),
        (3, to("d-1", message(11))),
        (
            4,
            Job {
                preview: preview("question", "c-2", "Needs you: merge it?"),
                ..to("d-2", asking(12, || true))
            },
        ),
        (5, to("d-1", question(13, until_settled))),
        (
            6,
            Job {
                device: "d-9".to_owned(),
                token: "token-d-9".to_owned(),
                ..question(14, || true)
            },
        ),
    ];
    let answers = RETRY_STEPS
        .iter()
        .map(|(_, fcm, _)| if *fcm == "503" { busy() } else { Outcome::Sent })
        .collect();
    let devices: Vec<Device> = FIXTURE_KEYS
        .iter()
        .map(|(id, _)| Device {
            push_key: fixture_key(id),
            ..device(id)
        })
        .collect();
    // The settled question's retry pushes nothing: wait until it is asked
    // about, however late, as a worker that stops first never asks.
    let retried = || asked.load(Ordering::Relaxed) >= 2;
    let pushes = given_to_until(&devices, steps, answers, retried)
        .into_iter()
        .map(|(token, payload)| (token.trim_start_matches("token-").to_owned(), payload))
        .collect();
    // Its retry was tried and refused as settled, not never made.
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the second question is asked about before each attempt"
    );
    (started, pushes)
}

fn opened(device: &str, host: &str, seq: i64, preview: &str) -> String {
    let sealed = URL_SAFE_NO_PAD.decode(preview).unwrap();
    let plain = open(&fixture_key(device), &PushFields { host, seq }, &sealed).unwrap();
    String::from_utf8(plain).unwrap()
}

/// The fixture's own account of its fields, kept as it is written.
const FIXTURE_ABOUT: &str = "Synthetic: no real key, token or person. What the bridge's push \
    worker handed the push service, in order, in src/bridge/push_tests.rs's decision retry \
    scenario. `data` is FCM's data as the app receives it; `opened`, the preview's plaintext, \
    which `data.preview` seals for `device` under its push key (32 bytes of \
    `push_keys[device]`), bound to `data.host` and `data.seq`. `app` is what the app paired as \
    `app` does with each push it receives in this order: `shown`, `dropped` (already shown), \
    `unopened` (no paired host's key opens it), or `undelivered` (FCM answered 503 and took \
    none of it). The first `undelivered` push is also what a bridge without the retry fix \
    tried again unchanged, which the app drops after the newer message of its conversation; \
    the second is retried by no bridge, as its question was settled first. `made_at` is when \
    the scenario started: a push under `needs_you` has a `seq` no earlier.";

#[test]
#[ignore = "writes the decision retry fixture: run it on purpose, then commit the file"]
fn write_the_decision_retry_fixture() {
    let (made_at, pushes) = decision_retry_pushes();
    assert_eq!(pushes.len(), RETRY_STEPS.len(), "{pushes:?}");
    let pushes: Vec<serde_json::Value> = pushes
        .iter()
        .zip(RETRY_STEPS)
        .map(|((device, payload), (step, fcm, app))| {
            serde_json::json!({
                "step": step,
                "device": device,
                "fcm": fcm,
                "app": app,
                "data": payload.request(&format!("token-{device}"))["message"]["data"],
                "opened": opened(device, &payload.host, payload.seq, &payload.preview),
            })
        })
        .collect();
    let fixture = serde_json::json!({
        "about": FIXTURE_ABOUT,
        "host": "mac",
        "made_at": made_at,
        "push_keys": FIXTURE_KEYS.iter().map(|(id, byte)| (id.to_string(), *byte)).collect::<std::collections::BTreeMap<_, _>>(),
        "app": "d-1",
        "pushes": pushes,
        "not_pushed": NOT_PUSHED,
    });
    let path = Path::new(DECISION_RETRY_FIXTURE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
}

#[test]
fn the_decision_retry_fixture_is_what_the_bridge_pushes() {
    let text = std::fs::read_to_string(DECISION_RETRY_FIXTURE)
        .expect("the decision retry fixture is committed");
    let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        fixture.as_object().unwrap().keys().collect::<Vec<_>>(),
        [
            "about",
            "app",
            "host",
            "made_at",
            "not_pushed",
            "push_keys",
            "pushes"
        ]
    );
    assert_eq!(fixture["about"], FIXTURE_ABOUT);
    assert_eq!(fixture["host"], "mac");
    assert_eq!(fixture["app"], "d-1");
    assert_eq!(
        fixture["push_keys"].as_object().unwrap().len(),
        FIXTURE_KEYS.len()
    );
    for (id, byte) in FIXTURE_KEYS {
        assert_eq!(fixture["push_keys"][id], byte, "{id}");
    }
    assert_eq!(fixture["not_pushed"], serde_json::json!(NOT_PUSHED));
    let made_at = fixture["made_at"].as_i64().unwrap();
    let committed = fixture["pushes"].as_array().unwrap();

    let (started, pushes) = decision_retry_pushes();
    assert_eq!(pushes.len(), committed.len(), "{pushes:?}");
    assert_eq!(pushes.len(), RETRY_STEPS.len());
    let in_topic = |opened: &str| {
        serde_json::from_str::<serde_json::Value>(opened).unwrap()["conversation"] == NEEDS_YOU
    };
    for (at, (((device, payload), push), (step, fcm, app))) in
        pushes.iter().zip(committed).zip(RETRY_STEPS).enumerate()
    {
        let said = format!("push {at}, {step}");
        assert_eq!(
            push.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["app", "data", "device", "fcm", "opened", "step"],
            "{said}"
        );
        assert_eq!(push["step"], step, "{said}");
        assert_eq!(push["fcm"], fcm, "{said}");
        assert_eq!(push["app"], app, "{said}");
        assert_eq!(push["device"], device.as_str(), "{said}");
        let data = &push["data"];
        assert_eq!(
            data.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["host", "preview", "seq", "v"],
            "{said}"
        );
        assert_eq!(data["v"], enclos_protocol::VERSION.to_string(), "{said}");
        assert_eq!(data["host"], payload.host.as_str(), "{said}");
        let seq: i64 = data["seq"].as_str().unwrap().parse().unwrap();
        // The committed preview opens for its device, host and seq alone.
        let text = push["opened"].as_str().unwrap();
        let preview = data["preview"].as_str().unwrap();
        assert_eq!(opened(device, "mac", seq, preview), text, "{said}");
        let sealed = URL_SAFE_NO_PAD.decode(preview).unwrap();
        let other = FIXTURE_KEYS.iter().find(|(id, _)| id != device).unwrap().0;
        for (key, host, seq) in [
            (fixture_key(other), "mac", seq),
            (fixture_key(device), "mini", seq),
            (fixture_key(device), "mac", seq + 1),
        ] {
            assert!(
                open(&key, &PushFields { host, seq }, &sealed).is_err(),
                "{said}"
            );
        }
        // The bridge seals the same preview, under the same `seq` but for
        // one numbered by the time.
        assert_eq!(
            opened(device, &payload.host, payload.seq, &payload.preview),
            text,
            "{said}"
        );
        if in_topic(text) {
            assert!(seq >= made_at, "{said}: {seq}");
            assert!(payload.seq >= started, "{said}: {}", payload.seq);
        } else {
            assert_eq!(seq, payload.seq, "{said}");
        }
    }
}

#[test]
fn only_a_needs_you_push_about_an_item_of_a_conversation_is_readdressed() {
    let now = 1_800_000_000;
    let pushed: Pushed = [
        (("d-1".to_owned(), "c-1".to_owned()), 11),
        (("d-2".to_owned(), "c-2".to_owned()), 50),
    ]
    .into();
    let after = |mut job: Job| {
        readdress(&mut job, &pushed, now);
        let preview: serde_json::Value = serde_json::from_slice(&job.preview).unwrap();
        (
            job.seq,
            preview["conversation"].as_str().unwrap_or("").to_owned(),
        )
    };
    let moved = (now, "needs_you".to_owned());
    let kept = |seq| (seq, "c-1".to_owned());
    for kind in ["question", "runtime_approval", "held_task"] {
        let job = Job {
            preview: preview(kind, "c-1", "Needs you: x"),
            ..asking(10, || true)
        };
        assert_eq!(after(job), moved, "{kind}");
    }
    // Not newer than itself, or another device's.
    assert_eq!(after(question(11, || true)), kept(11));
    assert_eq!(
        after(Job {
            device: "d-2".to_owned(),
            ..question(10, || true)
        }),
        kept(10)
    );
    // An ordinary message, and a topic's preview, are left as they are.
    assert_eq!(
        after(Job {
            seq: 10,
            ..message(11)
        }),
        kept(10)
    );
    for kind in ["needs_you", "policy_request"] {
        let job = Job {
            preview: preview(kind, "c-1", "Needs you: x"),
            ..asking(10, || true)
        };
        assert_eq!(after(job), kept(10), "{kind}");
    }
    let reminder = Job {
        preview: br#"{"kind":"held_decision_reminder","text":"A decision is waiting."}"#.to_vec(),
        ..asking(10, || true)
    };
    assert_eq!(after(reminder).0, 10);
    // Numbered after every push of the topic to the device.
    let topic: Pushed = [
        (("d-1".to_owned(), "c-1".to_owned()), 11),
        (("d-1".to_owned(), "needs_you".to_owned()), now + 5),
    ]
    .into();
    let mut job = question(10, || true);
    readdress(&mut job, &topic, now);
    assert_eq!(job.seq, now + 6);
}

fn device(id: &str) -> Device {
    Device {
        id: id.to_owned(),
        name: "Pixel".to_owned(),
        person: "alice@example.com".to_owned(),
        noise_key: id.as_bytes().to_vec(),
        device_key: vec![2; 32],
        push_key: test_push_key(),
        push_token: Some(format!("token-{id}")),
        paired: 1,
        seen: None,
        node: None,
    }
}

fn eventually(mut done: impl FnMut() -> bool) -> bool {
    // Up to 10 s: each outcome opens the database to be recorded.
    for _ in 0..1_000 {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn the_worker_records_each_outcome_with_its_device_and_logs_changes_once() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store.add_device(&device("d-1")).unwrap();
    let failed = Outcome::Failed("FCM answered 503".to_owned());
    let answers = Arc::new(Mutex::new(vec![
        Some(failed.clone()),
        Some(failed.clone()),
        Some(Outcome::Sent),
        // No key: nothing is recorded.
        None,
        Some(Outcome::Unregistered),
    ]));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let pusher = Pusher::start(
        Box::new(Fake {
            answers: Arc::clone(&answers),
            sent: Arc::clone(&sent),
        }),
        "mac".to_owned(),
        path.clone(),
    );
    let events = |store: &Store| -> Vec<String> {
        store
            .log_lines(100)
            .unwrap()
            .into_iter()
            .map(|l| l.event)
            .collect()
    };
    let step = |seq: i64, done: &dyn Fn() -> bool| {
        pusher.push(job("d-1", seq));
        assert!(
            eventually(|| sent.lock().unwrap().len() as i64 >= seq && done()),
            "{seq}"
        );
    };
    step(1, &|| store.push_failure("d-1").unwrap().is_some());
    assert_eq!(
        store.push_failure("d-1").unwrap().as_deref(),
        Some("FCM answered 503")
    );
    step(2, &|| true);
    step(3, &|| store.push_failure("d-1").unwrap().is_none());
    step(4, &|| true);
    step(5, &|| {
        store.device("d-1").unwrap().unwrap().push_token.is_none()
    });
    // One line when it started failing, one when it worked again, one when
    // the token was dropped; none for the second failure alike.
    assert!(eventually(|| events(&store).len() == 3));
    assert_eq!(
        events(&store),
        ["push failed", "push working", "push token dropped"]
    );
}

#[test]
fn a_token_the_device_replaced_meanwhile_is_not_dropped() {
    let folder = tempfile::tempdir().unwrap();
    let store = Store::open(&folder.path().join("app.db")).unwrap();
    store.add_device(&device("d-1")).unwrap();
    store.set_push_token("d-1", "token-new").unwrap();
    assert!(!store.drop_push_token("d-1", "token-d-1").unwrap());
    assert_eq!(
        store.device("d-1").unwrap().unwrap().push_token.as_deref(),
        Some("token-new")
    );
}

#[test]
fn the_same_token_given_again_keeps_why_it_failed_and_a_new_one_clears_it() {
    let folder = tempfile::tempdir().unwrap();
    let store = Store::open(&folder.path().join("app.db")).unwrap();
    store.add_device(&device("d-1")).unwrap();
    store
        .set_push_failure("d-1", Some("FCM answered 503"))
        .unwrap();
    store.set_push_token("d-1", "token-d-1").unwrap();
    assert_eq!(
        store.push_failure("d-1").unwrap().as_deref(),
        Some("FCM answered 503")
    );
    store.set_push_token("d-1", "token-new").unwrap();
    assert_eq!(store.push_failure("d-1").unwrap(), None);
}

#[test]
fn pushes_waiting_together_go_once_per_device_the_newest_each_to_devices_still_paired() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store.add_device(&device("d-1")).unwrap();
    store.add_device(&device("d-2")).unwrap();
    // Paired again with another token while its push waited.
    store.add_device(&device("d-3")).unwrap();
    store.set_push_token("d-3", "token-new").unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (jobs, waiting) = channel();
    // d-4 was unpaired while its push waited.
    for (d, seq) in [
        ("d-1", 3),
        ("d-2", 1),
        ("d-1", 5),
        ("d-1", 4),
        ("d-3", 6),
        ("d-4", 7),
    ] {
        jobs.send(job(d, seq)).unwrap();
    }
    drop(jobs);
    work(
        waiting,
        Box::new(Fake {
            answers: Arc::default(),
            sent: Arc::clone(&sent),
        }),
        "mac",
        &path,
        &RETRY_AFTER,
    );
    let mut sent = sent.lock().unwrap().clone();
    sent.sort();
    assert_eq!(
        sent,
        [("token-d-1".to_owned(), 5), ("token-d-2".to_owned(), 1)]
    );
}

#[test]
fn a_running_bridge_takes_a_key_given_replaced_or_removed_without_a_restart() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app-push-key.json");
    let mut fcm = Fcm::new(path.clone());
    // No key: push is off, and nothing is tried.
    assert!(fcm.current_key().unwrap().is_none());
    assert!(
        fcm.send("token", &payload("mac", &job("d-1", 1)).unwrap())
            .is_none()
    );
    write_key(&path, &key_json(pem())).unwrap();
    assert_eq!(fcm.current_key().unwrap().unwrap().project(), "enclos-test");
    write_key(&path, &with("project_id", "enclos-other".into())).unwrap();
    assert_eq!(
        fcm.current_key().unwrap().unwrap().project(),
        "enclos-other"
    );
    remove_key(&path).unwrap();
    assert!(fcm.current_key().unwrap().is_none());
    // A file that is no key is a failure to show, not push turned off.
    std::fs::write(&path, b"{}").unwrap();
    assert!(fcm.current_key().is_err());
}

/// A stand-in for Google's token endpoint and FCM over plain HTTP: it
/// answers each request with the next of `answers`, then stops listening,
/// and keeps what it was asked: each request's path and `Authorization`.
struct Google {
    base: String,
    asked: Arc<Mutex<Vec<(String, String)>>>,
}

fn google(answers: Vec<(u16, String)>) -> Google {
    use std::io::{BufRead as _, Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    std::thread::spawn(move || {
        for ((status, body), stream) in answers.into_iter().zip(listener.incoming()) {
            let mut stream = stream.unwrap();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let (mut authorization, mut length) = (String::new(), 0);
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                let Some((name, value)) = header.trim_end().split_once(':') else {
                    break;
                };
                match name.to_ascii_lowercase().as_str() {
                    "authorization" => authorization = value.trim().to_owned(),
                    "content-length" => length = value.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let mut request = vec![0; length];
            reader.read_exact(&mut request).unwrap();
            kept.lock().unwrap().push((path, authorization));
            write!(
                stream,
                "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    Google { base, asked }
}

fn access(token: &str) -> (u16, String) {
    (
        200,
        serde_json::json!({"access_token": token, "expires_in": 3600, "token_type": "Bearer"})
            .to_string(),
    )
}

fn sent() -> (u16, String) {
    (
        200,
        r#"{"name":"projects/enclos-test/messages/1"}"#.to_owned(),
    )
}

fn unauthenticated() -> (u16, String) {
    (
        401,
        r#"{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}"#
            .to_owned(),
    )
}

const SEND: &str = "/projects/enclos-test/messages:send";

fn asked(google: &Google) -> Vec<(String, String)> {
    google.asked.lock().unwrap().clone()
}

fn pair(path: &str, authorization: &str) -> (String, String) {
    (path.to_owned(), authorization.to_owned())
}

#[test]
fn an_access_token_is_asked_once_used_until_its_end_and_dropped_with_its_key() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app-push-key.json");
    write_key(&path, &key_json(pem())).unwrap();
    let google = google(vec![access("a-1"), sent(), sent(), access("a-2"), sent()]);
    let mut fcm = Fcm::at(path.clone(), &google.base);
    let push = payload("mac", &job("d-1", 1)).unwrap();
    assert_eq!(fcm.send("t", &push), Some(Outcome::Sent));
    assert_eq!(fcm.send("t", &push), Some(Outcome::Sent));
    assert_eq!(
        asked(&google),
        [
            pair("/token", ""),
            pair(SEND, "Bearer a-1"),
            pair(SEND, "Bearer a-1")
        ]
    );
    // Another key: its own access token, for its own project.
    write_key(&path, &with("project_id", "enclos-other".into())).unwrap();
    assert_eq!(fcm.send("t", &push), Some(Outcome::Sent));
    assert_eq!(
        asked(&google)[3..],
        [
            pair("/token", ""),
            pair("/projects/enclos-other/messages:send", "Bearer a-2")
        ]
    );
}

#[test]
fn a_refused_access_token_is_replaced_once_and_only_once() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app-push-key.json");
    write_key(&path, &key_json(pem())).unwrap();
    let push = payload("mac", &job("d-1", 1)).unwrap();

    let google_once = google(vec![
        access("a-1"),
        unauthenticated(),
        access("a-2"),
        sent(),
    ]);
    let mut fcm = Fcm::at(path.clone(), &google_once.base);
    assert_eq!(fcm.send("t", &push), Some(Outcome::Sent));
    assert_eq!(
        asked(&google_once),
        [
            pair("/token", ""),
            pair(SEND, "Bearer a-1"),
            pair("/token", ""),
            pair(SEND, "Bearer a-2")
        ]
    );

    let google_twice = google(vec![
        access("a-1"),
        unauthenticated(),
        access("a-2"),
        unauthenticated(),
    ]);
    let mut fcm = Fcm::at(path, &google_twice.base);
    let Some(Outcome::Failed(why)) = fcm.send("t", &push) else {
        panic!()
    };
    assert!(why.starts_with("FCM answered 401 UNAUTHENTICATED"), "{why}");
    // Not a third time.
    assert_eq!(asked(&google_twice).len(), 4);
}

#[test]
fn a_token_endpoint_that_is_unavailable_is_not_a_refused_key() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("app-push-key.json");
    write_key(&path, &key_json(pem())).unwrap();
    let push = payload("mac", &job("d-1", 1)).unwrap();
    let google = google(vec![
        (503, "<html>unavailable</html>".to_owned()),
        (
            400,
            r#"{"error":"invalid_grant","error_description":"Invalid JWT Signature."}"#.to_owned(),
        ),
        (200, "{}".to_owned()),
    ]);
    let mut fcm = Fcm::at(path, &google.base);
    assert_eq!(
        fcm.send("t", &push),
        Some(Outcome::Unavailable(
            "Google's token endpoint is unavailable (503)".to_owned()
        ))
    );
    let failed = |fcm: &mut Fcm| match fcm.send("t", &push) {
        Some(Outcome::Failed(why)) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        failed(&mut fcm),
        "Google refused the push key (400): Invalid JWT Signature."
    );
    assert_eq!(failed(&mut fcm), "Google gave no access token (200)");
}

#[test]
fn fcm_tls_config_explicitly_selects_rustls_ring_provider() {
    let fcm = Fcm::new(PathBuf::from("app-push-key.json"));
    let tls = fcm.agent.config().tls_config();
    assert_eq!(tls.provider(), ureq::tls::TlsProvider::Rustls);
    assert!(matches!(
        tls.root_certs(),
        ureq::tls::RootCerts::PlatformVerifier
    ));
    let provider = tls
        .unversioned_rustls_crypto_provider()
        .as_ref()
        .expect("explicit rustls crypto provider is configured");
    let expected = rustls_ring_provider();
    assert_eq!(provider.cipher_suites, expected.cipher_suites);
    assert_eq!(format!("{provider:?}"), format!("{expected:?}"));
    assert!(
        format!("{:?}", provider.key_provider).contains("Ring"),
        "expected ring key provider, got {:?}",
        provider.key_provider
    );
    assert!(
        format!("{:?}", provider.secure_random).contains("Ring"),
        "expected ring secure random, got {:?}",
        provider.secure_random
    );
}

#[test]
fn suppressible_success_never_displaces_an_ordinary_alert() {
    let success = |conversation: &str, seq| Job {
        preview: preview(ROUTINE_SUCCESS, conversation, "Report"),
        ..job("d-1", seq)
    };
    let kept = |jobs: Vec<Job>| batch(jobs).iter().map(|job| job.seq).collect::<Vec<_>>();
    for reversed in [false, true] {
        let mut jobs = vec![message(10), message(20), success("c-1", 30)];
        if reversed {
            jobs.reverse();
        }
        assert_eq!(kept(jobs), [20]);
        // One of another conversation goes too, and so does a needs-you push.
        let mut jobs = vec![
            question(5, || true),
            message(20),
            success("c-1", 30),
            success("c-2", 40),
        ];
        if reversed {
            jobs.reverse();
        }
        assert_eq!(kept(jobs), [5, 20, 40]);
    }
    // Among successes alone, the newest.
    assert_eq!(
        kept([10, 30, 20].map(|seq| success("c-1", seq)).into()),
        [30]
    );
}

#[test]
fn an_app_that_does_not_know_a_routines_success_shows_it() {
    let success = Job {
        preview: preview(ROUTINE_SUCCESS, "c-1", "Report"),
        ..job("d-1", 7)
    };
    let mut app = App::default();
    assert!(app.receive(&payload("mac", &success).unwrap()));
    assert_eq!(app.shown, [("c-1".to_owned(), 7, "Report".to_owned())]);
}
