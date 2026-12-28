use super::*;
use crate::bridge::store::MAX_MIME_BYTES;

/// An agent's text in its own conversation, as the bridge stores it.
fn agent_text(text: &str) -> ConversationMessage {
    ConversationMessage {
        heard: None,
        voice: None,
        spoken: false,
        suggested_replies: Vec::new(),
        conversation: ConversationId::new("c-1").unwrap(),
        agent: "lab/main".to_owned(),
        from: "agent".to_owned(),
        text: text.to_owned(),
        kind: "reply".to_owned(),
        time: 0,
        seq: 0,
        question: None,
        held_task: None,
        task_event: None,
        routine: None,
        attachments: Vec::new(),
    }
}

/// Whether every piece of `message` fits the device leg as it is sent.
fn every_piece_fits(message: &ConversationMessage) -> bool {
    let id = MessageId::new("m-1").unwrap();
    pieces(&id, message).unwrap().into_iter().all(|(_, text)| {
        fits_device(&ToDevice::Message(ConversationMessage {
            text,
            seq: i64::MAX,
            ..message.clone()
        }))
    })
}

/// What a plugin may send is bounded before it is measured or stored: a
/// media type too long to be one is a plain file's, a name is cut.
#[test]
fn an_attachments_details_are_bounded_whatever_the_plugin_sends() {
    let long = OutAttachment {
        file: "a1.bin".to_owned(),
        mime: format!("a/{}", "b".repeat(70_000)),
        name: "n".repeat(70_000),
        size: 1,
    };
    let (mime, name) = stored_details(&long);
    assert_eq!(mime, "application/octet-stream");
    assert_eq!(name.chars().count(), MAX_ATTACHMENT_NAME_CHARS);
    // A plain one is kept as it was.
    assert_eq!(
        stored_details(&out("a1.png")),
        ("image/png".to_owned(), "unicorn.png".to_owned())
    );
    // At the bounds: 255 bytes of media type and 120 characters of name
    // are kept, one more is not.
    let at = |mime_bytes: usize, name_chars: usize| {
        stored_details(&OutAttachment {
            file: "a1.bin".to_owned(),
            mime: format!("a/{}", "b".repeat(mime_bytes - 2)),
            name: "n".repeat(name_chars),
            size: 1,
        })
    };
    let (mime, name) = at(MAX_MIME_BYTES, MAX_ATTACHMENT_NAME_CHARS);
    assert_eq!((mime.len(), name.chars().count()), (255, 120));
    let (mime, name) = at(MAX_MIME_BYTES + 1, MAX_ATTACHMENT_NAME_CHARS + 1);
    assert_eq!(
        (mime.as_str(), name.chars().count()),
        ("application/octet-stream", 120)
    );
}

/// A name whose cut leaves a joiner last, where it is hidden (Persian
/// names, long emoji sequences, or an agent on purpose), is taken with
/// the joiner gone: the name the bridge keeps is its own result again,
/// with no hidden character, so nothing downstream refuses it.
#[test]
fn a_name_cut_before_a_joiner_is_kept_without_it() {
    let (_dir, home, inbox, media) = folders();
    std::fs::write(inbox.join("a5.txt"), b"text").unwrap();
    let a = OutAttachment {
        name: "é\u{200D}".repeat(61) + "é",
        ..out("a5.txt")
    };
    let taken = take_attachment(&home, &media, "c-1", &a).unwrap().stored;
    assert!(!taken.name.ends_with('\u{200D}'), "{:?}", taken.name);
    assert_eq!(
        enclos_protocol::visible::stripped(&taken.name, false),
        taken.name
    );
    assert_eq!(attachment_name(&taken.name, ""), taken.name);
    assert!(taken.name.chars().count() <= MAX_ATTACHMENT_NAME_CHARS);
}

/// One message from a plugin, whatever its files' details, is stored in
/// pieces that each reach a device, and in few of them: a long media type
/// once made a message no device could be sent, and a long name split a
/// text into a piece per character.
#[test]
fn a_message_with_hostile_attachment_details_still_fits_a_device() {
    let hostile: Vec<OutAttachment> = (0..50)
        .map(|n| OutAttachment {
            file: format!("a{n}.bin"),
            mime: format!("a/{}", "b".repeat(70_000)),
            name: "\u{202e}".repeat(20_000) + &"n".repeat(70_000),
            size: 1,
        })
        .collect();
    let text = "x".repeat(1024 * 1024);
    let message = measured(&agent_text(&text), &hostile);
    assert_eq!(message.attachments.len(), MAX_ATTACHMENTS);
    assert!(every_piece_fits(&message));
    let count = pieces(&MessageId::new("m-1").unwrap(), &message)
        .unwrap()
        .len();
    assert!(count < 30, "{count} pieces for 1 MiB");
}

/// Details that leave no room for any text are refused, not split one
/// character a piece.
#[test]
fn details_that_leave_no_room_are_refused() {
    let mut message = agent_text("hello");
    message.attachments = vec![Attachment {
        id: "f".repeat(36),
        mime: "a/".to_owned() + &"b".repeat(70_000),
        name: "n".to_owned(),
        size: 1,
    }];
    assert_eq!(
        pieces(&MessageId::new("m-1").unwrap(), &message),
        Err(NO_ROOM.to_owned())
    );
}

fn out(file: &str) -> OutAttachment {
    OutAttachment {
        file: file.to_owned(),
        mime: "image/png".to_owned(),
        name: "folder/unicorn.png".to_owned(),
        size: 4,
    }
}

/// A sandbox home with the plugin's `.enclos-app/media` folder, and the
/// bridge's `app-media` beside it: `(dir, home, inbox, media)`.
fn folders() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let inbox = home.join(".enclos-app").join("media");
    std::fs::create_dir_all(&inbox).unwrap();
    let media = dir.path().join("app-media");
    (dir, home, inbox, media)
}

#[test]
fn the_sandbox_home_is_two_folders_above_the_app_socket() {
    let layout = crate::layout::Layout::at("/srv/enclos");
    assert_eq!(
        sandbox_home(&layout.agent_app_socket("lab", "main")),
        layout.sandbox_home("lab")
    );
}

/// The bridge's copies of files: in its media folder, and in `.incoming`.
fn copies(media: &Path) -> usize {
    let files = |folder: &Path| {
        std::fs::read_dir(folder).map_or(0, |entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .count()
        })
    };
    files(media) + files(&media.join(".incoming"))
}

#[test]
fn a_file_of_the_media_folder_is_moved_into_the_bridges() {
    let (_dir, home, inbox, media) = folders();
    std::fs::write(inbox.join("a1.png"), b"\x89PNG").unwrap();
    let taken = take_attachment(&home, &media, "c-1", &out("a1.png")).unwrap();
    let stored = &taken.stored;
    assert_eq!(
        (stored.size, stored.name.as_str(), stored.mime.as_str()),
        (4, "unicorn.png", "image/png")
    );
    // Copied aside until its message is stored, then kept.
    assert!(!media.join(&stored.id).exists());
    taken.keep(&media).unwrap();
    assert_eq!(std::fs::read(media.join(&stored.id)).unwrap(), b"\x89PNG");
    assert_eq!(copies(&media), 1);
    // The plugin's copy stays until the message is stored with it.
    assert!(inbox.join("a1.png").exists());
    taken.release();
    assert!(!inbox.join("a1.png").exists(), "moved, not copied");
}

#[test]
fn a_file_replaced_since_it_was_read_is_not_removed() {
    let (_dir, home, inbox, media) = folders();
    std::fs::write(inbox.join("a1.png"), b"\x89PNG").unwrap();
    let taken = take_attachment(&home, &media, "c-1", &out("a1.png")).unwrap();
    // Moved aside, not removed: Linux would give a new file its inode.
    std::fs::rename(inbox.join("a1.png"), inbox.join("read.png")).unwrap();
    std::fs::write(inbox.join("a1.png"), b"another").unwrap();
    taken.release();
    assert_eq!(std::fs::read(inbox.join("a1.png")).unwrap(), b"another");
}

#[test]
fn an_html_artefact_keeps_its_bytes_and_type_as_an_attachment() {
    let (_dir, home, inbox, media) = folders();
    let html = b"<!doctype html><meta charset=utf-8><style>h1{color:green}</style><h1>Report</h1>";
    std::fs::write(inbox.join("report.html"), html).unwrap();
    let a = OutAttachment {
        file: "report.html".into(),
        mime: "text/html".into(),
        name: "report.html".into(),
        size: html.len() as u64,
    };
    let taken = take_attachment(&home, &media, "c-1", &a).unwrap();
    taken.keep(&media).unwrap();
    let taken = taken.stored;
    assert_eq!(std::fs::read(media.join(&taken.id)).unwrap(), html);
    assert_eq!(taken.conversation, "c-1");
    let info = attachment_info(taken);
    assert_eq!(
        (info.mime.as_str(), info.name.as_str()),
        ("text/html", "report.html")
    );
    assert_eq!(info.size, html.len() as u64);
}

#[test]
fn a_link_a_path_or_a_folder_is_refused() {
    let (dir, home, inbox, media) = folders();
    std::fs::write(dir.path().join("secret"), b"host file").unwrap();
    std::os::unix::fs::symlink(dir.path().join("secret"), inbox.join("link.png")).unwrap();
    std::fs::create_dir(inbox.join("folder")).unwrap();
    for file in [
        "link.png",
        "../secret",
        "/etc/hosts",
        ".hidden",
        "folder",
        "",
    ] {
        assert!(
            take_attachment(&home, &media, "c-1", &out(file)).is_err(),
            "{file:?}"
        );
    }
    assert_eq!(
        std::fs::read(dir.path().join("secret")).unwrap(),
        b"host file"
    );
}

#[test]
fn a_link_in_place_of_the_media_folder_or_its_parent_is_refused() {
    // A host folder holding a file the sandbox must not reach.
    let dir = tempfile::tempdir().unwrap();
    let host = dir.path().join("host-ssh");
    std::fs::create_dir_all(host.join("media")).unwrap();
    std::fs::write(host.join("id_ed25519"), b"host key").unwrap();
    std::fs::write(host.join("media").join("id_ed25519"), b"host key").unwrap();
    let media = dir.path().join("app-media");
    // `media` is a link to the host folder.
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".enclos-app")).unwrap();
    std::os::unix::fs::symlink(&host, home.join(".enclos-app").join("media")).unwrap();
    // `.enclos-app` is a link to the host folder, which has a `media`.
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::os::unix::fs::symlink(&host, other.join(".enclos-app")).unwrap();
    for home in [&home, &other] {
        let refused = take_attachment(home, &media, "c-1", &out("id_ed25519"));
        assert!(refused.is_err(), "{}", home.display());
    }
    assert_eq!(std::fs::read(host.join("id_ed25519")).unwrap(), b"host key");
    assert_eq!(
        std::fs::read(host.join("media").join("id_ed25519")).unwrap(),
        b"host key"
    );
    assert!(!media.exists(), "nothing copied");
}

#[test]
fn a_file_with_another_link_to_it_is_refused() {
    let (dir, home, inbox, media) = folders();
    std::fs::write(dir.path().join("secret"), b"host file").unwrap();
    std::fs::hard_link(dir.path().join("secret"), inbox.join("a3.png")).unwrap();
    assert!(take_attachment(&home, &media, "c-1", &out("a3.png")).is_err());
    assert_eq!(
        std::fs::read(dir.path().join("secret")).unwrap(),
        b"host file"
    );
}

#[test]
fn a_named_pipe_is_refused_at_once() {
    let (_dir, home, inbox, media) = folders();
    let made = std::process::Command::new("mkfifo")
        .arg(inbox.join("a4.png"))
        .status()
        .unwrap();
    assert!(made.success());
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(take_attachment(&home, &media, "c-1", &out("a4.png")).is_err());
    });
    assert_eq!(
        result.recv_timeout(Duration::from_secs(5)),
        Ok(true),
        "refused, not waiting for a writer"
    );
}

#[test]
fn a_copy_stops_at_the_limit_and_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let to = dir.path().join("grown");
    // A source that never ends, as a file the sandbox keeps writing to.
    assert!(copy_at_most(std::io::repeat(7), &to, 1000).is_err());
    assert!(!to.exists());
    assert_eq!(copy_at_most(&b"12345"[..], &to, 5), Ok(5));
    assert_eq!(std::fs::read(&to).unwrap(), b"12345");
}

#[test]
fn a_file_name_loses_its_hidden_characters() {
    let (_dir, home, inbox, media) = folders();
    std::fs::write(inbox.join("a5.pdf"), b"%PDF").unwrap();
    let mut a = out("a5.pdf");
    a.name = "report\u{202E}fdp.exe\u{200B}".to_owned();
    assert_eq!(
        take_attachment(&home, &media, "c-1", &a)
            .unwrap()
            .stored
            .name,
        "reportfdp.exe"
    );
}

#[test]
fn a_strange_media_type_is_a_plain_file() {
    let (_dir, home, inbox, media) = folders();
    std::fs::write(inbox.join("a2.bin"), b"x").unwrap();
    let mut a = out("a2.bin");
    a.mime = "text/html; <script>".to_owned();
    assert_eq!(
        take_attachment(&home, &media, "c-1", &a)
            .unwrap()
            .stored
            .mime,
        "application/octet-stream"
    );
}

#[test]
fn an_attachment_name_loses_its_hidden_characters() {
    let (_dir, home, inbox, media) = folders();
    std::fs::write(inbox.join("a3.bin"), b"x").unwrap();
    let mut a = out("a3.bin");
    a.mime = "text/html".to_owned();
    a.name = "report\u{202E}lmth.txt\nsecond line".to_owned();
    assert_eq!(
        take_attachment(&home, &media, "c-1", &a)
            .unwrap()
            .stored
            .name,
        "reportlmth.txtsecond line"
    );
}

fn approval_sample() -> enclos_protocol::approval::Approval {
    use enclos_protocol::approval::*;
    Approval {
        request: "r1".into(),
        sandbox: "lab".into(),
        agent: "lab/main".into(),
        conversation: Some("c1".into()),
        access: Access {
            kind: AccessKind::Network,
            target: "example.com".into(),
            private: false,
        },
        action: "Connect to example.com".into(),
        time: 1,
        state: "pending".into(),
        change: "Allow example.com".into(),
        scope: "example.com".into(),
        restart: false,
        revision: "rev1".into(),
        available: true,
        reason: None,
    }
}
#[test]
fn approval_two_devices_cannot_decide_or_refresh_the_same_request() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let first = Store::open(&path).unwrap();
    let second = Store::open(&path).unwrap();
    let a = approval_sample();
    assert!(first.create_approval(&a).unwrap());
    assert!(!second.create_approval(&a).unwrap());
    assert!(first.claim_approval(&a.request).unwrap());
    assert!(!second.claim_approval(&a.request).unwrap());
    assert!(!second.refresh_approval(&a).unwrap());
    assert_eq!(
        second.approval(&a.request).unwrap().unwrap().state,
        "applying"
    );
    let mut denied = a.clone();
    denied.state = "denied".into();
    first.put_approval(&denied).unwrap();
    assert!(!second.create_approval(&a).unwrap());
    assert_eq!(
        second.approval(&a.request).unwrap().unwrap().state,
        "denied"
    );
}
#[test]
fn approval_restart_marks_interrupted_decisions_for_review_without_replaying() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    {
        let store = Store::open(&path).unwrap();
        store.create_approval(&approval_sample()).unwrap();
        store.claim_approval("r1").unwrap();
    }
    let store = Store::open(&path).unwrap();
    store.recover_approvals().unwrap();
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "failed");
    assert!(!store.claim_approval("r1").unwrap());
}

#[test]
fn a_connection_ended_on_an_unstored_message_is_opened_again_later_each_time_in_a_row() {
    let waits: Vec<u64> = (1..=8).map(|n| reopen_after(n).as_secs()).collect();
    assert_eq!(waits, [0, 3, 6, 12, 24, 48, 60, 60]);
    let folder = tempfile::tempdir().unwrap();
    let hub = Hub::new(
        Transport::Tailscale,
        no_whois(),
        folder.path().join("app.db"),
        crate::layout::Layout::at(folder.path().join("enclos")),
        vec![],
        vec![],
        None,
        SILENCE,
    );
    assert!(hub.may_reopen("lab/main"));
    hub.ended_unstored("lab/main");
    // The first time: at once, so the message comes again within seconds.
    assert!(hub.may_reopen("lab/main"));
    hub.ended_unstored("lab/main");
    assert!(!hub.may_reopen("lab/main"));
    assert!(hub.may_reopen("lab/other"));
}

#[test]
fn approval_close_persists_without_rewriting_the_request_or_deciding_access() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let store = Store::open(&path).unwrap();
    let mut a = approval_sample();
    a.available = false;
    a.reason = Some("This scope cannot be approved from the phone.".into());
    store.create_approval(&a).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    let body = || {
        db.query_row("SELECT body FROM approvals WHERE id='r1'", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap()
    };
    let original_body = body();
    assert!(
        store
            .close_approval("r1", "pending", "scope", "phone", "owner@example.com")
            .unwrap()
    );
    assert!(
        !store
            .close_approval("r1", "pending", "scope", "tablet", "owner@example.com")
            .unwrap()
    );
    assert!(!store.claim_approval("r1").unwrap());
    assert!(!store.refresh_approval(&a).unwrap());
    assert!(!store.create_approval(&a).unwrap());
    assert_eq!(body(), original_body);
    assert!(store.accepted_access().unwrap().is_empty());
    drop(store);
    let reopened = Store::open(&path).unwrap();
    reopened.recover_approvals().unwrap();
    a.state = "closed".into();
    assert_eq!(reopened.approval("r1").unwrap(), Some(a.clone()));
    assert_eq!(reopened.approvals().unwrap(), vec![a]);
    let log = reopened.log_lines(20).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].event, "approval.closed");
    assert_eq!(log[0].device.as_deref(), Some("phone"));
    assert_eq!(log[0].person.as_deref(), Some("owner@example.com"));
    assert_eq!(log[0].reason.as_deref(), Some("r1"));
}

#[test]
fn approval_close_allows_failed_requests_but_preserves_inflight_and_terminal_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    for state in [
        "failed",
        "applying",
        "approved",
        "denied",
        "diagnostic",
        "closed",
    ] {
        let mut a = approval_sample();
        a.request = state.into();
        a.state = state.into();
        store.create_approval(&a).unwrap();
        assert_eq!(
            store
                .close_approval(state, state, "scope", "phone", "owner@example.com")
                .unwrap(),
            state == "failed"
        );
        assert_eq!(
            store.approval(state).unwrap().unwrap().state,
            if state == "failed" { "closed" } else { state }
        );
    }
    assert!(
        !store
            .close_approval("unknown", "pending", "scope", "phone", "owner@example.com")
            .unwrap()
    );
    assert_eq!(store.log_lines(20).unwrap().len(), 1);
}

#[test]
fn approval_close_closes_only_from_the_state_that_was_checked() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    let mut a = approval_sample();
    a.state = "failed".into();
    store.create_approval(&a).unwrap();
    // Read as applying, failed since: not closed without the failure's check.
    assert!(
        !store
            .close_approval("r1", "applying", "scope", "phone", "owner@example.com")
            .unwrap()
    );
    // Read as pending, failed since: the same.
    assert!(
        !store
            .close_approval("r1", "pending", "scope", "phone", "owner@example.com")
            .unwrap()
    );
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "failed");
    assert!(store.log_lines(20).unwrap().is_empty());
    assert!(
        store
            .close_approval("r1", "failed", "scope", "phone", "owner@example.com")
            .unwrap()
    );
}

#[test]
fn approval_close_and_audit_are_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store.create_approval(&approval_sample()).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_close_log BEFORE INSERT ON log WHEN NEW.event='approval.closed' BEGIN SELECT RAISE(ABORT, 'test audit failure'); END;",
    )
    .unwrap();
    assert!(
        store
            .close_approval("r1", "pending", "scope", "phone", "owner@example.com")
            .is_err()
    );
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "pending");
    assert!(store.log_lines(20).unwrap().is_empty());
}

#[test]
fn approval_close_races_with_claim_and_exactly_one_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store.create_approval(&approval_sample()).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let close = {
        let path = path.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            let store = Store::open(&path).unwrap();
            barrier.wait();
            store
                .close_approval("r1", "pending", "scope", "phone", "owner@example.com")
                .unwrap()
        })
    };
    let claim = std::thread::spawn(move || {
        let store = Store::open(&path).unwrap();
        barrier.wait();
        store.claim_approval("r1").unwrap()
    });
    let closed = close.join().unwrap();
    let claimed = claim.join().unwrap();
    assert_ne!(closed, claimed);
    assert_eq!(
        store.approval("r1").unwrap().unwrap().state,
        if closed { "closed" } else { "applying" }
    );
    assert_eq!(store.log_lines(20).unwrap().len(), usize::from(closed));
}

#[test]
fn approval_authority_requires_the_host_person_and_a_still_paired_device() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Arc::new(Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.path().join("app.db"),
        crate::layout::Layout::at(dir.path().join("enclos")),
        vec![],
        vec![],
        Some("owner@example.com".into()),
        SILENCE,
    ));
    let store = hub.store().unwrap();
    let device = Device {
        id: "d1".into(),
        name: "phone".into(),
        person: "owner@example.com".into(),
        noise_key: vec![],
        device_key: vec![],
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    };
    assert!(
        hub.decide_access(&store, &device, "guest@example.com", "r1", "rev1", true)
            .unwrap_err()
            .contains("Only the host")
    );
    assert!(
        hub.decide_access(&store, &device, "owner@example.com", "r1", "rev1", true)
            .unwrap_err()
            .contains("no longer paired")
    );
    assert!(
        hub.policy_authority(&store, &device, "guest@example.com", "lab")
            .unwrap_err()
            .contains("Only the host")
    );
    assert!(
        hub.policy_authority(&store, &device, "owner@example.com", "lab")
            .unwrap_err()
            .contains("no longer paired")
    );
    store.add_device(&device).unwrap();
    hub.add_served([AgentEndpoint {
        name: "lab/coder".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("unused.sock"),
        token: "fixture".into(),
    }]);
    assert!(
        hub.policy_authority(&store, &device, "owner@example.com", "lab")
            .is_ok()
    );
    assert!(
        hub.policy_authority(&store, &device, "owner@example.com", "other")
            .is_err()
    );
    store.remove_device(&device.id).unwrap();
    assert!(
        hub.policy_authority(&store, &device, "owner@example.com", "lab")
            .is_err()
    );
    assert!(store.approvals().unwrap().is_empty());
}

#[test]
fn a_decision_that_cannot_start_does_not_strand_the_request_in_applying() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Arc::new(Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.path().join("app.db"),
        crate::layout::Layout::at(dir.path().join("enclos")),
        vec![],
        vec![],
        Some("owner@example.com".into()),
        SILENCE,
    ));
    let store = hub.store().unwrap();
    let device = Device {
        id: "d1".into(),
        name: "phone".into(),
        person: "owner@example.com".into(),
        noise_key: vec![],
        device_key: vec![],
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    };
    store.add_device(&device).unwrap();
    // A request whose sandbox name cannot parse: the decision never reaches
    // the engine, so the claim must not leave the row `applying` until a
    // restart mends it.
    let mut a = approval_sample();
    a.sandbox = "Not A Sandbox".into();
    store.create_approval(&a).unwrap();
    let error = hub
        .decide_access(&store, &device, "owner@example.com", "r1", "rev1", false)
        .unwrap_err();
    assert!(!error.is_empty(), "the refusal says nothing");
    let row = store.approval("r1").unwrap().unwrap();
    assert_eq!(row.state, "failed", "the row was left {}", row.state);
    assert!(row.reason.is_some(), "the failure says no reason");
    // Nothing is left claimed, so no device is told another is deciding.
    assert!(!store.claim_approval("r1").unwrap());
}

#[test]
fn accepted_access_labels_the_entry_the_engine_wrote() {
    use enclos_protocol::approval::{Access, AccessKind};
    let net = |target: &str, private| Access {
        kind: AccessKind::Network,
        target: target.into(),
        private,
    };
    assert!(policy::accepted_entry(
        "allow",
        "api.example.com",
        &net("API.Example.com:443", false)
    ));
    assert!(policy::accepted_entry(
        "allow",
        "api.example.com:8443",
        &net("api.example.com:8443", false)
    ));
    assert!(!policy::accepted_entry(
        "allow",
        "api.example.com",
        &net("api.example.com:8443", false)
    ));
    assert!(policy::accepted_entry(
        "private",
        "nas.local",
        &net("NAS.local:8443", true)
    ));
    assert!(!policy::accepted_entry(
        "private",
        "nas.local",
        &net("nas.local:8443", false)
    ));
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, dir.path().join("alias")).unwrap();
    let write = Access {
        kind: AccessKind::Write,
        target: dir.path().join("alias").display().to_string(),
        private: false,
    };
    let stored = crate::policy::paths::real_path(&real).display().to_string();
    assert!(policy::accepted_entry("write", &stored, &write));
    assert!(!policy::accepted_entry("allow", &stored, &write));
}

#[test]
fn accepted_access_is_not_limited_to_the_inbox_history_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    for i in 0..210 {
        let mut a = approval_sample();
        a.request = format!("r{i}");
        store.create_approval(&a).unwrap();
        store.claim_approval(&a.request).unwrap();
        a.state = "approved".into();
        store.put_approval(&a).unwrap();
    }
    assert_eq!(store.accepted_access().unwrap().len(), 210);
}

fn diagnostic_approval_hub() -> (tempfile::TempDir, Arc<Hub>, Store) {
    let dir = tempfile::tempdir().unwrap();
    let hub = Arc::new(Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.path().join("app.db"),
        crate::layout::Layout::at(dir.path().join("enclos")),
        vec![],
        vec![],
        Some("owner@example.com".into()),
        SILENCE,
    ));
    let store = hub.store().unwrap();
    (dir, hub, store)
}

#[test]
fn approval_close_requires_the_host_person_and_a_still_paired_device() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let device = avatar_device("phone", owner);
    store.create_approval(&approval_sample()).unwrap();
    assert!(
        hub.close_access(&store, &device, "guest@example.com", "r1")
            .unwrap_err()
            .contains("Only the host")
    );
    assert!(
        hub.close_access(&store, &device, owner, "r1")
            .unwrap_err()
            .contains("no longer paired")
    );
    let mut other_person = device.clone();
    other_person.person = "guest@example.com".into();
    store.add_device(&other_person).unwrap();
    assert!(hub.close_access(&store, &device, owner, "r1").is_err());
    store.remove_device(&device.id).unwrap();
    store.add_device(&device).unwrap();
    assert_eq!(
        hub.close_access(&store, &device, owner, "unknown")
            .unwrap_err(),
        "Unknown policy request"
    );
    // Nobody named the host's person
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute("DELETE FROM settings WHERE name = 'host_person'", [])
        .unwrap();
    assert!(
        hub.close_access(&store, &device, owner, "r1")
            .unwrap_err()
            .contains("Only the host")
    );
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "pending");
    assert!(store.log_lines(20).unwrap().is_empty());
}

#[test]
fn approval_close_reaches_all_owner_devices_without_policy_or_runtime_work() {
    let (dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let device = avatar_device("phone", owner);
    store.add_device(&device).unwrap();
    let mut a = approval_sample();
    a.available = false;
    a.reason = Some("This scope cannot be approved from the phone.".into());
    store.create_approval(&a).unwrap();
    let (first_tx, first_rx) = channel();
    let (second_tx, second_rx) = channel();
    let (guest_tx, guest_rx) = channel();
    {
        let mut devices = hub.devices.lock().unwrap();
        devices.insert("phone".into(), (owner.into(), first_tx, 0));
        devices.insert("tablet".into(), (owner.into(), second_tx, 1));
        devices.insert("guest".into(), ("guest@example.com".into(), guest_tx, 2));
    }
    // There is deliberately no initialized policy engine or runtime in this fixture.
    assert!(!dir.path().join("enclos").exists());
    for _ in 0..2 {
        hub.close_access(&store, &device, owner, "r1").unwrap();
        for rx in [&first_rx, &second_rx] {
            let ToDevice::Approval(closed) = rx.try_recv().unwrap() else {
                panic!("expected the canonical policy request");
            };
            let mut expected = a.clone();
            expected.state = "closed".into();
            assert_eq!(closed, expected);
            assert!(rx.try_recv().is_err());
        }
        assert!(guest_rx.try_recv().is_err());
    }
    for approve in [true, false] {
        hub.decide_access(&store, &device, owner, "r1", "rev1", approve)
            .unwrap();
        for rx in [&first_rx, &second_rx] {
            assert!(matches!(rx.try_recv().unwrap(), ToDevice::Approval(a) if a.state == "closed"));
        }
    }
    assert_eq!(store.log_lines(20).unwrap().len(), 1);
    assert!(store.accepted_access().unwrap().is_empty());
    assert!(!dir.path().join("enclos").exists());
}

#[test]
fn approval_close_keeps_a_failure_while_its_policy_change_waits_on_the_host() {
    let mut a = approval_sample();
    a.state = "failed".into();
    let why = approvals::close_blocked(&a, true).unwrap();
    assert!(why.contains("enclos policy apply lab"), "{why}");
    assert!(approvals::close_blocked(&a, false).is_none());
    // A pending request has no policy work left behind: it closes.
    a.state = "pending".into();
    assert!(approvals::close_blocked(&a, true).is_none());
}

/// A hub of the host's person beside an enclos with sandbox `home`, and
/// its paired phone.
fn sandbox_approval_hub() -> (
    tempfile::TempDir,
    crate::engine::Engine,
    crate::model::sandbox::SandboxName,
    Arc<Hub>,
    Store,
    Device,
) {
    let (dir, engine, name) = crate::engine::tests::policy::with_sandbox();
    let hub = Arc::new(Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.path().join("app.db"),
        crate::layout::Layout::at(dir.path().join("enclos")),
        vec![],
        vec![],
        Some("owner@example.com".into()),
        SILENCE,
    ));
    let store = hub.store().unwrap();
    let device = avatar_device("phone", "owner@example.com");
    store.add_device(&device).unwrap();
    (dir, engine, name, hub, store, device)
}

fn allow(engine: &crate::engine::Engine, name: &crate::model::sandbox::SandboxName, to: &str) {
    let by = crate::model::audit::Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    engine
        .policy_allow(&by, name, to, crate::model::plan::Confirm::Yes)
        .unwrap();
}

#[test]
fn approval_closed_after_a_policy_change_stays_closed_under_that_policy() {
    let (_dir, engine, name, hub, store, device) = sandbox_approval_hub();
    let owner = "owner@example.com";
    let agent = format!("{name}/main");
    let ask =
        |who: &str| hub.request_access(&store, who, None, network("api.example.com:8443"), "Fetch");
    ask(&agent).unwrap();
    let request = store.approvals().unwrap().remove(0).request;
    // Asked under one policy, closed under the next, as when another
    // request was approved in between.
    allow(&engine, &name, "other.example.com");
    hub.close_access(&store, &device, owner, &request).unwrap();
    let told = ask(&agent).unwrap_err();
    assert!(told.contains("already closed"), "{told}");
    ask(name.as_str()).unwrap();
    assert_eq!(store.approvals().unwrap().len(), 1);
    // A later policy may ask again.
    allow(&engine, &name, "third.example.com");
    ask(&agent).unwrap();
    let requests = store.approvals().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests.iter().filter(|a| a.state == "pending").count(), 1);
}

#[test]
fn a_write_request_inside_the_sandbox_home_is_answered_to_the_agent_not_sent() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (dir, engine, name, hub, store, _device) = sandbox_approval_hub();
    let agent = format!("{name}/main");
    let write = |path: std::path::PathBuf| Access {
        kind: AccessKind::Write,
        target: path.display().to_string(),
        private: false,
    };
    let inside = engine
        .sandbox_home(&name)
        .join("repo/.git/refs/heads/topic");
    let told = hub
        .request_access(&store, &agent, None, write(inside), "Delete a branch")
        .unwrap_err();
    assert!(told.contains("already lets the sandbox write"), "{told}");
    assert!(store.approvals().unwrap().is_empty());
    // A folder outside is still asked of the person.
    let project = dir.path().join("project");
    std::fs::create_dir(&project).unwrap();
    hub.request_access(&store, &agent, None, write(project), "Build")
        .unwrap();
    let requests = store.approvals().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].available, "{:?}", requests[0].reason);
}

#[test]
fn a_read_request_for_a_path_no_read_denial_covers_is_answered_to_the_agent_not_sent() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (dir, engine, name, hub, store, _device) = sandbox_approval_hub();
    let agent = format!("{name}/main");
    let read = |target: String| Access {
        kind: AccessKind::Read,
        target,
        private: false,
    };
    let ask = |target| hub.request_access(&store, &agent, None, read(target), "Read notes");
    // Apply the 512-character approval rejection limit from the reviewed base.
    let bounded_reply = |reason: &str| -> String {
        enclos_protocol::visible::stripped(reason, false)
            .chars()
            .take(512)
            .collect()
    };
    let home = engine.sandbox_home(&name);
    let short = home.join("notes.txt").display().to_string();
    let nested = format!("{}/", "a".repeat(100)).repeat(41);
    let long = format!(
        "{}/{}",
        home.display(),
        &nested[..4096 - home.as_os_str().len() - 1]
    );
    assert_eq!(long.len(), 4096);

    for target in [short, long.clone()] {
        let told = ask(target).unwrap_err();
        let reply = bounded_reply(&told);
        assert_eq!(reply, told);
        assert!(
            reply.contains("no read denial covering the requested path"),
            "{reply}"
        );
        assert!(reply.contains("no approval request was sent"), "{reply}");
        assert!(
            reply.ends_with("The policy check does not tell whether the sandbox can read the path or why a read failed."),
            "{reply}"
        );
    }

    let refused = ask(format!("{long}x")).unwrap_err();
    assert_eq!(bounded_reply(&refused), "invalid access target");
    assert!(store.approvals().unwrap().is_empty());

    let layout = crate::layout::Layout::at(dir.path().join("enclos"));
    let denied = layout.user_home().join(".ssh/id_ed25519");
    ask(denied.display().to_string()).unwrap();
    let requests = store.approvals().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].available);
    assert!(
        requests[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("Read denials protect sensitive paths")
    );
}

#[test]
fn approval_close_marks_a_diagnostic_probe_as_one_instead() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let device = avatar_device("phone", owner);
    store.add_device(&device).unwrap();
    let mut a = approval_sample();
    a.agent.clear();
    a.access.target = crate::probes::POLICY_PROBE_HOST.into();
    store.create_approval(&a).unwrap();
    let why = hub.close_access(&store, &device, owner, "r1").unwrap_err();
    assert!(why.contains("diagnostic probe"), "{why}");
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "diagnostic");
    assert!(store.log_lines(20).unwrap().is_empty());
}

#[test]
fn approval_close_of_a_decided_request_is_refused_not_acknowledged() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let device = avatar_device("phone", owner);
    store.add_device(&device).unwrap();
    let (tx, rx) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert("phone".into(), (owner.into(), tx, 0));
    for state in ["approved", "denied", "diagnostic"] {
        let mut a = approval_sample();
        a.request = state.into();
        a.state = state.into();
        store.create_approval(&a).unwrap();
        let why = hub.close_access(&store, &device, owner, state).unwrap_err();
        assert!(why.contains(state), "{why}");
        // The device still learns the request's real state.
        assert!(matches!(rx.try_recv().unwrap(), ToDevice::Approval(a) if a.state == state));
        assert_eq!(store.approval(state).unwrap().unwrap().state, state);
    }
    assert!(store.log_lines(20).unwrap().is_empty());
}

fn failed_request(store: &Store, name: &crate::model::sandbox::SandboxName) {
    let mut a = approval_sample();
    a.sandbox = name.to_string();
    a.state = "failed".into();
    store.create_approval(&a).unwrap();
}

#[test]
fn approval_close_keeps_a_failure_whose_pending_change_cannot_be_read() {
    let (dir, _engine, name, hub, store, device) = sandbox_approval_hub();
    failed_request(&store, &name);
    let layout = crate::layout::Layout::at(dir.path().join("enclos"));
    rusqlite::Connection::open(layout.state_db())
        .unwrap()
        .pragma_update(None, "user_version", 9999)
        .unwrap();
    let why = hub
        .close_access(&store, &device, "owner@example.com", "r1")
        .unwrap_err();
    assert!(why.contains("could not check home"), "{why}");
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "failed");
    assert!(store.log_lines(20).unwrap().is_empty());
}

#[test]
fn approval_close_checks_and_closes_a_failure_under_the_state_lock() {
    use crate::state::StateStore;
    let (dir, _engine, name, hub, store, device) = sandbox_approval_hub();
    failed_request(&store, &name);
    let layout = crate::layout::Layout::at(dir.path().join("enclos"));
    let state = crate::state::sqlite::SqliteStateStore::new(
        layout.state_db(),
        layout.state_lock(),
        crate::state::Wait::Command,
    );
    let lock = state.lock().unwrap();
    let closing = {
        let hub = hub.clone();
        let path = hub.store_path.clone();
        std::thread::spawn(move || {
            let store = Store::open(&path).unwrap();
            hub.close_access(&store, &device, "owner@example.com", "r1")
        })
    };
    // While a command holds the lock, a pending change could appear: the
    // request is neither checked nor closed until the lock is released.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "failed");
    drop(lock);
    closing.join().unwrap().unwrap();
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "closed");
}

#[test]
fn approval_close_waits_for_an_inflight_decision_then_can_close_its_failure() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let device = avatar_device("phone", owner);
    store.add_device(&device).unwrap();
    let mut a = approval_sample();
    store.create_approval(&a).unwrap();
    store.claim_approval("r1").unwrap();
    assert!(
        hub.close_access(&store, &device, owner, "r1")
            .unwrap_err()
            .contains("already being decided")
    );
    assert_eq!(store.approval("r1").unwrap().unwrap().state, "applying");
    assert!(store.log_lines(20).unwrap().is_empty());
    a.state = "failed".into();
    a.reason = Some("Decision failed; review active policy.".into());
    store.put_approval(&a).unwrap();
    hub.close_access(&store, &device, owner, "r1").unwrap();
    a.state = "closed".into();
    assert_eq!(store.approval("r1").unwrap(), Some(a));
}

#[test]
fn approval_closed_requests_are_not_recreated_by_collection_or_agent_retries() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let device = avatar_device("phone", owner);
    store.add_device(&device).unwrap();
    let access = approval_sample().access;
    hub.request_access(&store, "lab", None, access.clone(), "proxy refusal")
        .unwrap();
    let request = store.approvals().unwrap().remove(0).request;
    hub.close_access(&store, &device, owner, &request).unwrap();
    hub.request_access(&store, "lab", None, access.clone(), "same refusal")
        .unwrap();
    // The agent is told, not left waiting for a request nobody sees.
    let told = hub
        .request_access(
            &store,
            "lab/main",
            Some("c1"),
            access.clone(),
            "same refusal",
        )
        .unwrap_err();
    assert!(told.contains("already closed"), "{told}");
    let reopened = hub.store().unwrap();
    reopened.recover_approvals().unwrap();
    hub.request_access(&reopened, "lab", None, access, "same refusal after restart")
        .unwrap();
    let requests = reopened.approvals().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].request, request);
    assert_eq!(requests[0].state, "closed");
    assert_eq!(reopened.log_lines(20).unwrap().len(), 1);
}

#[test]
fn files_across_conversations_share_one_transfer_until_settlement() {
    use crate::bridge::store::StoredAttachment;
    use enclos_protocol::plugin::decode_from_bridge;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;

    let (_dir, hub, store) = diagnostic_approval_hub();
    let person = "owner@example.com";
    let agent = "lab/main";
    std::fs::create_dir_all(hub.media()).unwrap();
    for c in ["a", "b", "c"] {
        store.conversation(c, "lab", "main", person).unwrap();
    }
    let queue = |c: &str, id: &str| {
        std::fs::write(hub.media().join(id), b"x").unwrap();
        store
            .add_from_device_with_files(
                &format!("d/{id}"),
                id,
                (c, "lab", "main"),
                person,
                id,
                &[StoredAttachment {
                    id: id.into(),
                    conversation: c.into(),
                    name: "x.txt".into(),
                    mime: "text/plain".into(),
                    size: 1,
                }],
            )
            .unwrap()
            .unwrap();
    };
    let connect = |generation, capabilities: Vec<Capability>| {
        let (writer, peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let writer = PluginWriter::for_test(writer);
        hub.plugins.lock().unwrap().insert(
            agent.into(),
            Plugin {
                endpoint: None,
                capabilities: known(capabilities.clone()),
                generation,
                closer: writer.closer().unwrap(),
                out: Arc::new(Mutex::new(PluginOut::new(writer, &capabilities))),
            },
        );
        BufReader::new(peer)
    };
    // Mark the end of each synchronous forward on the wire, so absence
    // of a second transfer never depends on waiting for a quiet socket.
    let forward = |peer: &mut BufReader<UnixStream>| {
        hub.forward(&store, agent).unwrap();
        let out = Arc::clone(&hub.plugins.lock().unwrap()[agent].out);
        let mut plugin = out.lock().unwrap();
        let marker = if matches!(plugin.files, FileWindow::Unlimited) {
            FromBridge::Ack {
                of: MessageId::new("marker").unwrap(),
            }
        } else {
            FromBridge::Ping
        };
        plugin.writer.send(marker).unwrap();
        drop(plugin);
        let mut frames = Vec::new();
        loop {
            let mut line = Vec::new();
            peer.read_until(b'\n', &mut line).unwrap();
            let frame = decode_from_bridge(&line).unwrap();
            match frame.body {
                FromBridge::Ping | FromBridge::Ack { .. } => return frames,
                FromBridge::MessageIn { .. } => frames.push(frame.id.as_str().to_owned()),
                FromBridge::MessagePart(part) => {
                    frames.push(format!("{}-part", part.message.as_str()))
                }
                other => panic!("{other:?}"),
            }
        }
    };
    let mut peer = connect(1, vec![Capability::IncomingFiles, Capability::Ping]);
    queue("a", "first");
    assert_eq!(forward(&mut peer), ["first", "first-part"]);
    queue("b", "second");
    store
        .add_from_device("d/later", "later", "b", person, "later")
        .unwrap();
    store
        .add_from_device("d/other", "other", "c", person, "other")
        .unwrap();
    assert_eq!(forward(&mut peer), ["other"]);
    assert!(forward(&mut peer).is_empty());

    let mut peer = connect(2, vec![Capability::IncomingFiles, Capability::Ping]);
    assert_eq!(forward(&mut peer), ["first", "first-part", "other"]);
    store.delivered("other", agent).unwrap();
    assert!(forward(&mut peer).is_empty());
    store.delivered("first", agent).unwrap();
    assert_eq!(forward(&mut peer), ["second", "second-part"]);
    queue("a", "third");
    assert!(forward(&mut peer).is_empty());
    store
        .refuse_incoming("second", agent, "refused")
        .unwrap()
        .unwrap();
    assert_eq!(forward(&mut peer), ["later", "third", "third-part"]);

    // Without ping negotiation, independent transfers still proceed.
    queue("c", "fourth");
    let mut peer = connect(3, vec![Capability::IncomingFiles]);
    assert_eq!(
        forward(&mut peer),
        ["later", "third", "third-part", "fourth", "fourth-part"]
    );
}

#[test]
fn group_stop_targets_the_original_ingress_only_when_the_plugin_can_abort() {
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::net::UnixStream;

    for supports_abort in [true, false] {
        let (_dir, hub, store) = diagnostic_approval_hub();
        let members = vec!["main".to_owned(), "other".to_owned()];
        store
            .group("group", "lab", &members, "owner@example.com")
            .unwrap();
        store
            .turn(
                "turn",
                "group",
                1,
                0,
                "main",
                "working",
                Some("original-ingress"),
                Some(1),
                None,
            )
            .unwrap();
        let mut discussion = Discussion::new(1, "@all hello", &members);
        discussion.started("main", "turn".into(), "original-ingress".into(), 1, false);
        hub.groups
            .lock()
            .unwrap()
            .insert("group".into(), discussion);
        let (writer, mut peer) = UnixStream::pair().unwrap();
        let writer = PluginWriter::for_test(writer);
        let closer = writer.closer().unwrap();
        hub.plugins.lock().unwrap().insert(
            "lab/main".into(),
            Plugin {
                endpoint: None,
                capabilities: if supports_abort {
                    vec![Capability::Abort]
                } else {
                    vec![]
                },
                generation: 0,
                closer,
                out: Arc::new(Mutex::new(PluginOut::new(writer, &[]))),
            },
        );

        hub.group_stop(&store, "group");
        assert_eq!(hub.groups.lock().unwrap()["group"].state, "stopped");
        let reason = hub.group_state(&store, "group").unwrap().reason;
        if supports_abort {
            assert!(reason.is_none());
        } else {
            assert_eq!(
                reason.as_deref(),
                Some("The run continues in the runtime. Its reply will be dropped.")
            );
        }
        assert_eq!(
            store
                .turn_sent("original-ingress", "group", "main")
                .unwrap()
                .unwrap()
                .1,
            "cancelled"
        );
        if supports_abort {
            let mut line = String::new();
            BufReader::new(&mut peer).read_line(&mut line).unwrap();
            let frame = enclos_protocol::plugin::decode_from_bridge(line.as_bytes()).unwrap();
            assert_eq!(
                frame.body,
                FromBridge::TurnAbort {
                    conversation: ConversationId::new("group").unwrap(),
                    of: MessageId::new("original-ingress").unwrap(),
                }
            );
        }
        // A repeated Stop cannot dispatch another request or synthesize a
        // runtime-specific text command, including on an older plugin.
        hub.group_stop(&store, "group");
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.read(&mut [0_u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn archive_changes_are_owner_only_and_reach_all_of_their_devices() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    store
        .conversation("c-archive", "lab", "main", owner)
        .unwrap();
    let (first_tx, first_rx) = channel();
    let (second_tx, second_rx) = channel();
    let (guest_tx, guest_rx) = channel();
    {
        let mut devices = hub.devices.lock().unwrap();
        devices.insert("phone".into(), (owner.into(), first_tx, 101));
        devices.insert("tablet".into(), (owner.into(), second_tx, 102));
        devices.insert("guest".into(), ("guest@example.com".into(), guest_tx, 103));
    }
    let missing = archive_conversation(&hub, &store, owner, "missing", true).unwrap_err();
    assert_eq!(
        archive_conversation(&hub, &store, "guest@example.com", "c-archive", true).unwrap_err(),
        missing
    );
    assert!(first_rx.try_recv().is_err());
    assert!(
        !store
            .conversation_info("c-archive")
            .unwrap()
            .unwrap()
            .archived
    );
    for archived in [true, false] {
        let direct = archive_conversation(&hub, &store, owner, "c-archive", archived).unwrap();
        assert_eq!(direct.archived, archived);
        for rx in [&first_rx, &second_rx] {
            let ToDevice::Conversation(info) = rx.try_recv().unwrap() else {
                panic!("expected conversation metadata");
            };
            assert_eq!(info.conversation.as_str(), "c-archive");
            assert_eq!(info.archived, archived);
            assert_eq!(info, direct);
        }
        assert!(guest_rx.try_recv().is_err());
        let retried = archive_conversation(&hub, &store, owner, "c-archive", archived).unwrap();
        assert_eq!(retried, direct, "a retry returns canonical metadata too");
        assert!(first_rx.try_recv().is_err());
        assert!(second_rx.try_recv().is_err());
    }
    assert!(
        hub.plugins.lock().unwrap().is_empty(),
        "archive never reaches a runtime"
    );
    assert!(
        hub.groups.lock().unwrap().is_empty(),
        "archive starts or stops no discussion"
    );
}

#[test]
fn home_archive_is_rejected_without_a_broadcast_and_unarchive_still_recovers_it() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    let home = home_id("lab/main");
    store.ensure_home("lab/main", owner, false).unwrap();
    let (tx, rx) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert("phone".into(), (owner.into(), tx, 0));
    let before = store.conversation_info(&home).unwrap().unwrap();
    assert_eq!(
        archive_conversation(&hub, &store, owner, &home, true).unwrap_err(),
        ArchiveError::Refused("Home cannot be archived".into())
    );
    assert_eq!(store.conversation_info(&home).unwrap().unwrap(), before);
    assert!(rx.try_recv().is_err());
    let missing = archive_conversation(&hub, &store, owner, "home.missing.main", true).unwrap_err();
    assert_eq!(
        archive_conversation(&hub, &store, "guest@example.com", &home, true).unwrap_err(),
        missing
    );
    let current = archive_conversation(&hub, &store, owner, &home, false).unwrap();
    assert!(current.home);
    assert!(!current.archived);
    assert_eq!(current.revision, before.revision);
    assert!(rx.try_recv().is_err());

    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute(
            "UPDATE conversations SET archived = 1 WHERE id = ?1",
            [&home],
        )
        .unwrap();
    let restored = archive_conversation(&hub, &store, owner, &home, false).unwrap();
    assert!(restored.home);
    assert!(!restored.archived);
    assert_eq!(restored.revision, before.revision + 1);
    let ToDevice::Conversation(broadcast) = rx.try_recv().unwrap() else {
        panic!("expected restored Home metadata");
    };
    assert_eq!(broadcast, restored);
}

#[test]
fn a_request_that_waits_for_the_person_unarchives_its_conversation() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    store.conversation("c-asks", "lab", "main", owner).unwrap();
    let (phone_tx, phone_rx) = channel();
    let (guest_tx, guest_rx) = channel();
    {
        let mut devices = hub.devices.lock().unwrap();
        devices.insert("phone".into(), (owner.into(), phone_tx, 104));
        devices.insert("guest".into(), ("guest@example.com".into(), guest_tx, 105));
    }
    // Not archived: nothing changes and nothing is sent.
    assert!(!hub.unarchive_for_request(&store, "c-asks").unwrap());
    assert!(phone_rx.try_recv().is_err());
    let archived = archive_conversation(&hub, &store, owner, "c-asks", true).unwrap();
    phone_rx.try_recv().unwrap();
    // A reply leaves the flag as it is.
    store
        .add("asks-1", "c-asks", &From::Agent, "still working", "reply")
        .unwrap();
    assert!(store.conversation_info("c-asks").unwrap().unwrap().archived);
    // A question or a runtime approval brings it back, on every device.
    assert!(hub.unarchive_for_request(&store, "c-asks").unwrap());
    let ToDevice::Conversation(info) = phone_rx.try_recv().unwrap() else {
        panic!("expected conversation metadata");
    };
    assert!(!info.archived);
    assert!(info.revision > archived.revision);
    assert!(guest_rx.try_recv().is_err());
    assert!(!store.conversation_info("c-asks").unwrap().unwrap().archived);
    assert!(!hub.unarchive_for_request(&store, "missing").unwrap());
}

#[test]
fn an_archive_storage_failure_is_not_a_refusal_and_keeps_the_database_words_on_the_host() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let owner = "owner@example.com";
    store.conversation("c-full", "lab", "main", owner).unwrap();
    // The next revision overflows: SQLite turns it into a real, which the column refuses.
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute(
            "UPDATE conversations SET revision = ?1 WHERE id = 'c-full'",
            [i64::MAX],
        )
        .unwrap();
    let error = archive_conversation(&hub, &store, owner, "c-full", true).unwrap_err();
    assert!(matches!(error, ArchiveError::Storage(_)), "{error:?}");
    let body = error.body(MessageId::new("a-1").unwrap());
    assert_eq!(body.code, enclos_protocol::plugin::ErrorCode::Internal);
    assert_eq!(body.of.unwrap().as_str(), "a-1");
    assert!(
        !body.message.to_lowercase().contains("constraint"),
        "{}",
        body.message
    );
    let refused = archive_conversation(&hub, &store, owner, "missing", true)
        .unwrap_err()
        .body(MessageId::new("a-2").unwrap());
    assert_eq!(refused.code, enclos_protocol::plugin::ErrorCode::NotAllowed);
    assert_eq!(refused.message, "no such conversation");
}

#[test]
fn delayed_archive_read_and_rename_snapshots_keep_their_revision() {
    let (_dir, hub, first) = diagnostic_approval_hub();
    let second = hub.store().unwrap();
    let owner = "owner@example.com";
    first
        .conversation("c-ordered", "lab", "main", owner)
        .unwrap();
    first.name("c-ordered", "Before", BY_PERSON).unwrap();
    let seq = first
        .add("ordered-message", "c-ordered", &From::Agent, "hi", "reply")
        .unwrap()
        .unwrap();
    let archive = archive_conversation(&hub, &first, owner, "c-ordered", true).unwrap();
    let restore = archive_conversation(&hub, &second, owner, "c-ordered", false).unwrap();
    second.name("c-ordered", "After", BY_PERSON).unwrap();
    let renamed = conversation_info(
        &second,
        second.conversation_info("c-ordered").unwrap().unwrap(),
    )
    .unwrap();
    first.mark_read("c-ordered", seq).unwrap();
    // A direct sync sends metadata even when no message is newer than its cursor.
    assert!(first.since(owner, i64::MAX).unwrap().is_empty());
    let synced = conversation_info(&first, first.conversations(owner).unwrap().remove(0)).unwrap();
    assert_eq!(
        [
            archive.revision,
            restore.revision,
            renamed.revision,
            synced.revision
        ],
        [2, 3, 4, 5]
    );
    assert!(archive.archived);
    assert_eq!(archive.title.as_deref(), Some("Before"));
    assert!(!restore.archived);
    assert_eq!(renamed.title.as_deref(), Some("After"));
    assert_eq!(renamed.read, None);
    assert_eq!(synced.read, Some(seq));
    let (tx, rx) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert("phone".into(), (owner.into(), tx, 200));
    // Queued broadcasts can arrive after a direct sync, in another writer's order.
    for snapshot in [&synced, &archive, &renamed, &restore] {
        hub.deliver(owner, ToDevice::Conversation(snapshot.clone()));
    }
    for expected in [&synced, &archive, &renamed, &restore] {
        assert_eq!(
            rx.try_recv().unwrap(),
            ToDevice::Conversation(expected.clone())
        );
    }
    let retried = archive_conversation(&hub, &second, owner, "c-ordered", false).unwrap();
    assert_eq!(
        retried, synced,
        "retry echo is canonical, not the delayed archive snapshot"
    );
    assert!(
        rx.try_recv().is_err(),
        "idempotent retry does not produce another broadcast"
    );
}

#[test]
fn diagnostic_probe_destination_never_becomes_an_approval_request() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (_dir, hub, store) = diagnostic_approval_hub();
    hub.request_access(
        &store,
        "lab",
        None,
        Access {
            kind: AccessKind::Network,
            target: "probe.enclos.invalid:8443".into(),
            private: false,
        },
        "Connect to the network probe",
    )
    .unwrap();
    assert!(
        store.approvals().unwrap().is_empty(),
        "an enclos diagnostic probe must not enter the approval inbox"
    );
}

#[test]
fn diagnostic_probe_matching_is_exact_and_real_destinations_still_request_access() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (_dir, hub, store) = diagnostic_approval_hub();
    for target in ["PROBE.ENCLOS.INVALID.:443", "probe.enclos.invalid:8080"] {
        hub.request_access(
            &store,
            "lab",
            None,
            Access {
                kind: AccessKind::Network,
                target: target.into(),
                private: false,
            },
            "probe",
        )
        .unwrap();
    }
    assert!(store.approvals().unwrap().is_empty());
    for target in [
        "10.0.0.1:443",
        "api.example.com:8443",
        "other.enclos.invalid:8443",
        "probe.enclos.invalid.example.com:443",
    ] {
        hub.request_access(
            &store,
            "lab",
            None,
            Access {
                kind: AccessKind::Network,
                target: target.into(),
                private: true,
            },
            "agent work",
        )
        .unwrap();
    }
    assert_eq!(store.approvals().unwrap().len(), 4);
}
#[test]
fn diagnostic_probe_requests_are_matched_against_one_read_of_the_log() {
    use crate::model::net::{DeniedDestination, Reason};
    let denied = |host: &str, reason| DeniedDestination {
        host: host.into(),
        port: 443,
        reason,
        count: 1,
        first: jiff::Timestamp::UNIX_EPOCH,
        last: jiff::Timestamp::UNIX_EPOCH,
    };
    let mut a = approval_sample();
    a.agent.clear();
    a.access.target = "10.0.0.1:443".into();
    let probe_only = (vec![denied("10.0.0.1", Reason::PrivateAddress)], vec![]);
    assert!(approvals::only_probe_events(&a, &probe_only));
    // Refused outside a diagnostic run too: a real request.
    let both = (
        vec![denied("10.0.0.1", Reason::PrivateAddress)],
        vec![denied("10.0.0.1", Reason::PrivateAddress)],
    );
    assert!(!approvals::only_probe_events(&a, &both));
    // Another destination, or an agent's explicit request, is not the probe's.
    assert!(!approvals::only_probe_events(
        &a,
        &(vec![denied("10.0.0.2", Reason::PrivateAddress)], vec![])
    ));
    a.agent = "lab/main".into();
    assert!(!approvals::only_probe_events(&a, &probe_only));
}

#[test]
fn diagnostic_provenance_matches_canonical_hosts_and_ports() {
    use crate::model::net::{DeniedDestination, Reason};
    let denied = |host: &str, port| DeniedDestination {
        host: host.into(),
        port,
        reason: Reason::NotAllowed,
        count: 1,
        first: jiff::Timestamp::UNIX_EPOCH,
        last: jiff::Timestamp::UNIX_EPOCH,
    };
    for (target, logged) in [
        ("NAS.LOCAL.:443", "nas.local"),
        ("nas.local", "NAS.LOCAL."),
        ("[FC00:0:0:0:0:0:0:1]:443", "fc00::1"),
        ("fc00::1", "FC00:0000:0:0:0:0:0:1"),
        ("127.0.0.1:443", "127.0.0.1"),
        ("[::1]:443", "0:0:0:0:0:0:0:1"),
    ] {
        let mut request = approval_sample();
        request.agent.clear();
        request.access.target = target.into();
        let all = vec![denied(logged, 443)];
        assert!(
            approvals::only_probe_events(&request, &(all.clone(), vec![])),
            "verified diagnostic traffic for {target} logged as {logged}"
        );
        assert!(
            !approvals::only_probe_events(&request, &(all.clone(), vec![denied(logged, 443)])),
            "ordinary traffic for the same canonical destination remains eligible"
        );
        assert!(
            approvals::only_probe_events(&request, &(all, vec![denied(logged, 8443)])),
            "ordinary traffic on a different port is another destination"
        );
    }
}

#[test]
fn diagnostic_probe_existing_pending_notification_is_dismissed_and_broadcast() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let (tx, rx) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert("d1".into(), ("owner@example.com".into(), tx, 1));
    let mut a = approval_sample();
    a.access.target = "probe.enclos.invalid:8443".into();
    a.agent.clear();
    store.create_approval(&a).unwrap();
    hub.dismiss_probe_requests(&store).unwrap();
    let closed = store.approval(&a.request).unwrap().unwrap();
    assert_eq!(closed.state, "diagnostic");
    assert!(!closed.available);
    assert!(!store.claim_approval(&a.request).unwrap());
    assert!(matches!(rx.try_recv().unwrap(),ToDevice::Approval(v) if v.state=="diagnostic"));
    hub.dismiss_probe_requests(&store).unwrap();
    assert!(rx.try_recv().is_err());
}
#[test]
fn diagnostic_probe_dismissal_preserves_existing_decisions_and_rejects_explicit_agent_requests() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (_dir, hub, store) = diagnostic_approval_hub();
    let mut a = approval_sample();
    a.access.target = "probe.enclos.invalid:8443".into();
    store.create_approval(&a).unwrap();
    store.claim_approval(&a.request).unwrap();
    assert!(store.dismiss_probe(&a).unwrap().is_none());
    a.state = "approved".into();
    store.put_approval(&a).unwrap();
    hub.dismiss_probe_requests(&store).unwrap();
    assert_eq!(
        store.approval(&a.request).unwrap().unwrap().state,
        "approved"
    );
    assert!(
        hub.request_access(
            &store,
            "lab/coder",
            Some("c1"),
            Access {
                kind: AccessKind::Network,
                target: "probe.enclos.invalid:8443".into(),
                private: false
            },
            "probe"
        )
        .is_err()
    );
}

#[test]
fn diagnostic_probe_stale_phone_decision_cannot_approve_the_notification() {
    let (_dir, hub, store) = diagnostic_approval_hub();
    let device = Device {
        id: "d1".into(),
        name: "phone".into(),
        person: "owner@example.com".into(),
        noise_key: vec![],
        device_key: vec![],
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    };
    store.add_device(&device).unwrap();
    let mut a = approval_sample();
    a.access.target = "probe.enclos.invalid:8443".into();
    store.create_approval(&a).unwrap();
    let error = hub
        .decide_access(
            &store,
            &device,
            "owner@example.com",
            &a.request,
            &a.revision,
            true,
        )
        .unwrap_err();
    assert!(error.contains("diagnostic"));
    assert_eq!(
        store.approval(&a.request).unwrap().unwrap().state,
        "diagnostic"
    );
}

#[test]
fn diagnostic_provenance_preserves_explicit_agent_identity_and_later_real_requests() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (_dir, hub, store) = diagnostic_approval_hub();
    let a = Access {
        kind: AccessKind::Network,
        target: "10.0.0.1:443".into(),
        private: true,
    };
    hub.request_access(&store, "lab", None, a.clone(), "proxy refusal")
        .unwrap();
    let old = store.approvals().unwrap()[0].clone();
    hub.request_access(
        &store,
        "lab/coder",
        Some("c1"),
        a.clone(),
        "explicit\u{202e} request\u{200b}",
    )
    .unwrap();
    assert_eq!(
        store.approval(&old.request).unwrap().unwrap().agent,
        "lab/coder"
    );
    // The adopted request's text is cleaned as a new one's is: nothing
    // hidden reorders or pads what the person reads before deciding.
    assert_eq!(
        store.approval(&old.request).unwrap().unwrap().action,
        "explicit request"
    );
    assert!(
        store.dismiss_probe(&old).unwrap().is_none(),
        "stale cleanup cannot discard the agent identity update"
    );
    assert_eq!(
        store.approval(&old.request).unwrap().unwrap().state,
        "pending"
    );
}

#[test]
fn diagnostic_provenance_later_real_requests_get_fresh_ids_and_keep_denial_deduplication() {
    use enclos_protocol::approval::{Access, AccessKind};
    let (_dir, hub, store) = diagnostic_approval_hub();
    let a = Access {
        kind: AccessKind::Network,
        target: "10.0.0.1:443".into(),
        private: true,
    };
    hub.request_access(&store, "lab", None, a.clone(), "proxy refusal")
        .unwrap();
    let old = store.approvals().unwrap()[0].clone();
    assert!(store.dismiss_probe(&old).unwrap().is_some());
    hub.request_access(
        &store,
        "lab/coder",
        Some("c1"),
        a.clone(),
        "genuine later attempt",
    )
    .unwrap();
    let next = store
        .approvals()
        .unwrap()
        .into_iter()
        .find(|v| v.state == "pending")
        .unwrap();
    assert_ne!(next.request, old.request);
    store.claim_approval(&next.request).unwrap();
    let mut denied = next.clone();
    denied.state = "denied".into();
    store.put_approval(&denied).unwrap();
    hub.request_access(&store, "lab", None, a, "same refusal")
        .unwrap();
    assert!(
        !store
            .approvals()
            .unwrap()
            .iter()
            .any(|v| v.state == "pending")
    );
}

fn avatar_fixture(width: u32, height: u32) -> Vec<u8> {
    let image = image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([(x % 255) as u8, (y % 255) as u8, 80])
    });
    let mut out = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(image)
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}
fn avatar_device(id: &str, person: &str) -> Device {
    Device {
        id: id.into(),
        name: id.into(),
        person: person.into(),
        noise_key: id.as_bytes().to_vec(),
        device_key: id.as_bytes().to_vec(),
        push_key: vec![],
        push_token: None,
        paired: now(),
        seen: None,
        node: None,
    }
}

#[test]
fn shared_agent_names_survive_restart_clear_and_stale_writers_without_renaming_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let original = Store::open(&path).unwrap();
    original
        .conversation("conversation", "lab", "comptoir-dev", "owner")
        .unwrap();
    original
        .ensure_home("lab/comptoir-dev", "owner", false)
        .unwrap();
    original
        .add(
            "message",
            "conversation",
            &super::super::store::From::Agent,
            "Existing history",
            "reply",
        )
        .unwrap();
    original
        .set_avatar("lab/comptoir-dev", 0, Some(b"photo"), ("phone", "owner"))
        .unwrap();
    let conversations = original.conversations("owner").unwrap();
    let messages = original.messages_after("conversation", 0).unwrap();
    let photo = original.avatar("lab/comptoir-dev").unwrap();
    drop(original);
    // The preceding bridge has no name table: opening it must add only that table.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE agent_names")
        .unwrap();
    let first = Store::open(&path).unwrap();
    let second = Store::open(&path).unwrap();
    assert_eq!(first.agent_name("lab/comptoir-dev").unwrap().revision, 0);
    let saved = first
        .set_agent_name(
            "lab/comptoir-dev",
            0,
            Some("Gégé Commit"),
            ("phone", "owner"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 1);
    assert_eq!(second.agent_name("lab/comptoir-dev").unwrap(), saved);
    assert!(
        second
            .set_agent_name(
                "lab/comptoir-dev",
                0,
                Some("Stale name"),
                ("tablet", "owner")
            )
            .unwrap()
            .is_none()
    );
    let no_change = second
        .set_agent_name(
            "lab/comptoir-dev",
            1,
            Some("Gégé Commit"),
            ("tablet", "owner"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(no_change, saved);
    assert_eq!(
        first
            .log_lines(20)
            .unwrap()
            .iter()
            .filter(|l| l.event == "agent.name.set")
            .count(),
        1
    );
    let cleared = second
        .set_agent_name("lab/comptoir-dev", 1, None, ("tablet", "owner"))
        .unwrap()
        .unwrap();
    assert_eq!(cleared.revision, 2);
    assert_eq!(cleared.display_name, None);
    drop(first);
    drop(second);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.agent_name("lab/comptoir-dev").unwrap(), cleared);
    assert_eq!(
        reopened.agent_name_metadata().unwrap()["lab/comptoir-dev"],
        cleared
    );
    assert!(
        reopened
            .set_agent_name("lab/comptoir-dev", 1, Some("Old name"), ("phone", "owner"))
            .unwrap()
            .is_none()
    );
    assert_eq!(reopened.conversations("owner").unwrap(), conversations);
    assert_eq!(
        reopened.messages_after("conversation", 0).unwrap(),
        messages
    );
    assert_eq!(reopened.avatar("lab/comptoir-dev").unwrap(), photo);
    assert_eq!(
        reopened.conversation_of("conversation").unwrap().unwrap().1,
        "comptoir-dev"
    );
}

#[test]
fn shared_name_revisions_never_overflow_or_accept_noninteger_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let store = Store::open(&path).unwrap();
    store
        .set_agent_name("lab/main", 0, Some("Original"), ("phone", "owner"))
        .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    for revision in ["-1", "1.5", "9223372036854775808"] {
        assert!(
            db.execute_batch(&format!(
                "UPDATE agent_names SET revision={revision} WHERE agent='lab/main'"
            ))
            .is_err()
        );
    }
    db.execute(
        "UPDATE agent_names SET revision=?1 WHERE agent='lab/main'",
        [i64::MAX],
    )
    .unwrap();
    assert!(
        store
            .set_agent_name(
                "lab/main",
                i64::MAX as u64,
                Some("Overflow"),
                ("phone", "owner")
            )
            .is_err()
    );
    let kept = store.agent_name("lab/main").unwrap();
    assert_eq!(kept.revision, i64::MAX as u64);
    assert_eq!(kept.display_name.as_deref(), Some("Original"));
    assert_eq!(
        store
            .log_lines(20)
            .unwrap()
            .iter()
            .filter(|l| l.event == "agent.name.set")
            .count(),
        1
    );
}

#[test]
fn simultaneous_name_edits_have_one_winner_at_the_same_revision() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let first = Store::open(&path).unwrap();
    let second = Store::open(&path).unwrap();
    let ready = Arc::new(std::sync::Barrier::new(3));
    let edits: Vec<_> = [(first, "Gégé Commit"), (second, "Another name")]
        .into_iter()
        .map(|(store, name)| {
            let ready = Arc::clone(&ready);
            std::thread::spawn(move || {
                ready.wait();
                store
                    .set_agent_name("lab/comptoir-dev", 0, Some(name), ("phone", "owner"))
                    .unwrap()
            })
        })
        .collect();
    ready.wait();
    let outcomes: Vec<_> = edits.into_iter().map(|edit| edit.join().unwrap()).collect();
    assert_eq!(
        outcomes.iter().filter(|outcome| outcome.is_some()).count(),
        1
    );
    let saved = Store::open(&path).unwrap();
    assert_eq!(saved.agent_name("lab/comptoir-dev").unwrap().revision, 1);
    assert_eq!(saved.log_lines(10).unwrap().len(), 1);
}

#[test]
fn large_agent_names_use_bounded_noise_frames_without_losing_inventory_or_tombstones() {
    use enclos_protocol::agent_name::NameMetadata;
    use enclos_protocol::noise::{Initiator, MAX_NOISE_MESSAGE, Responder, generate_keypair};
    let original: Vec<_> = (0..100)
        .map(|i| AgentInfo {
            agent: format!("lab/comptoir-dev-{i:03}"),
            runtime: "hermes".into(),
            capabilities: vec![
                Capability::Typing,
                Capability::Titles,
                Capability::Tools,
                Capability::Commands,
                Capability::Approval,
            ],
            abilities: vec!["read".into(), "chat".into()],
            avatar: enclos_protocol::avatar::AvatarMetadata {
                revision: 1,
                version: Some("f".repeat(64)),
            },
            can_edit_avatar: true,
            can_manage_routines: true,
            can_manage_model: true,
            can_edit_name: true,
            display_name: (i > 1).then(|| "🦀".repeat(100)),
            name_revision: u64::try_from(i).unwrap(),
        })
        .collect();
    let raw = serde_json::to_vec(&enclos_protocol::Envelope::new(
        MessageId::new("m".repeat(128)).unwrap(),
        ToDevice::AgentsList {
            agents: original.clone(),
        },
    ))
    .unwrap();
    assert!(
        raw.len() + 16 > MAX_NOISE_MESSAGE,
        "the original valid named inventory reproduces an oversized Noise frame: {}",
        raw.len()
    );
    let messages = agent_names::agent_inventory_messages(original.clone()).unwrap();
    assert_eq!(
        messages.len(),
        100,
        "one inventory, 98 labels and one cleared tombstone"
    );
    let ToDevice::AgentsList { agents: inventory } = &messages[0] else {
        panic!("inventory must precede names");
    };
    assert_eq!(inventory.len(), original.len());
    for (snapshot, canonical) in inventory.iter().zip(&original) {
        assert_eq!(snapshot.agent, canonical.agent);
        assert_eq!(snapshot.capabilities, canonical.capabilities);
        assert_eq!(snapshot.abilities, canonical.abilities);
        assert_eq!(snapshot.avatar, canonical.avatar);
        assert_eq!(snapshot.can_edit_name, canonical.can_edit_name);
        assert_eq!(snapshot.can_edit_avatar, canonical.can_edit_avatar);
        assert_eq!(snapshot.name_revision, 0);
        assert_eq!(snapshot.display_name, None);
    }
    let bridge_key = generate_keypair().unwrap();
    let device_key = generate_keypair().unwrap();
    let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
    let mut responder = Responder::new(&bridge_key.private).unwrap();
    responder.read_hello(&initiator.hello().unwrap()).unwrap();
    let (answer, mut bridge_session) = responder.answer().unwrap();
    let mut device_session = initiator.finish(&answer).unwrap();
    let mut restored: HashMap<_, _> = inventory
        .iter()
        .map(|agent| (agent.agent.clone(), NameMetadata::default()))
        .collect();
    for message in messages {
        let encoded = serde_json::to_vec(&enclos_protocol::Envelope::new(
            MessageId::new("m".repeat(128)).unwrap(),
            message,
        ))
        .unwrap();
        assert!(encoded.len() <= agent_names::AGENT_MESSAGE_BUDGET);
        let encrypted = bridge_session.encrypt(&encoded).unwrap();
        assert!(encrypted.len() <= MAX_NOISE_MESSAGE);
        let decoded =
            enclos_protocol::device::decode_to_device(&device_session.decrypt(&encrypted).unwrap())
                .unwrap();
        if let ToDevice::AgentName(name) = decoded.body {
            assert!(name.of.is_empty());
            *restored
                .get_mut(&name.agent)
                .expect("canonical inventory address") = NameMetadata {
                revision: name.revision,
                display_name: name.display_name,
            };
        }
    }
    for agent in &original {
        assert_eq!(
            restored[&agent.agent],
            NameMetadata {
                revision: agent.name_revision,
                display_name: agent.display_name.clone()
            }
        );
    }
    assert_eq!(restored["lab/comptoir-dev-001"].display_name, None);
    assert_eq!(
        restored["lab/comptoir-dev-001"].revision, 1,
        "cleared state keeps its revision"
    );
    let normal = agent_names::agent_inventory_messages(original[2..3].to_vec()).unwrap();
    assert_eq!(
        normal,
        vec![ToDevice::AgentsList {
            agents: original[2..3].to_vec()
        }],
        "ordinary inventories keep names inline"
    );
    let too_many: Vec<_> = (0..500)
        .map(|i| {
            let mut agent = original[0].clone();
            agent.agent = format!("lab/agent-{i:03}");
            agent
        })
        .collect();
    assert!(
        agent_names::agent_inventory_messages(too_many).is_err(),
        "an oversized base inventory reports a size error rather than truncating agents"
    );
}

#[test]
fn who_sees_an_agent_is_one_rule_for_its_list_its_name_and_its_name_changes() {
    let (dir, hub, _store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/main".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("not-connected.sock"),
        token: "fixture".into(),
    }]);
    // The host's person is shown each listed agent; anyone else none,
    // until sharing says which (the stand-in below).
    assert!(hub.sees_agent("owner@example.com", "lab/main").unwrap());
    assert!(!hub.sees_agent("owner@example.com", "lab/unlisted").unwrap());
    assert!(!hub.sees_agent("guest@example.com", "lab/main").unwrap());
    assert!(!hub.may_talk_to("guest@example.com", "lab/main").unwrap());
    assert!(
        hub.may_talk_to("owner@example.com", "lab/unlisted")
            .unwrap()
    );
    assert!(
        hub.agent_infos(&_store, "guest@example.com")
            .unwrap()
            .is_empty()
    );
    hub.show_to("guest@example.com", ["lab/main"]);
    for person in ["owner@example.com", "guest@example.com"] {
        assert!(hub.sees_agent(person, "lab/main").unwrap(), "{person}");
        assert!(!hub.sees_agent(person, "lab/unlisted").unwrap(), "{person}");
    }
}

#[test]
fn access_checks_succeed_during_writer_contention_without_store_open_timeout() {
    let (dir, hub, _store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/main".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("not-connected.sock"),
        token: "fixture".into(),
    }]);

    // Each individual check must stay well below `Store::open`'s 5-second busy
    // timeout (read-only checks use `Hub::HOST_READ_BUSY_TIMEOUT`, 200ms).
    let per_check_bound = Duration::from_secs(3);
    assert!(
        Hub::HOST_READ_BUSY_TIMEOUT < per_check_bound && per_check_bound < Duration::from_secs(5),
        "test bound ({per_check_bound:?}) must sit between HOST_READ_BUSY_TIMEOUT ({:?}) and Store::open's 5s timeout",
        Hub::HOST_READ_BUSY_TIMEOUT
    );
    fn timed_check<T>(label: &str, bound: Duration, check: impl FnOnce() -> T) -> T {
        let started = std::time::Instant::now();
        let result = check();
        let elapsed = started.elapsed();
        assert!(
            elapsed < bound,
            "{label} took {elapsed:?}, exceeding per-check bound {bound:?} (Store::open timeout is 5s)"
        );
        result
    }

    // Hold a RESERVED write lock on a separate connection. Ordinary SELECTs
    // over a read-only connection succeed immediately without blocking on
    // `Store::open`'s DDL/write setup or 5-second busy timeout.
    let writer = rusqlite::Connection::open(&hub.store_path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
    writer
        .execute(
            "INSERT OR REPLACE INTO settings (name, value) VALUES ('contention_probe', '1')",
            [],
        )
        .unwrap();

    assert!(
        timed_check("RESERVED sees_agent(owner)", per_check_bound, || {
            hub.sees_agent("owner@example.com", "lab/main")
        })
        .unwrap()
    );
    assert!(
        !timed_check("RESERVED sees_agent(guest)", per_check_bound, || {
            hub.sees_agent("guest@example.com", "lab/main")
        })
        .unwrap()
    );
    assert!(
        timed_check("RESERVED may_talk_to(owner)", per_check_bound, || {
            hub.may_talk_to("owner@example.com", "lab/main")
        })
        .unwrap()
    );
    assert!(
        !timed_check("RESERVED may_talk_to(guest)", per_check_bound, || {
            hub.may_talk_to("guest@example.com", "lab/main")
        })
        .unwrap()
    );
    writer.execute_batch("ROLLBACK;").unwrap();

    // Under an EXCLUSIVE lock, reads cannot proceed; each check must return a
    // database error (distinct from Ok(false)) within the bounded timeout
    // rather than waiting 5 seconds.
    writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    assert!(
        timed_check("EXCLUSIVE sees_agent(owner)", per_check_bound, || {
            hub.sees_agent("owner@example.com", "lab/main")
        })
        .is_err()
    );
    assert!(
        timed_check("EXCLUSIVE may_talk_to(owner)", per_check_bound, || {
            hub.may_talk_to("owner@example.com", "lab/main")
        })
        .is_err()
    );
    writer.execute_batch("ROLLBACK;").unwrap();

    // Once the exclusive lock clears, checks succeed again.
    assert!(hub.sees_agent("owner@example.com", "lab/main").unwrap());
    assert!(!hub.sees_agent("guest@example.com", "lab/main").unwrap());
}

#[test]
fn access_checks_reflect_persisted_host_identity_changes_without_stale_cache() {
    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/main".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("not-connected.sock"),
        token: "fixture".into(),
    }]);

    assert!(hub.sees_agent("owner@example.com", "lab/main").unwrap());
    assert!(hub.may_talk_to("owner@example.com", "lab/main").unwrap());
    assert!(!hub.sees_agent("new-host@example.com", "lab/main").unwrap());
    assert!(!hub.may_talk_to("new-host@example.com", "lab/main").unwrap());
    assert_eq!(
        hub.agent_infos(&store, "owner@example.com").unwrap().len(),
        1
    );
    assert!(
        hub.agent_infos(&store, "new-host@example.com")
            .unwrap()
            .is_empty()
    );

    // Persisted host transfer takes effect immediately with no stale cache.
    store.set_host("new-host@example.com").unwrap();
    assert!(!hub.sees_agent("owner@example.com", "lab/main").unwrap());
    assert!(!hub.may_talk_to("owner@example.com", "lab/main").unwrap());
    assert!(hub.sees_agent("new-host@example.com", "lab/main").unwrap());
    assert!(hub.may_talk_to("new-host@example.com", "lab/main").unwrap());
    assert!(
        hub.agent_infos(&store, "owner@example.com")
            .unwrap()
            .is_empty()
    );
    let new_host_agents = hub.agent_infos(&store, "new-host@example.com").unwrap();
    assert_eq!(new_host_agents.len(), 1);
    assert!(new_host_agents[0].can_edit_avatar);
    assert!(new_host_agents[0].can_edit_name);

    // Clearing host_person returns Ok(None) / Ok(false), distinct from Err.
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute("DELETE FROM settings WHERE name = 'host_person'", [])
        .unwrap();
    assert_eq!(hub.known_host().unwrap(), None);
    assert!(!hub.sees_agent("new-host@example.com", "lab/main").unwrap());
    assert!(!hub.may_talk_to("new-host@example.com", "lab/main").unwrap());
}

#[test]
fn access_checks_distinguish_database_errors_from_not_host_and_surface_failures() {
    use enclos_protocol::plugin::ErrorCode;

    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/main".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("not-connected.sock"),
        token: "fixture".into(),
    }]);
    let owner = avatar_device("phone", "owner@example.com");
    store.add_device(&owner).unwrap();

    // Baseline succeeds for host and refuses non-host cleanly.
    assert_eq!(
        hub.known_host().unwrap().as_deref(),
        Some("owner@example.com")
    );
    assert_eq!(
        hub.agent_infos(&store, "owner@example.com").unwrap().len(),
        1
    );
    assert!(
        hub.avatar_authority(&store, &owner, "owner@example.com", "lab/main", false)
            .is_ok()
    );

    // Drop `settings` while keeping `devices` intact so host_person lookups
    // fail with a database error rather than "no host".
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute("DROP TABLE settings", [])
        .unwrap();

    assert!(hub.known_host().is_err());
    assert!(hub.sees_agent("owner@example.com", "lab/main").is_err());
    assert!(hub.may_talk_to("owner@example.com", "lab/main").is_err());
    assert!(hub.agent_infos(&store, "owner@example.com").is_err());
    assert!(hub.agents_answer(&store, "owner@example.com").is_err());

    let avatar_err = hub
        .avatar_authority(&store, &owner, "owner@example.com", "lab/main", false)
        .unwrap_err();
    assert_eq!(avatar_err.code(), ErrorCode::Internal);

    let reply = hub.avatar_get_reply(
        &store,
        &owner,
        "owner@example.com",
        "lab/main",
        MessageId::new("get-1").unwrap(),
    );
    assert!(matches!(
        reply,
        ToDevice::Error(ref e) if e.code == ErrorCode::Internal
    ));

    let (artefact_code, _) = artefacts::fetch_refusal(
        &hub,
        &store,
        "owner@example.com",
        "lab",
        "aaaaaaaaaaaaaaaaaaaaaa",
    );
    assert_eq!(artefact_code, ErrorCode::Internal);

    let removed_err = hub.removed_agents(&store, "owner@example.com").unwrap_err();
    assert_eq!(removed_err.code, ErrorCode::Internal);
}

#[test]
fn a_name_that_an_agent_added_later_reads_as_is_not_shown() {
    use enclos_protocol::agent_name::NameSet;
    let (dir, hub, store) = diagnostic_approval_hub();
    let endpoint = |name: &str| AgentEndpoint {
        name: name.into(),
        runtime: "hermes".into(),
        socket: dir.path().join("not-connected.sock"),
        token: "fixture".into(),
    };
    hub.add_served([endpoint("lab/main")]);
    let owner = avatar_device("phone", "owner@example.com");
    store.add_device(&owner).unwrap();
    let edit = NameSet {
        agent: "lab/main".into(),
        revision: 0,
        display_name: Some("gege".into()),
    };
    hub.set_agent_name(&store, &owner, &owner.person, &edit, "set".into())
        .unwrap();
    // An agent with that handle is listed after the name was set.
    hub.add_served([endpoint("lab/gege")]);
    let ToDevice::AgentName(shown) = hub
        .get_agent_name(&store, &owner, &owner.person, "lab/main", "read".into())
        .unwrap()
    else {
        panic!("not a name reply");
    };
    assert_eq!(shown.display_name, None, "shown as its stable address");
    assert_eq!(shown.revision, 1, "the revision still allows an edit");
    assert_eq!(
        store
            .agent_name("lab/main")
            .unwrap()
            .display_name
            .as_deref(),
        Some("gege"),
        "kept, and shown again once the other agent is gone"
    );
    let named = hub.shown_name("lab/main", store.agent_name("lab/main").unwrap());
    assert_eq!(named.display_name, None);
}

#[test]
fn name_changes_are_owner_only_validated_and_published_to_still_paired_devices() {
    use enclos_protocol::agent_name::NameSet;
    use enclos_protocol::plugin::ErrorCode;
    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served(
        ["lab/comptoir-dev", "other/comptoir-dev", "lab/Geg"].map(|name| AgentEndpoint {
            name: name.into(),
            runtime: "hermes".into(),
            socket: dir.path().join("not-connected.sock"),
            token: "fixture".into(),
        }),
    );
    // As sharing would show them (ADR 0043, proposed)
    hub.show_to(
        "guest@example.com",
        ["lab/comptoir-dev", "other/comptoir-dev", "lab/Geg"],
    );
    let owner = avatar_device("phone", "owner@example.com");
    let guest = avatar_device("tablet", "guest@example.com");
    let revoked = avatar_device("revoked", "owner@example.com");
    store.add_device(&owner).unwrap();
    store.add_device(&guest).unwrap();
    let (s1, r1) = channel();
    let (s2, r2) = channel();
    let (s3, r3) = channel();
    hub.devices.lock().unwrap().extend([
        (owner.id.clone(), (owner.person.clone(), s1, 0)),
        (guest.id.clone(), (guest.person.clone(), s2, 1)),
        (revoked.id.clone(), (revoked.person.clone(), s3, 2)),
    ]);
    let edit = NameSet {
        agent: "lab/comptoir-dev".into(),
        revision: 0,
        display_name: Some("  Gégé Commit  ".into()),
    };
    assert_eq!(
        hub.set_agent_name(&store, &guest, &guest.person, &edit, "denied".into())
            .unwrap_err()
            .code,
        ErrorCode::NotAllowed
    );
    assert_eq!(
        hub.set_agent_name(&store, &revoked, &revoked.person, &edit, "denied".into())
            .unwrap_err()
            .code,
        ErrorCode::NotAllowed
    );
    assert_eq!(
        hub.get_agent_name(
            &store,
            &owner,
            &owner.person,
            "missing/agent",
            "read".into()
        )
        .unwrap_err()
        .code,
        ErrorCode::NotAllowed
    );
    let reply = hub
        .set_agent_name(&store, &owner, &owner.person, &edit, "saved".into())
        .unwrap();
    let ToDevice::AgentName(name) = reply else {
        panic!("not a name reply");
    };
    assert_eq!(name.of, "saved");
    assert_eq!(name.agent, "lab/comptoir-dev");
    assert_eq!(name.display_name.as_deref(), Some("Gégé Commit"));
    assert_eq!(name.revision, 1);
    let published = r1.try_recv().unwrap();
    assert_eq!(published, r2.try_recv().unwrap());
    assert!(r3.try_recv().is_err());
    assert!(
        matches!(published, ToDevice::AgentName(ref n) if n.of.is_empty() && n.display_name == name.display_name && n.agent == "lab/comptoir-dev")
    );
    assert!(
        hub.get_agent_name(&store, &guest, &guest.person, &edit.agent, "read".into())
            .is_ok()
    );
    assert_eq!(
        hub.set_agent_name(&store, &owner, &owner.person, &edit, "stale".into())
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert!(r1.try_recv().is_err());
    for bad in [Some(""), Some("\n"), Some("bad\u{2028}name")] {
        let invalid = NameSet {
            revision: 1,
            display_name: bad.map(str::to_owned),
            ..edit.clone()
        };
        assert_eq!(
            hub.set_agent_name(&store, &owner, &owner.person, &invalid, "bad".into())
                .unwrap_err()
                .code,
            ErrorCode::BadMessage
        );
    }
    for hidden in ["\u{202E}niam", "Gégé\u{200B}", "\u{2066}Gégé"] {
        let invalid = NameSet {
            revision: 1,
            display_name: Some(hidden.into()),
            ..edit.clone()
        };
        assert_eq!(
            hub.set_agent_name(&store, &owner, &owner.person, &invalid, "hidden".into())
                .unwrap_err()
                .code,
            ErrorCode::BadMessage,
            "{hidden:?}"
        );
    }
    // A negative revision is not a revision: it does not decode.
    assert!(
        enclos_protocol::device::decode_from_device(
            br#"{"v":1,"id":"m1","type":"agent.name.set","agent":"lab/comptoir-dev","revision":-1,"display_name":"x"}"#
        )
        .is_err()
    );
    assert_eq!(store.agent_name("lab/comptoir-dev").unwrap().revision, 1);
    assert_eq!(
        store.agent_name("other/comptoir-dev").unwrap().display_name,
        None,
        "equal handles on other sandboxes retain their names"
    );
    // Another listed agent's handle would pass this agent off as that one.
    // Its address too, or any `<sandbox>/` before its handle.
    for taken in [
        "Geg",
        "geg",
        "@GEG",
        "lab/Geg",
        "prod/geg",
        "@lab/GEG",
        "lab / Geg",
        "other/comptoir-dev",
    ] {
        let collision = NameSet {
            revision: 1,
            display_name: Some(taken.into()),
            ..edit.clone()
        };
        assert_eq!(
            hub.set_agent_name(&store, &owner, &owner.person, &collision, "taken".into())
                .unwrap_err()
                .code,
            ErrorCode::BadMessage,
            "{taken}"
        );
    }
    assert!(r1.try_recv().is_err());
    let same_handle = NameSet {
        revision: 1,
        display_name: Some("Gégé".into()),
        ..edit.clone()
    };
    hub.set_agent_name(
        &store,
        &owner,
        &owner.person,
        &same_handle,
        "collision".into(),
    )
    .unwrap();
    assert_eq!(
        store.agent_name("lab/Geg").unwrap().display_name,
        None,
        "a display name never addresses another agent"
    );
    assert!(hub.serves("lab/comptoir-dev"));
    assert!(hub.plugins.lock().unwrap().is_empty());
    r1.try_recv().unwrap();
    r2.try_recv().unwrap();
    let no_change = NameSet {
        revision: 2,
        ..same_handle.clone()
    };
    hub.set_agent_name(&store, &owner, &owner.person, &no_change, "noop".into())
        .unwrap();
    assert!(r1.try_recv().is_err());
    assert!(r2.try_recv().is_err());
    store.remove_device(&guest.id).unwrap();
    assert_eq!(
        hub.get_agent_name(&store, &guest, &guest.person, &edit.agent, "read".into())
            .unwrap_err()
            .code,
        ErrorCode::NotAllowed
    );
    let clear = NameSet {
        revision: 2,
        display_name: None,
        ..edit
    };
    hub.set_agent_name(&store, &owner, &owner.person, &clear, "clear".into())
        .unwrap();
    assert!(
        matches!(r1.try_recv().unwrap(), ToDevice::AgentName(n) if n.revision == 3 && n.display_name.is_none())
    );
    assert!(r2.try_recv().is_err());
    assert!(r3.try_recv().is_err());
}
#[test]
fn avatar_normalizes_to_a_bounded_square_and_refuses_untrusted_input() {
    use enclos_protocol::avatar::MAX_AVATAR_BYTES;
    let input = avatar_fixture(100, 60);
    let out = avatars::normalize(&input).unwrap();
    let decoded = image::load_from_memory(&out).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (256, 256));
    assert!(out.starts_with(&[0xff, 0xd8]) && out.len() <= MAX_AVATAR_BYTES);
    for invalid in [
        vec![],
        vec![0; MAX_AVATAR_BYTES + 1],
        b"<svg onload='alert(1)'/>".to_vec(),
        input[..input.len() / 2].to_vec(),
        avatar_fixture(513, 1),
    ] {
        assert!(avatars::normalize(&invalid).is_err());
    }
}
#[test]
fn avatar_persistence_conflicts_and_removal_survive_other_connections_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let first = Store::open(&path).unwrap();
    let second = Store::open(&path).unwrap();
    let original = first
        .set_avatar("lab/coder", 0, Some(b"image"), ("d1", "owner"))
        .unwrap()
        .unwrap();
    assert_eq!(second.avatar("lab/coder").unwrap(), original);
    assert_eq!(original.version, Some(crate::policy::sha256_hex(b"image")));
    assert!(
        second
            .set_avatar("lab/coder", 0, None, ("d2", "owner"))
            .unwrap()
            .is_none()
    );
    assert_eq!(first.log_lines(10).unwrap().len(), 1);
    let removed = second
        .set_avatar("lab/coder", 1, None, ("d2", "owner"))
        .unwrap()
        .unwrap();
    assert_eq!(removed.revision, 2);
    assert_eq!(removed.image, None);
    assert_eq!(removed.version, None);
    drop(first);
    drop(second);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.avatar("lab/coder").unwrap(), removed);
    assert_eq!(reopened.avatar_metadata().unwrap()["lab/coder"].revision, 2);
    assert!(
        reopened
            .set_avatar("lab/coder", 1, Some(b"stale"), ("d1", "owner"))
            .unwrap()
            .is_none()
    );
    assert_eq!(reopened.avatar("other/coder").unwrap().revision, 0);
}

#[test]
fn avatar_edit_waits_for_another_connections_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let store = Store::open(&path).unwrap();
    // A plugin thread's connection holds the write lock for a moment.
    let other = rusqlite::Connection::open(&path).unwrap();
    other
        .execute_batch(
            "BEGIN IMMEDIATE; INSERT INTO log(at,device,person,event,reason) VALUES (0,'d','p','test','')",
        )
        .unwrap();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        other.execute_batch("END").unwrap();
    });
    // The edit waits for it, instead of failing at its own write.
    let saved = store
        .set_avatar("lab/coder", 0, Some(b"image"), ("d1", "owner"))
        .unwrap()
        .unwrap();
    writer.join().unwrap();
    assert_eq!(saved.revision, 1);
    assert_eq!(store.avatar("lab/coder").unwrap(), saved);
}

#[test]
fn avatar_storage_failure_keeps_the_databases_words_from_the_device() {
    use enclos_protocol::plugin::ErrorCode;
    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/coder".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("unused.sock"),
        token: "fixture".into(),
    }]);
    hub.show_to("guest@example.com", ["lab/coder"]);
    let guest = avatar_device("tablet", "guest@example.com");
    store.add_device(&guest).unwrap();
    rusqlite::Connection::open(dir.path().join("app.db"))
        .unwrap()
        .execute_batch("DROP TABLE agent_avatars")
        .unwrap();
    let failed = hub
        .get_avatar(&store, &guest, &guest.person, "lab/coder", "read".into())
        .unwrap_err();
    assert_eq!(failed.code(), ErrorCode::Internal);
    assert_eq!(
        failed.message(),
        "The agent photo could not be read or saved. Try again later."
    );
}

#[test]
fn avatar_owner_changes_broadcast_to_paired_devices_but_guests_and_revoked_devices_cannot_write() {
    use enclos_protocol::avatar::AvatarSet;
    use enclos_protocol::plugin::ErrorCode;
    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/coder".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("unused.sock"),
        token: "fixture".into(),
    }]);
    hub.show_to("guest@example.com", ["lab/coder"]);
    let owner = avatar_device("phone", "owner@example.com");
    let other = avatar_device("laptop", "owner@example.com");
    let guest = avatar_device("tablet", "guest@example.com");
    let revoked = avatar_device("revoked", "owner@example.com");
    store.add_device(&owner).unwrap();
    store.add_device(&other).unwrap();
    store.add_device(&guest).unwrap();
    let (s1, r1) = channel();
    let (s2, r2) = channel();
    let (s3, r3) = channel();
    let (s4, r4) = channel();
    hub.devices.lock().unwrap().extend([
        (owner.id.clone(), (owner.person.clone(), s1, 1)),
        (guest.id.clone(), (guest.person.clone(), s2, 2)),
        (revoked.id.clone(), (revoked.person.clone(), s3, 3)),
        (other.id.clone(), (other.person.clone(), s4, 4)),
    ]);
    let edit = AvatarSet {
        agent: "lab/coder".into(),
        revision: 0,
        image: Some(encode(&avatar_fixture(40, 40))),
    };
    let denied = hub
        .set_agent_avatar(&store, &guest, &guest.person, &edit, "denied".into())
        .unwrap_err();
    assert!(denied.message().contains("Only the host"));
    assert_eq!(denied.code(), ErrorCode::NotAllowed);
    assert_eq!(
        hub.set_agent_avatar(&store, &revoked, &revoked.person, &edit, "denied".into())
            .unwrap_err()
            .code(),
        ErrorCode::NotAllowed
    );
    assert_eq!(
        hub.get_avatar(&store, &owner, &owner.person, "lab/missing", "read".into())
            .unwrap_err()
            .code(),
        ErrorCode::UnknownAgent
    );
    assert_eq!(store.avatar("lab/coder").unwrap().revision, 0);
    let reply = hub
        .set_agent_avatar(&store, &owner, &owner.person, &edit, "saved".into())
        .unwrap();
    // The device that asked gets the reply only; every other one the broadcast.
    assert!(r1.try_recv().is_err());
    let broadcast = r2.try_recv().unwrap();
    assert_eq!(broadcast, r4.try_recv().unwrap());
    assert!(r3.try_recv().is_err());
    let ToDevice::AgentAvatar(photo) = reply else {
        panic!("photo reply")
    };
    assert_eq!(photo.of, "saved");
    assert_eq!(photo.revision, 1);
    assert!(
        matches!(broadcast,ToDevice::AgentAvatar(ref p) if p.of.is_empty() && p.version==photo.version)
    );
    assert!(
        hub.get_avatar(&store, &guest, &guest.person, "lab/coder", "read".into())
            .is_ok()
    );
    assert_eq!(
        hub.set_agent_avatar(&store, &owner, &owner.person, &edit, "stale".into())
            .unwrap_err()
            .code(),
        ErrorCode::Conflict
    );
    assert!(r1.try_recv().is_err() && r2.try_recv().is_err());
    for image in ["%%%".to_owned(), "A".repeat(50_000)] {
        assert_eq!(
            hub.set_agent_avatar(
                &store,
                &owner,
                &owner.person,
                &AvatarSet {
                    image: Some(image),
                    revision: 1,
                    ..edit.clone()
                },
                "bad".into()
            )
            .unwrap_err()
            .code(),
            ErrorCode::BadMessage
        );
    }
    assert_eq!(store.avatar("lab/coder").unwrap().revision, 1);
    let removal = AvatarSet {
        revision: 1,
        image: None,
        ..edit
    };
    hub.set_agent_avatar(&store, &owner, &owner.person, &removal, "removed".into())
        .unwrap();
    assert!(
        matches!(r2.try_recv().unwrap(),ToDevice::AgentAvatar(p) if p.image.is_none() && p.revision==2)
    );
    store.remove_device(&guest.id).unwrap();
    assert!(
        hub.get_avatar(&store, &guest, &guest.person, "lab/coder", "read".into())
            .is_err()
    );
}

fn photo_hub() -> (tempfile::TempDir, Arc<Hub>, Store) {
    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/coder".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("unused.sock"),
        token: "fixture".into(),
    }]);
    (dir, hub, store)
}

#[test]
fn agents_list_says_who_may_change_a_photo_and_which_photo_is_current() {
    let (_dir, hub, store) = photo_hub();
    store
        .set_avatar("lab/coder", 0, Some(b"image"), ("d1", "owner@example.com"))
        .unwrap()
        .unwrap();
    hub.show_to("guest@example.com", ["lab/coder"]);
    let owner = hub.agent_infos(&store, "owner@example.com").unwrap();
    let guest = hub.agent_infos(&store, "guest@example.com").unwrap();
    assert_eq!((owner.len(), guest.len()), (1, 1));
    assert!(owner[0].can_edit_avatar);
    assert!(!guest[0].can_edit_avatar);
    for info in [&owner[0], &guest[0]] {
        assert_eq!(info.avatar.revision, 1);
        assert_eq!(
            info.avatar.version,
            Some(crate::policy::sha256_hex(b"image"))
        );
    }
    // Present even when false: its presence is how a device knows the host has photos.
    let json = serde_json::to_value(&guest[0]).unwrap();
    assert_eq!(json["can_edit_avatar"], serde_json::Value::Bool(false));
}

#[test]
fn a_refused_photo_edit_answers_with_the_current_photo_then_the_error() {
    use enclos_protocol::avatar::AvatarSet;
    use enclos_protocol::plugin::ErrorCode;
    let (_dir, hub, store) = photo_hub();
    let owner = avatar_device("phone", "owner@example.com");
    store.add_device(&owner).unwrap();
    let edit = AvatarSet {
        agent: "lab/coder".into(),
        revision: 0,
        image: Some(encode(&avatar_fixture(40, 40))),
    };
    let id = |s: &str| MessageId::new(s).unwrap();
    let saved = hub.avatar_set_replies(&store, &owner, &owner.person, &edit, id("first"));
    assert!(
        matches!(saved.as_slice(), [ToDevice::AgentAvatar(p)] if p.of == "first" && p.revision == 1)
    );
    let stale = hub.avatar_set_replies(&store, &owner, &owner.person, &edit, id("stale"));
    match stale.as_slice() {
        [ToDevice::AgentAvatar(current), ToDevice::Error(error)] => {
            assert_eq!((current.of.as_str(), current.revision), ("", 1));
            assert!(current.image.is_some());
            assert_eq!(error.of, Some(id("stale")));
            assert_eq!(error.code, ErrorCode::Conflict);
        }
        other => panic!("current photo then error, got {other:?}"),
    }
    // A device no longer paired may not read it either: the error alone.
    let gone = avatar_device("gone", "owner@example.com");
    let refused = hub.avatar_set_replies(&store, &gone, &gone.person, &edit, id("gone"));
    assert!(matches!(refused.as_slice(), [ToDevice::Error(e)] if e.code == ErrorCode::NotAllowed));
    assert!(matches!(
        hub.avatar_get_reply(&store, &owner, &owner.person, "lab/missing", id("missing")),
        ToDevice::Error(e) if e.code == ErrorCode::UnknownAgent
    ));
}

#[test]
fn avatar_takes_a_jpeg_too() {
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 80)
        .encode_image(&image::RgbImage::from_pixel(
            300,
            200,
            image::Rgb([10, 120, 200]),
        ))
        .unwrap();
    let out = avatars::normalize(&jpeg).unwrap();
    let decoded = image::load_from_memory(&out).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (256, 256));
}

/// A PNG whose header claims 100,000 × 100,000 pixels in a few bytes.
fn png_claiming(width: u32, height: u32) -> Vec<u8> {
    fn crc(bytes: &[u8]) -> u32 {
        let mut c = 0xffff_ffffu32;
        for &b in bytes {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 == 1 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc(&body).to_be_bytes());
    }
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &header);
    // An empty zlib stream: what follows the header never decodes.
    chunk(
        &mut png,
        b"IDAT",
        &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
    );
    chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn avatar_refuses_a_png_that_claims_huge_dimensions_before_allocating() {
    let bomb = png_claiming(100_000, 100_000);
    assert!(bomb.len() < 100);
    // Taken for a PNG, then refused on its claim: nothing of 30 GB is allocated.
    assert_eq!(
        avatars::normalize(&bomb).unwrap_err(),
        "This image is too large."
    );
    // A small PNG whose data never decodes is unreadable, not too large.
    assert_eq!(
        avatars::normalize(&png_claiming(64, 64)).unwrap_err(),
        "This image cannot be read."
    );
    let mut reader = image::ImageReader::new(std::io::Cursor::new(&bomb))
        .with_guessed_format()
        .unwrap();
    assert_eq!(reader.format(), Some(image::ImageFormat::Png));
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(512);
    limits.max_image_height = Some(512);
    reader.limits(limits);
    assert!(matches!(reader.decode(), Err(image::ImageError::Limits(_))));
}

/// A hub of the host's person, with no enclos set up beside it.
fn approval_hub() -> (tempfile::TempDir, Arc<Hub>, Store) {
    let dir = tempfile::tempdir().unwrap();
    let hub = Arc::new(Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.path().join("app.db"),
        crate::layout::Layout::at(dir.path().join("enclos")),
        vec![],
        vec![],
        Some("owner@example.com".into()),
        SILENCE,
    ));
    let store = hub.store().unwrap();
    (dir, hub, store)
}

fn network(target: &str) -> enclos_protocol::approval::Access {
    enclos_protocol::approval::Access {
        kind: enclos_protocol::approval::AccessKind::Network,
        target: target.into(),
        private: false,
    }
}

#[test]
fn approval_requests_are_capped_per_sandbox_for_agents_and_proxies_alike() {
    let (_dir, hub, store) = approval_hub();
    for i in 0..approvals::MAX_PENDING {
        hub.request_access(
            &store,
            "lab/main",
            None,
            network(&format!("a{i}.example.com")),
            "",
        )
        .unwrap();
    }
    let refused = hub
        .request_access(&store, "lab/main", None, network("more.example.com"), "")
        .unwrap_err();
    assert!(refused.contains("pending policy requests"), "{refused}");
    // A proxy refusal is left for a later collection, without an error.
    hub.request_access(&store, "lab", None, network("proxy.example.com"), "")
        .unwrap();
    // Another sandbox has its own room.
    hub.request_access(&store, "other/main", None, network("more.example.com"), "")
        .unwrap();
    let pending = store.approvals().unwrap();
    assert_eq!(
        pending.iter().filter(|a| a.sandbox == "lab").count(),
        approvals::MAX_PENDING
    );
    assert_eq!(pending.len(), approvals::MAX_PENDING + 1);
}

#[test]
fn an_agents_request_for_a_scope_already_open_upgrades_it_even_at_the_cap() {
    let (_dir, hub, store) = approval_hub();
    // A proxy refusal opened it, then the sandbox filled up
    hub.request_access(&store, "lab", None, network("api.example.com"), "")
        .unwrap();
    for i in 1..approvals::MAX_PENDING {
        hub.request_access(
            &store,
            "lab",
            None,
            network(&format!("a{i}.example.com")),
            "",
        )
        .unwrap();
    }
    // The agent's explicit request for the same scope adds nothing: it is
    // not refused by the cap, and the open request becomes the agent's
    hub.request_access(
        &store,
        "lab/main",
        None,
        network("api.example.com"),
        "Fetch the forecast",
    )
    .unwrap();
    let open = store.approvals().unwrap();
    assert_eq!(open.len(), approvals::MAX_PENDING);
    let upgraded = open
        .iter()
        .find(|a| a.access.target == "api.example.com")
        .unwrap();
    assert_eq!(
        (upgraded.agent.as_str(), upgraded.action.as_str()),
        ("lab/main", "Fetch the forecast")
    );
    // A new scope is still refused
    assert!(
        hub.request_access(&store, "lab/main", None, network("new.example.com"), "")
            .is_err()
    );
}

#[test]
fn approval_requests_refuse_hidden_characters_and_strip_them_from_labels() {
    let (_dir, hub, store) = approval_hub();
    assert!(
        hub.request_access(
            &store,
            "lab/main",
            None,
            network("a.example.com\u{202E}"),
            ""
        )
        .is_err()
    );
    hub.request_access(
        &store,
        "lab/main",
        None,
        network("b.example.com"),
        "Read \u{202E}txt.emdaer\u{200B}",
    )
    .unwrap();
    let saved = store.approvals().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].action, "Read txt.emdaer");
    // The shared rule's wider set: a tag character or a line separator in
    // a target is refused; a joiner inside an emoji is ordinary text.
    for target in ["c.example.com\u{E0041}", "d.example.com\u{2028}"] {
        assert!(
            hub.request_access(&store, "lab/main", None, network(target), "")
                .is_err(),
            "{target:?}"
        );
    }
    hub.request_access(
        &store,
        "lab/main",
        None,
        network("e.example.com"),
        "Ask \u{1F468}\u{200D}\u{1F469} a\u{200D}b",
    )
    .unwrap();
    let saved = store.approvals().unwrap();
    assert!(
        saved
            .iter()
            .any(|a| a.action == "Ask \u{1F468}\u{200D}\u{1F469} ab"),
        "{saved:?}"
    );
}

#[test]
fn approval_an_agent_asking_again_for_a_decided_scope_is_told_so() {
    let (_dir, hub, store) = approval_hub();
    let access = network("a.example.com");
    hub.request_access(&store, "lab/main", None, access.clone(), "")
        .unwrap();
    // Still in the inbox: the request stands.
    hub.request_access(&store, "lab/main", None, access.clone(), "")
        .unwrap();
    let mut a = store.approvals().unwrap().remove(0);
    assert!(store.claim_approval(&a.request).unwrap());
    a.state = "denied".into();
    store.put_approval(&a).unwrap();
    let told = hub
        .request_access(&store, "lab/main", None, access.clone(), "")
        .unwrap_err();
    assert!(told.contains("already denied"), "{told}");
    // A proxy refusal of it stays quiet: nobody waits for its answer.
    hub.request_access(&store, "lab", None, access, "").unwrap();
    assert_eq!(store.approvals().unwrap().len(), 1);
}

#[test]
fn approval_a_refusal_counts_once_and_a_denial_is_not_asked_again() {
    let counted = |known: &[crate::bridge::store::ApprovalHistory],
                   sandbox: &str,
                   access: &enclos_protocol::approval::Access,
                   last,
                   since| {
        approvals::refusal_counted(
            known,
            sandbox,
            &approvals::NormalizedAccess::new(access),
            last,
            since,
        )
    };
    let mut denied = approval_sample();
    denied.state = "denied".into();
    denied.time = 0;
    let known = [crate::bridge::store::ApprovalHistory {
        approval: denied.clone(),
        through_ms: 100,
    }];
    let access = &denied.access;
    // Older than the bridge's first collection: never asked.
    assert!(counted(&[], "lab", access, 40, 50));
    // Completion covers pending retries, whatever the policy became since.
    assert!(counted(&known, "lab", access, 90, 50));
    assert!(counted(&known, "lab", access, 100, 50));
    // The proxy's explicit default port is the stored destination's other spelling.
    assert!(counted(&known, "lab", &network("example.com:443"), 90, 50));
    assert!(!counted(
        &known,
        "lab",
        &network("example.com:8443"),
        90,
        50
    ));
    // The next millisecond in the same second is a new refusal.
    assert!(!counted(&known, "lab", access, 101, 50));
    // Another sandbox, scope or opt-in is another request.
    assert!(!counted(&known, "other", access, 90, 50));
    let mut private = network("example.com:443");
    private.private = true;
    assert!(!counted(&known, "lab", &private, 90, 50));
    assert!(!counted(
        &known,
        "lab",
        &network("other.example.com"),
        90,
        50
    ));
    for state in ["pending", "applying"] {
        let mut waiting = known[0].clone();
        waiting.approval.state = state.into();
        assert!(counted(&[waiting], "lab", access, 500, 50));
    }
}

pub(super) mod refusal_collection {
    use super::*;
    use crate::model::net::{NetEvent, Reason, Verdict};
    use crate::model::sandbox::SandboxName;
    use crate::state::NetLogStore;

    pub(in crate::bridge::server) fn fixture() -> (
        tempfile::TempDir,
        crate::engine::Engine,
        SandboxName,
        Arc<Hub>,
        Store,
        Device,
    ) {
        let (dir, engine, name) = crate::engine::tests::policy::with_sandbox();
        let hub = Arc::new(Hub::new(
            Transport::Tailscale,
            no_whois(),
            dir.path().join("app.db"),
            crate::layout::Layout::at(dir.path().join("enclos")),
            vec![],
            vec![AgentEndpoint {
                name: format!("{name}/main"),
                runtime: "hermes".into(),
                socket: dir.path().join("not-connected.sock"),
                token: "fixture".into(),
            }],
            Some("owner@example.com".into()),
            SILENCE,
        ));
        let store = hub.store().unwrap();
        let device = avatar_device("phone", "owner@example.com");
        store.add_device(&device).unwrap();
        let policy = engine.mobile_policy(&name).unwrap();
        let change = enclos_protocol::policy::PolicyChange {
            field: "mode".into(),
            before: Some("public".into()),
            after: Some("allowlist".into()),
        };
        let preview = engine
            .mobile_policy_preview(&name, &policy.base, &change)
            .unwrap();
        engine
            .mobile_policy_apply(
                &crate::model::audit::Actor {
                    user: "alice".into(),
                    host: "mac".into(),
                },
                &name,
                &policy.base,
                &preview.revision,
                &change,
            )
            .unwrap();
        // The log and request times below are explicit, independent of the clock.
        store.set_refusals_since(50).unwrap();
        (dir, engine, name, hub, store, device)
    }

    pub(in crate::bridge::server) fn refusal(
        hub: &Hub,
        name: &SandboxName,
        host: &str,
        port: u16,
        reason: Reason,
        at: i64,
    ) {
        refusal_at(
            hub,
            name,
            host,
            port,
            reason,
            crate::model::Timestamp::from_second(at).unwrap(),
        );
    }

    fn refusal_at(
        hub: &Hub,
        name: &SandboxName,
        host: &str,
        port: u16,
        reason: Reason,
        at: crate::model::Timestamp,
    ) {
        crate::state::sqlite::SqliteStateStore::new(
            hub.layout.state_db(),
            hub.layout.state_lock(),
            crate::state::Wait::Command,
        )
        .record(&NetEvent {
            at,
            sandbox: name.clone(),
            host: host.into(),
            port,
            method: "CONNECT".into(),
            address: None,
            verdict: Verdict::Denied,
            reason: Some(reason),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
            name_seen: None,
        })
        .unwrap();
    }

    fn cutoff(store: &Store, name: &SandboxName, request: &str) -> i64 {
        store
            .approval_history_since(name.as_str(), 0)
            .unwrap()
            .into_iter()
            .find(|a| a.approval.request == request)
            .unwrap()
            .through_ms
    }

    #[test]
    fn permanent_access_refusals_skip_storage_and_notification() {
        use enclos_protocol::approval::{Access, AccessKind};

        let (_dir, _engine, name, hub, store, device) = fixture();
        let (tx, rx) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(device.id, (device.person, tx, 0));
        let agent = format!("{name}/main");
        let path = |kind, target| Access {
            kind,
            target,
            private: false,
        };
        let write = |target: &str| path(AccessKind::Write, target.into());
        let read = |target: &str| path(AccessKind::Read, target.into());
        let home = hub.layout.user_home().display().to_string();
        let protected = hub.layout.state_db();
        for (access, expected) in [
            (
                network("*.example.com:8443"),
                "one destination, without a wildcard",
            ),
            (network("*"), "one destination, without a wildcard"),
            (network("127.0.0.1"), "never reachable"),
            (write("/"), "one absolute path"),
            (write("relative/project"), "one absolute path"),
            (write(&format!("{home}/./project")), "one absolute path"),
            (write(&home), "specific writable path inside it"),
            (read("relative/notes.txt"), "Use the absolute path"),
            (
                write(protected.to_str().unwrap()),
                "files protected by enclos",
            ),
            (read(protected.to_str().unwrap()), "provide shareable files"),
            (
                read(
                    protected
                        .with_file_name("state.db-journal")
                        .to_str()
                        .unwrap(),
                ),
                "provide shareable files",
            ),
        ] {
            let told = hub
                .request_access(&store, &agent, None, access, "Request access")
                .unwrap_err();
            assert!(told.contains(expected), "{told}");
        }

        // There is no agent to answer for a proxy refusal.
        refusal(&hub, &name, "127.0.0.1", 443, Reason::NotAllowed, 100);
        hub.collect_refusals(&store).unwrap();
        assert!(store.approvals().unwrap().is_empty());
        assert!(
            store
                .approval_history_since(name.as_str(), i64::MIN)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            rx.try_recv().unwrap_err(),
            std::sync::mpsc::TryRecvError::Empty
        );
    }

    #[test]
    fn other_unavailable_access_requests_are_stored_and_notified() {
        use enclos_protocol::approval::{Access, AccessKind};

        let (_dir, _engine, name, hub, store, device) = fixture();
        let (tx, rx) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(device.id, (device.person, tx, 0));
        let agent = format!("{name}/main");
        let denied = hub.layout.user_home().join(".ssh/id_ed25519");
        let mut private = network("api.example.com");
        private.private = true;
        for (access, expected) in [
            (private, "policy editor"),
            (
                Access {
                    kind: AccessKind::Read,
                    target: hub
                        .layout
                        .state_db()
                        .with_file_name("state-db-journal")
                        .display()
                        .to_string(),
                    private: false,
                },
                "Read denials protect sensitive paths",
            ),
            (
                Access {
                    kind: AccessKind::Read,
                    target: denied.display().to_string(),
                    private: false,
                },
                "Read denials protect sensitive paths",
            ),
            // A write rejected by policy validation must stay visible.
            (
                Access {
                    kind: AccessKind::Write,
                    target: denied.display().to_string(),
                    private: false,
                },
                "filesystem.write",
            ),
        ] {
            hub.request_access(&store, &agent, None, access.clone(), "Request access")
                .unwrap();
            let requests = store.approvals().unwrap();
            let expected_access = crate::engine::normalized(&access);
            let stored = requests
                .iter()
                .find(|a| a.access == expected_access)
                .unwrap();
            assert_eq!(stored.state, "pending");
            assert!(!stored.available);
            assert!(
                stored.reason.as_deref().unwrap().contains(expected),
                "{:?}",
                stored.reason
            );
            assert!(matches!(rx.try_recv().unwrap(), ToDevice::Approval(a)
                if a.request == stored.request && !a.available && a.reason == stored.reason));
        }
    }

    #[test]
    fn explicit_network_already_allowed_skips_storage_and_notification() {
        let (_dir, engine, name, hub, store, device) = fixture();
        allow(&engine, &name, "*.example.com:8443");
        let (tx, rx) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(device.id, (device.person, tx, 0));
        let agent = format!("{name}/main");
        let told = hub
            .request_access(
                &store,
                &agent,
                None,
                network("API.Example.com.:8443"),
                "Fetch",
            )
            .unwrap_err();
        assert!(told.contains("already lets the sandbox connect"), "{told}");
        assert!(told.contains("no approval request was sent"), "{told}");
        assert!(
            told.contains("something other than a missing host or port grant"),
            "{told}"
        );
        assert!(told.chars().count() <= 512);
        assert!(store.approvals().unwrap().is_empty());
        assert!(
            store
                .approval_history_since(name.as_str(), i64::MIN)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            rx.try_recv().unwrap_err(),
            std::sync::mpsc::TryRecvError::Empty
        );

        // The same wildcard covers the name but only on the port granted.
        hub.request_access(
            &store,
            &agent,
            None,
            network("api.example.com:8444"),
            "Fetch",
        )
        .unwrap();
        assert_eq!(store.approvals().unwrap().len(), 1);
        assert!(matches!(rx.try_recv().unwrap(), ToDevice::Approval(a) if a.state == "pending"));
    }

    #[test]
    fn explicit_network_address_refusals_keep_allowed_requests_visible() {
        for reason in [Reason::PrivateAddress, Reason::BlockedAddress] {
            let (_dir, engine, name, hub, store, device) = fixture();
            allow(&engine, &name, "*.example.com:8443");
            let (tx, rx) = channel();
            hub.devices
                .lock()
                .unwrap()
                .insert(device.id, (device.person, tx, 0));
            let agent = format!("{name}/main");
            let access = network("api.example.com:8443");

            let told = hub
                .request_access(&store, &agent, None, access.clone(), "Fetch")
                .unwrap_err();
            assert!(told.contains("already lets the sandbox connect"), "{told}");
            assert!(store.approvals().unwrap().is_empty());
            assert_eq!(
                rx.try_recv().unwrap_err(),
                std::sync::mpsc::TryRecvError::Empty
            );

            refusal(&hub, &name, "other.example.com", 8443, reason, 99);
            let told = hub
                .request_access(&store, &agent, None, access.clone(), "Fetch")
                .expect_err("a refusal for another host should leave the shortcut available");
            assert!(told.contains("already lets the sandbox connect"), "{told}");
            assert!(store.approvals().unwrap().is_empty());
            assert_eq!(
                rx.try_recv().unwrap_err(),
                std::sync::mpsc::TryRecvError::Empty
            );

            refusal(&hub, &name, "API.Example.com.", 8443, reason, 100);
            hub.request_access(&store, &agent, None, access.clone(), "Fetch")
                .unwrap();
            let requests = store.approvals().unwrap();
            assert_eq!(requests.len(), 1);
            let stored = &requests[0];
            assert_eq!(stored.access, access);
            assert_eq!(stored.agent, agent);
            assert_eq!(stored.state, "pending");
            assert!(matches!(
                rx.try_recv().unwrap(),
                ToDevice::Approval(a) if a.request == stored.request
                    && a.access == access && a.state == "pending"
            ));
        }
    }

    #[test]
    fn explicit_network_same_host_non_address_refusals_keep_the_already_allowed_answer() {
        // These synthetic refusals exercise the query's handling of non-address
        // reasons. The proxy logs ResolveFailed and ConnectFailed as Allowed
        // once policy accepts the destination.
        let non_address = [
            Reason::NotAllowed,
            Reason::ResolveFailed,
            Reason::ConnectFailed,
            Reason::NameMismatch,
        ];
        let address = [Reason::PrivateAddress, Reason::BlockedAddress];
        for (i, reason) in non_address.into_iter().enumerate() {
            let (_dir, engine, name, hub, store, device) = fixture();
            allow(&engine, &name, "*.example.com:8443");
            let (tx, rx) = channel();
            hub.devices
                .lock()
                .unwrap()
                .insert(device.id, (device.person, tx, 0));
            let agent = format!("{name}/main");
            let access = network("api.example.com:8443");

            // The same host and port, written as the proxy may log it.
            refusal(&hub, &name, "API.Example.com.", 8443, reason, 100);
            let told = hub
                .request_access(&store, &agent, None, access.clone(), "Fetch")
                .expect_err("a refusal that is not about addresses keeps the shortcut");
            assert!(
                told.contains("already lets the sandbox connect"),
                "{reason:?}: {told}"
            );
            assert!(
                told.contains("no approval request was sent"),
                "{reason:?}: {told}"
            );
            assert!(store.approvals().unwrap().is_empty(), "{reason:?}");
            assert!(
                store
                    .approval_history_since(name.as_str(), i64::MIN)
                    .unwrap()
                    .is_empty(),
                "{reason:?}"
            );
            assert_eq!(
                rx.try_recv().unwrap_err(),
                std::sync::mpsc::TryRecvError::Empty,
                "{reason:?}"
            );

            // Paired control: an address refusal for that host still makes
            // the request visible, next to the non-address one.
            let by_address = address[i % address.len()];
            refusal(&hub, &name, "api.example.com", 8443, by_address, 101);
            hub.request_access(&store, &agent, None, access.clone(), "Fetch")
                .unwrap();
            let requests = store.approvals().unwrap();
            assert_eq!(requests.len(), 1, "{reason:?} then {by_address:?}");
            let stored = &requests[0];
            assert_eq!(stored.access, access);
            assert_eq!(stored.state, "pending");
            assert!(matches!(
                rx.try_recv().unwrap(),
                ToDevice::Approval(a) if a.request == stored.request
                    && a.access == access && a.state == "pending"
            ));
        }
    }

    #[test]
    fn explicit_network_address_refusals_keep_other_ports_on_the_same_host_visible() {
        let (_dir, engine, name, hub, store, device) = fixture();
        allow(&engine, &name, "*.example.com:443");
        allow(&engine, &name, "*.example.com:8443");
        let (tx, rx) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(device.id, (device.person, tx, 0));
        let agent = format!("{name}/main");
        refusal(
            &hub,
            &name,
            "api.example.com",
            443,
            Reason::PrivateAddress,
            100,
        );

        let ungranted = network("api.example.com:8444");
        hub.request_access(&store, &agent, None, ungranted.clone(), "Fetch")
            .unwrap();
        let requests = store.approvals().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].access, ungranted);
        assert_eq!(requests[0].state, "pending");
        assert!(matches!(
            rx.try_recv().unwrap(),
            ToDevice::Approval(a) if a.request == requests[0].request
                && a.access == ungranted && a.state == "pending"
        ));

        let granted = network("api.example.com:8443");
        hub.request_access(&store, &agent, None, granted.clone(), "Fetch")
            .expect("the same-host refusal on port 443 should keep port 8443 approval-visible");
        let after = store.approvals().unwrap();
        assert_eq!(after.len(), 2);
        let stored = after
            .iter()
            .find(|approval| approval.access == granted)
            .unwrap();
        assert_eq!(stored.state, "pending");
        assert!(matches!(
            rx.try_recv().unwrap(),
            ToDevice::Approval(a) if a.request == stored.request
                && a.access == granted && a.state == "pending"
        ));
    }

    #[test]
    fn explicit_network_already_allowed_keeps_private_requests_visible() {
        let (_dir, engine, name, hub, store, _device) = fixture();
        allow(&engine, &name, "printer.lan:8443");
        let literal = network("192.168.1.20:8443");
        let mut opt_in = literal.clone();
        opt_in.private = true;
        let plan = engine.access_plan(&name, &opt_in).unwrap();
        engine
            .approve_access(
                &crate::model::audit::Actor {
                    user: "alice".into(),
                    host: "mac".into(),
                },
                &name,
                &opt_in,
                &plan.revision,
            )
            .unwrap();
        let mut private = network("printer.lan:8443");
        private.private = true;
        let agent = format!("{name}/main");
        hub.request_access(&store, &agent, None, private, "Print")
            .unwrap();
        // A local-name suffix stays visible even when the agent omitted the
        // private flag and the active policy includes the name.
        hub.request_access(&store, &agent, None, network("printer.lan:8443"), "Print")
            .unwrap();
        // Even if the agent omits the private flag, keep the request when the
        // literal is private or the proxy logged a private-address refusal.
        refusal(
            &hub,
            &name,
            "printer.lan",
            8443,
            Reason::PrivateAddress,
            100,
        );
        for request in [network("printer.lan:8443"), literal] {
            hub.request_access(&store, &agent, None, request, "Print")
                .unwrap();
        }
        assert_eq!(store.approvals().unwrap().len(), 3);
    }

    #[test]
    fn explicit_network_already_allowed_keeps_unsettled_policy_requests_visible() {
        use crate::state::{StateStore, Wait, sqlite::SqliteStateStore};
        for pending in [false, true] {
            let (_dir, engine, name, hub, store, device) = fixture();
            let (tx, rx) = channel();
            hub.devices
                .lock()
                .unwrap()
                .insert(device.id, (device.person, tx, 0));
            allow(&engine, &name, "api.example.com:8443");
            let view = engine.policy(&name).unwrap();
            let edited = view
                .snapshot
                .overrides_text()
                .replace("api.example.com:8443", "other.example.com:8443");
            assert_ne!(edited, view.snapshot.overrides_text());
            if pending {
                let state = SqliteStateStore::new(
                    hub.layout.state_db(),
                    hub.layout.state_lock(),
                    Wait::Command,
                );
                let snapshot = crate::policy::resolve(&edited, None).unwrap();
                state
                    .save_pending(
                        &state.lock().unwrap(),
                        &name,
                        &snapshot,
                        None,
                        &crate::model::audit::Actor {
                            user: "alice".into(),
                            host: "mac".into(),
                        },
                        None,
                    )
                    .unwrap();
                // The file still matches active policy, so only the pending
                // record can prevent the immediate answer.
            } else {
                std::fs::write(view.file, edited).unwrap();
            }
            hub.request_access(
                &store,
                &format!("{name}/main"),
                None,
                network("api.example.com:8443"),
                "Fetch",
            )
            .unwrap();
            let requests = store.approvals().unwrap();
            assert_eq!(requests.len(), 1, "pending: {pending}");
            let stored = &requests[0];
            assert!(!stored.available);
            let expected = if pending {
                "pending"
            } else {
                "unapplied edits"
            };
            assert!(stored.reason.as_deref().unwrap().contains(expected));
            assert!(matches!(rx.try_recv().unwrap(), ToDevice::Approval(a)
                if a.request == stored.request && !a.available && a.reason == stored.reason));
        }
    }

    #[test]
    fn retries_while_pending_are_covered_by_the_later_decision() {
        let (_dir, engine, name, hub, store, device) = fixture();
        refusal(
            &hub,
            &name,
            "example.com",
            443,
            Reason::NotAllowed,
            crate::model::Timestamp::now().as_second(),
        );
        hub.collect_refusals(&store).unwrap();
        let request = store.approvals().unwrap().remove(0);
        // Cross the creation second without changing the request's stored time.
        let waiting = std::time::Instant::now();
        while crate::model::Timestamp::now().as_second() <= request.time {
            assert!(waiting.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        refusal(
            &hub,
            &name,
            "example.com",
            443,
            Reason::NotAllowed,
            crate::model::Timestamp::now().as_second(),
        );
        hub.collect_refusals(&store).unwrap();
        assert_eq!(store.approvals().unwrap().len(), 1);
        hub.decide_access(
            &store,
            &device,
            &device.person,
            &request.request,
            &request.revision,
            false,
        )
        .unwrap();
        let before = engine.policy(&name).unwrap().snapshot.id;
        allow(&engine, &name, "unrelated.example.com");
        assert_ne!(engine.policy(&name).unwrap().snapshot.id, before);
        hub.collect_refusals(&store).unwrap();
        let requests = store.approvals().unwrap();
        assert_eq!(requests.len(), 1, "pending retries belong to the denial");
        assert_eq!(requests[0].state, "denied");
    }

    #[test]
    fn old_https_refusals_stay_resolved_across_policy_changes_but_later_attempts_can_ask() {
        for close in [false, true] {
            let (_dir, engine, name, hub, store, device) = fixture();
            refusal_at(
                &hub,
                &name,
                "example.com",
                443,
                Reason::NotAllowed,
                crate::model::Timestamp::now(),
            );
            hub.collect_refusals(&store).unwrap();
            let request = store.approvals().unwrap().remove(0);
            assert_eq!(request.access, network("example.com"));
            assert_eq!(request.action, "Connect to example.com");
            assert!(request.agent.is_empty());
            if close {
                hub.close_access(&store, &device, &device.person, &request.request)
                    .unwrap();
            } else {
                hub.decide_access(
                    &store,
                    &device,
                    &device.person,
                    &request.request,
                    &request.revision,
                    false,
                )
                .unwrap();
            }
            hub.collect_refusals(&store).unwrap();
            assert_eq!(store.approvals().unwrap().len(), 1);

            let previous = engine.policy(&name).unwrap().snapshot.id;
            allow(&engine, &name, "unrelated.example.com");
            assert_ne!(engine.policy(&name).unwrap().snapshot.id, previous);
            hub.collect_refusals(&store).unwrap();
            let resolved = store.approvals().unwrap();
            assert_eq!(
                resolved.len(),
                1,
                "an old :443 refusal must not recreate a {} request after a policy change",
                if close { "closed" } else { "denied" }
            );
            assert_eq!(resolved[0].state, if close { "closed" } else { "denied" });
            assert_eq!(engine.net_log(&name, None).unwrap().len(), 1);

            refusal_at(
                &hub,
                &name,
                "example.com",
                443,
                Reason::NotAllowed,
                crate::model::Timestamp::from_millisecond(
                    cutoff(&store, &name, &request.request) + 1,
                )
                .unwrap(),
            );
            hub.collect_refusals(&store).unwrap();
            let requests = store.approvals().unwrap();
            assert_eq!(requests.len(), 2);
            let pending = requests.iter().find(|a| a.state == "pending").unwrap();
            assert_eq!(pending.access, network("example.com"));
            assert_ne!(pending.request, request.request);
            hub.collect_refusals(&store).unwrap();
            assert_eq!(store.approvals().unwrap().len(), 2);
        }
    }

    #[test]
    fn failed_requests_wait_for_a_later_refusal_but_explicit_retries_can_reopen() {
        let (_dir, _engine, name, hub, store, _device) = fixture();
        refusal_at(
            &hub,
            &name,
            "example.com",
            443,
            Reason::NotAllowed,
            crate::model::Timestamp::now(),
        );
        hub.collect_refusals(&store).unwrap();
        let mut request = store.approvals().unwrap().remove(0);
        assert!(store.claim_approval(&request.request).unwrap());
        request.state = "failed".into();
        store.put_approval(&request).unwrap();
        let failed_at = cutoff(&store, &name, &request.request);
        // Equality belongs to the failed request, including retries within its millisecond.
        refusal_at(
            &hub,
            &name,
            "example.com",
            443,
            Reason::NotAllowed,
            crate::model::Timestamp::from_millisecond(failed_at).unwrap(),
        );
        hub.collect_refusals(&store).unwrap();
        assert_eq!(
            store.approval(&request.request).unwrap().unwrap().state,
            "failed"
        );
        refusal_at(
            &hub,
            &name,
            "example.com",
            443,
            Reason::NotAllowed,
            crate::model::Timestamp::from_millisecond(failed_at + 1).unwrap(),
        );
        hub.collect_refusals(&store).unwrap();
        assert_eq!(
            store.approval(&request.request).unwrap().unwrap().state,
            "pending"
        );
        assert_eq!(store.approvals().unwrap().len(), 1);
        // Explicit authenticated retries do not have to cause another proxy refusal first.
        assert!(store.claim_approval(&request.request).unwrap());
        request.state = "failed".into();
        store.put_approval(&request).unwrap();
        let agent = format!("{name}/main");
        hub.request_access(&store, &agent, None, network("example.com"), "Retry")
            .unwrap();
        let reopened = store.approval(&request.request).unwrap().unwrap();
        assert_eq!(reopened.state, "pending");
        assert_eq!(reopened.agent, agent);
    }

    #[test]
    fn legacy_blocked_pending_requests_are_reused_by_raw_requests_and_collection() {
        for collect in [false, true] {
            let (_dir, _engine, name, hub, store, _device) = fixture();
            let mut legacy = approval_sample();
            legacy.request = "legacy-pending".into();
            legacy.sandbox = name.to_string();
            legacy.agent.clear();
            legacy.access = network("127.0.0.1");
            store.create_approval(&legacy).unwrap();
            if collect {
                refusal(&hub, &name, "127.0.0.1", 443, Reason::NotAllowed, 100);
                hub.collect_refusals(&store).unwrap();
            } else {
                hub.request_access(&store, name.as_str(), None, network("127.0.0.1"), "Retry")
                    .unwrap();
            }
            let requests = store.approvals().unwrap();
            assert_eq!(requests.len(), 1, "collect={collect}");
            assert_eq!(requests[0].request, legacy.request);
            assert_eq!(requests[0].access, legacy.access);
        }
    }

    #[test]
    fn legacy_blocked_completed_history_is_counted_after_a_policy_change() {
        let (_dir, engine, name, hub, store, _device) = fixture();
        let mut legacy = approval_sample();
        legacy.request = "legacy-denied".into();
        legacy.sandbox = name.to_string();
        legacy.agent.clear();
        legacy.access = network("127.0.0.1");
        store.create_approval(&legacy).unwrap();
        assert!(store.claim_approval(&legacy.request).unwrap());
        legacy.state = "denied".into();
        store.put_approval(&legacy).unwrap();
        refusal(&hub, &name, "127.0.0.1", 443, Reason::NotAllowed, 100);
        allow(&engine, &name, "unrelated.example.com");
        hub.collect_refusals(&store).unwrap();
        let requests = store.approvals().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].request, legacy.request);
        assert_eq!(requests[0].state, "denied");
    }

    #[test]
    fn legacy_blocked_decisions_keep_their_state_and_scope_keys() {
        for state in ["denied", "closed", "failed"] {
            let (_dir, engine, name, hub, store, device) = fixture();
            let access = network("127.0.0.1");
            let policy = engine.policy(&name).unwrap().snapshot.id;
            let key = crate::policy::sha256_hex(
                format!(
                    "{name}:{policy}:{}",
                    serde_json::to_string(&access).unwrap()
                )
                .as_bytes(),
            );
            let mut legacy = approval_sample();
            legacy.request = key.clone();
            legacy.sandbox = name.to_string();
            legacy.agent.clear();
            legacy.access = access;
            store.create_approval(&legacy).unwrap();
            if state == "closed" {
                store
                    .close_approval(&key, "pending", &key, &device.id, &device.person)
                    .unwrap();
            } else {
                assert!(store.claim_approval(&key).unwrap());
                legacy.state = state.into();
                store.put_approval(&legacy).unwrap();
            }
            for target in ["127.0.0.1", "127.0.0.1:443"] {
                hub.request_access(&store, name.as_str(), None, network(target), "Retry")
                    .unwrap();
                let requests = store.approvals().unwrap();
                assert_eq!(requests.len(), 1, "{state}, {target}");
                let stored = &requests[0];
                assert_eq!(stored.request, key);
                assert_eq!(stored.access.target, "127.0.0.1");
                assert_eq!(stored.state, state);
            }
        }
    }

    #[test]
    fn permanent_access_refusal_precedes_legacy_ipv6_decisions_outside_the_inbox_window() {
        for state in ["denied", "closed"] {
            let (_dir, engine, name, hub, store, device) = fixture();
            let (tx, rx) = channel();
            hub.devices
                .lock()
                .unwrap()
                .insert(device.id.clone(), (device.person.clone(), tx, 0));
            let raw = "[0:0:0:0:0:0:0:1]";
            let access = network(raw);
            let policy = engine.policy(&name).unwrap().snapshot.id;
            let key = crate::policy::sha256_hex(
                format!(
                    "{name}:{policy}:{}",
                    serde_json::to_string(&access).unwrap()
                )
                .as_bytes(),
            );
            let mut legacy = approval_sample();
            legacy.request = key.clone();
            legacy.sandbox = name.to_string();
            legacy.agent.clear();
            legacy.access = access;
            store.create_approval(&legacy).unwrap();
            if state == "closed" {
                assert!(
                    store
                        .close_approval(&key, "pending", &key, &device.id, &device.person)
                        .unwrap()
                );
            } else {
                assert!(store.claim_approval(&key).unwrap());
                legacy.state = state.into();
                store.put_approval(&legacy).unwrap();
            }
            for index in 0..201 {
                let mut later = approval_sample();
                later.request = format!("filler-{index}");
                later.sandbox = name.to_string();
                later.access = network("other.example.com");
                later.state = "approved".into();
                store.create_approval(&later).unwrap();
            }
            assert!(store.approvals().unwrap().iter().all(|a| a.request != key));
            let history_len = store
                .approval_history_since(name.as_str(), i64::MIN)
                .unwrap()
                .len();
            let told = hub
                .request_access(
                    &store,
                    &format!("{name}/main"),
                    None,
                    network(raw),
                    "Retry the same legacy request",
                )
                .unwrap_err();
            assert!(told.contains("never reachable"), "{state}: {told}");
            assert!(
                told.contains("Request one reachable host name or IP address"),
                "{state}: {told}"
            );
            assert_eq!(store.approval(&key).unwrap().unwrap().state, state);
            assert_eq!(
                store
                    .approval_history_since(name.as_str(), i64::MIN)
                    .unwrap()
                    .len(),
                history_len
            );
            assert_eq!(
                rx.try_recv().unwrap_err(),
                std::sync::mpsc::TryRecvError::Empty
            );
            assert!(
                store
                    .approvals()
                    .unwrap()
                    .iter()
                    .all(|a| a.state != "pending")
            );
        }
    }

    #[test]
    fn approved_private_hosts_do_not_request_access_for_logged_aliases() {
        let (_dir, engine, name, hub, store, _device) = fixture();
        for host in ["NAS.local", "nas.local."] {
            refusal(&hub, &name, host, 443, Reason::PrivateAddress, 100);
        }
        let mut access = network("nas.local");
        access.private = true;
        let plan = engine.access_plan(&name, &access).unwrap();
        engine
            .approve_access(
                &crate::model::audit::Actor {
                    user: "alice".into(),
                    host: "mac".into(),
                },
                &name,
                &access,
                &plan.revision,
            )
            .unwrap();
        hub.collect_refusals(&store).unwrap();
        assert!(
            store.approvals().unwrap().is_empty(),
            "approved canonical private host covers logged aliases"
        );
    }

    #[test]
    fn collected_requests_keep_distinct_ports_and_private_address_opt_ins() {
        let (_dir, _engine, name, hub, store, _device) = fixture();
        for (port, reason) in [
            (443, Reason::NotAllowed),
            (8443, Reason::NotAllowed),
            (443, Reason::PrivateAddress),
        ] {
            refusal(&hub, &name, "nas.local", port, reason, 100);
        }
        hub.collect_refusals(&store).unwrap();
        let requests = store.approvals().unwrap();
        assert_eq!(requests.len(), 3);
        let mut access: Vec<_> = requests
            .iter()
            .map(|a| (a.access.target.as_str(), a.access.private))
            .collect();
        access.sort();
        assert_eq!(
            access,
            [
                ("nas.local", false),
                ("nas.local", true),
                ("nas.local:8443", false)
            ]
        );
        hub.collect_refusals(&store).unwrap();
        assert_eq!(store.approvals().unwrap().len(), 3);
    }
}

#[test]
fn approval_the_collector_reads_only_a_sandboxs_recent_requests() {
    let (_dir, _hub, store) = approval_hub();
    for (request, sandbox, time) in [("r1", "lab", 10), ("r2", "lab", 20), ("r3", "other", 30)] {
        let mut a = approval_sample();
        a.request = request.into();
        a.sandbox = sandbox.into();
        a.time = time;
        a.state = "denied".into();
        store.create_approval(&a).unwrap();
    }
    let ids = |sandbox: &str, from: i64| {
        let mut ids: Vec<_> = store
            .approval_history_since(sandbox, from * 1000)
            .unwrap()
            .into_iter()
            .map(|a| a.approval.request)
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(ids("lab", 0), ["r1", "r2"]);
    assert_eq!(ids("lab", 20), ["r2"]);
    assert!(ids("lab", 21).is_empty());
    assert_eq!(ids("other", 0), ["r3"]);
}

#[test]
fn approval_refusals_are_collected_from_the_first_collection_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let first = Store::open(&path).unwrap().refusals_since().unwrap();
    assert!(first > 0);
    // Kept, not moved forward, by later collections and restarts.
    assert_eq!(Store::open(&path).unwrap().refusals_since().unwrap(), first);
}

#[test]
fn approval_requests_name_only_the_agents_own_conversations_or_groups() {
    let (_dir, _hub, store) = approval_hub();
    store
        .ensure_home("lab/main", "owner@example.com", true)
        .unwrap();
    let home = crate::bridge::store::home_id("lab/main");
    assert!(approvals::speaks_in(&store, "lab/main", &home));
    assert!(!approvals::speaks_in(&store, "lab/coder", &home));
    assert!(!approvals::speaks_in(&store, "other/main", &home));
    assert!(!approvals::speaks_in(&store, "lab/main", "unknown"));
}

/// A hub with no agent, its database in `dir`, and one connected device
/// for each of `people`: what each of them receives.
fn hub_with(
    dir: &std::path::Path,
    people: &[&str],
) -> (Hub, Vec<std::sync::mpsc::Receiver<ToDevice>>) {
    let mut devices = HashMap::new();
    let mut received = Vec::new();
    for (i, person) in people.iter().enumerate() {
        let (sender, receiver) = channel();
        devices.insert(format!("d-{i}"), ((*person).to_owned(), sender, i as u64));
        received.push(receiver);
    }
    let hub = Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.join("app.db"),
        crate::layout::Layout::at(dir.join("enclos")),
        vec![0; 32],
        Vec::new(),
        None,
        SILENCE,
    );
    *hub.devices.lock().unwrap() = devices;
    (hub, received)
}

#[test]
fn only_the_owner_moves_how_far_a_conversation_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let (hub, received) = hub_with(dir.path(), &["alice@example.com", "bob@example.com"]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    for id in ["m-1", "m-2", "m-3"] {
        store.add(id, "c-1", &From::Agent, "hi", "reply").unwrap();
    }
    let c1 = ConversationId::new("c-1").unwrap();
    let read_of = |store: &Store| store.conversation_info("c-1").unwrap().unwrap().read;
    // Another person's device: nothing moves, and nobody is told.
    read(&hub, &store, "bob@example.com", &c1, 2).unwrap();
    assert_eq!(read_of(&store), None);
    assert!(received.iter().all(|r| r.try_recv().is_err()));
    // The owner's: kept, and sent to the owner's devices only.
    read(&hub, &store, "alice@example.com", &c1, 2).unwrap();
    assert_eq!(read_of(&store), Some(2));
    match received[0].try_recv() {
        Ok(ToDevice::Conversation(info)) => assert_eq!(info.read, Some(2)),
        other => panic!("expected the conversation, got {other:?}"),
    }
    assert!(received[1].try_recv().is_err());
}

/// A hub serving `lab/<name>` for each of `names`, each with its plugin's
/// socket in `dir`, and no device yet.
pub(super) fn hub(dir: &std::path::Path, names: &[&str]) -> Arc<Hub> {
    let agents = names
        .iter()
        .map(|name| AgentEndpoint {
            name: format!("lab/{name}"),
            runtime: "hermes".to_owned(),
            socket: dir.join(format!("{name}.sock")),
            token: "t0ken".to_owned(),
        })
        .collect();
    Arc::new(Hub::new(
        Transport::Tailscale,
        no_whois(),
        dir.join("bridge.db"),
        crate::layout::Layout::at(dir.join("enclos")),
        vec![7; 32],
        agents,
        Some("alice@example.com".to_owned()),
        SILENCE,
    ))
}

/// A transport that knows no caller: these tests open no device connection.
fn no_whois() -> Whois {
    Arc::new(|_: &str| Err("no transport in this test".to_owned()))
}

/// One connection of a stand-in plugin: its `hello`'s capabilities, the
/// `commands` it sends then, and whether it closes after.
struct Answer {
    capabilities: Vec<Capability>,
    commands: Option<Vec<Command>>,
    closes: bool,
}

/// A stand-in plugin at `socket`: answers each connection in turn as
/// `answers` say, the last one kept open until the bridge closes it.
fn stand_in_plugin(socket: &std::path::Path, answers: Vec<Answer>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    std::thread::spawn(move || {
        for answer in answers {
            let (stream, _) = listener.accept().unwrap();
            let mut out = stream.try_clone().unwrap();
            let mut lines = BufReader::new(stream);
            let mut line = Vec::new();
            lines.read_until(b'\n', &mut line).unwrap();
            let mut send = |body: FromPlugin| {
                let id = MessageId::new(new_id().unwrap()).unwrap();
                out.write_all(&encode_line(&Envelope::new(id, body)))
                    .unwrap();
            };
            send(FromPlugin::Hello {
                runtime: "hermes".into(),
                agent: "main".into(),
                capabilities: answer.capabilities,
            });
            if let Some(commands) = answer.commands {
                send(FromPlugin::Commands { commands });
            }
            if !answer.closes {
                while lines.read_until(b'\n', &mut line).unwrap_or(0) > 0 {}
            }
        }
    });
}

fn command(name: &str, description: &str) -> Command {
    Command {
        name: name.to_owned(),
        description: description.to_owned(),
        args: None,
    }
}

/// Waits up to 5 seconds for `done`.
fn until(done: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(5), "never came");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_agents_commands_are_cleaned_kept_and_sent_to_every_device() {
    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["main"]);
    stand_in_plugin(
        &dir.path().join("main.sock"),
        vec![
            Answer {
                capabilities: vec![Capability::Commands],
                commands: Some(vec![
                    command("new", "Start\u{202E} a new\n session"),
                    command("Bad Name", "left out"),
                ]),
                closes: true,
            },
            Answer {
                capabilities: Vec::new(),
                commands: None,
                closes: false,
            },
        ],
    );
    let (alice, from_alice) = channel();
    let (bob, from_bob) = channel();
    let (carol, from_carol) = channel();
    {
        let mut devices = hub.devices.lock().unwrap();
        devices.insert("d-1".to_owned(), ("alice@example.com".to_owned(), alice, 1));
        devices.insert("d-2".to_owned(), ("bob@example.com".to_owned(), bob, 2));
        devices.insert("d-3".to_owned(), ("carol@example.com".to_owned(), carol, 3));
    }
    // Bob as sharing would show him the agent (ADR 0043, proposed); Carol
    // is shown none, and is sent nothing of it.
    hub.show_to("bob@example.com", ["lab/main"]);
    let listed = |commands: Vec<Command>| ToDevice::Commands {
        agent: "lab/main".to_owned(),
        commands,
    };
    let cleaned = vec![command("new", "Start a new session")];

    hub.plugin("lab/main").unwrap();
    for device in [&from_alice, &from_bob] {
        let got = device.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, listed(cleaned.clone()));
    }
    assert!(from_carol.try_recv().is_err());
    // Kept once the plugin is gone, and sent after the agents' list.
    until(|| !hub.plugins.lock().unwrap().contains_key("lab/main"));
    let answer = hub
        .agents_answer(&hub.store().unwrap(), "alice@example.com")
        .unwrap()
        .unwrap();
    assert!(matches!(&answer[0], ToDevice::AgentsList { agents } if agents.len() == 1));
    assert_eq!(answer[1..], [listed(cleaned)]);

    // Connected again without the capability: its old list is dropped.
    hub.plugin("lab/main").unwrap();
    for device in [&from_alice, &from_bob] {
        let got = device.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, listed(Vec::new()));
    }
    assert_eq!(
        hub.agents_answer(&hub.store().unwrap(), "alice@example.com")
            .unwrap()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_plugin_that_stalls_its_hello_holds_up_no_other_agent() {
    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["slow", "main"]);
    // `slow` takes the connection and says nothing until released.
    let slow = std::os::unix::net::UnixListener::bind(dir.path().join("slow.sock")).unwrap();
    let (accepted, was_accepted) = channel();
    let (release, released) = channel::<()>();
    std::thread::spawn(move || {
        let (stream, _) = slow.accept().unwrap();
        accepted.send(()).unwrap();
        let _ = released.recv();
        drop(stream);
    });
    stand_in_plugin(
        &dir.path().join("main.sock"),
        vec![Answer {
            capabilities: vec![Capability::Commands],
            commands: None,
            closes: false,
        }],
    );

    hub.open_plugins();
    was_accepted.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(hub.opening_all.load(Ordering::SeqCst), "one pass, running");
    hub.open_plugins(); // another request while it runs: no second pass

    let started = std::time::Instant::now();
    assert!(matches!(
        &hub.agents_answer(&hub.store().unwrap(), "alice@example.com")
            .unwrap()
            .unwrap()[0],
        ToDevice::AgentsList { .. }
    ));
    hub.plugin("lab/main").unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "waited {:?} on another agent's hello",
        started.elapsed()
    );

    drop(release);
    until(|| !hub.opening_all.load(Ordering::SeqCst));
    assert!(!hub.plugins.lock().unwrap().contains_key("lab/slow"));
}

#[test]
fn an_agents_message_goes_to_its_own_conversation_else_to_its_home() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    let host = Some("victor@example.com");
    store
        .conversation("c-a", "lab", "a", "alice@example.com")
        .unwrap();
    store
        .conversation("c-b", "lab", "b", "bob@example.com")
        .unwrap();
    let id = |s: &str| ConversationId::new(s).unwrap();
    assert_eq!(
        destination(&store, host, "lab/a", id("c-a")),
        Ok(Some(id("c-a")))
    );
    // Another agent's conversation, or one the bridge does not know: Home,
    // the host's person's.
    for other in ["c-b", "c-unknown"] {
        assert_eq!(
            destination(&store, host, "lab/a", id(other)),
            Ok(Some(id("home.lab.a")))
        );
    }
    assert_eq!(
        store.owner("home.lab.a").unwrap().as_deref(),
        Some("victor@example.com")
    );
    // An agent whose Home's id the protocol refuses (longer than an id may
    // be): nothing, which the caller acknowledges.
    let long = format!("lab/{}", "a".repeat(130));
    assert_eq!(destination(&store, host, &long, id("c-unknown")), Ok(None));
    assert_eq!(store.conversation_info(&home_id(&long)).unwrap(), None);
}

/// A forgotten agent's message for no conversation of its own goes
/// nowhere, and its deleted Home is not made again; once it is set up
/// again, such a message goes to its new Home (ADR 0067).
#[test]
fn a_forgotten_agents_message_has_no_home_until_it_is_set_up_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    let host = "victor@example.com";
    store.claim_host(host).unwrap();
    let id = |s: &str| ConversationId::new(s).unwrap();
    assert_eq!(
        destination(&store, Some(host), "lab/a", id("c-unknown")),
        Ok(Some(id("home.lab.a")))
    );
    store.forget_agent("lab/a", host, "phone").unwrap();
    for conversation in ["c-unknown", "home.lab.a"] {
        assert_eq!(
            destination(&store, Some(host), "lab/a", id(conversation)),
            Ok(None)
        );
    }
    assert_eq!(store.conversation_info("home.lab.a").unwrap(), None);
    assert_eq!(store.claim_home("lab/a").unwrap(), "home.lab.a.2");
    assert_eq!(
        destination(&store, Some(host), "lab/a", id("c-unknown")),
        Ok(Some(id("home.lab.a.2")))
    );
    assert_eq!(store.owner("home.lab.a.2").unwrap().as_deref(), Some(host));
}

#[test]
fn a_forgotten_device_is_unpaired_and_logged() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    let phone = Device {
        id: "d-1".to_owned(),
        name: "Pixel".to_owned(),
        person: "alice@example.com".to_owned(),
        noise_key: vec![1; 32],
        device_key: vec![2; 32],
        push_key: vec![3; 32],
        push_token: None,
        paired: 1,
        seen: None,
        node: Some("n-pixel".to_owned()),
    };
    store.add_device(&phone).unwrap();
    let (hub, _) = hub_with(dir.path(), &[]);
    let log = crate::layout::Layout::at(dir.path().join("enclos")).audit_log();
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "").unwrap();
    forget(&hub, &store, &phone, "alice@example.com").unwrap();
    // Its keys find no device: `connection` refuses the next `auth` with
    // them as "an unknown device".
    assert_eq!(store.device_by_noise_key(&phone.noise_key).unwrap(), None);
    assert!(store.devices().unwrap().is_empty());
    let last = store.log_lines(1).unwrap().pop().unwrap();
    assert_eq!(
        (
            last.device.as_deref(),
            last.person.as_deref(),
            last.event.as_str(),
            last.reason.as_deref()
        ),
        (
            Some("d-1"),
            Some("alice@example.com"),
            "unpaired",
            Some("forgotten on the device")
        )
    );
}

/// An agent's message in `c-1` of `lab/main`, as the plugin leg gives it.
fn agent_says(text: &str) -> ConversationMessage {
    ConversationMessage {
        heard: None,
        voice: None,
        spoken: false,
        suggested_replies: Vec::new(),
        question: None,
        held_task: None,
        task_event: None,
        routine: None,
        conversation: ConversationId::new("c-1").unwrap(),
        agent: "lab/main".to_owned(),
        from: "agent".to_owned(),
        text: text.to_owned(),
        kind: "reply".to_owned(),
        time: 0,
        seq: 0,
        attachments: Vec::new(),
    }
}

#[test]
fn a_message_takes_at_most_ten_files() {
    let (dir, home, inbox, _media) = folders();
    let (hub, _) = hub_with(dir.path(), &[]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    let files: Vec<OutAttachment> = (0..12)
        .map(|i| {
            let file = format!("f{i}.png");
            std::fs::write(inbox.join(&file), b"x").unwrap();
            out(&file)
        })
        .collect();
    let id = MessageId::new("m-1").unwrap();
    hub.store_agent_text(
        &store,
        &id,
        agent_says("files"),
        &files,
        &home,
        &From::Agent,
    )
    .unwrap()
    .unwrap();
    assert_eq!(store.attachments_of("m-1").unwrap().len(), MAX_ATTACHMENTS);
    assert!(!inbox.join("f0.png").exists(), "taken");
    assert!(inbox.join("f11.png").exists(), "not taken");
}

#[test]
fn a_message_whose_files_cannot_be_recorded_is_not_stored_and_keeps_them() {
    let (dir, home, inbox, media) = folders();
    let (hub, _) = hub_with(dir.path(), &[]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute_batch("DROP TABLE attachments")
        .unwrap();
    std::fs::write(inbox.join("a6.png"), b"x").unwrap();
    let id = MessageId::new("m-1").unwrap();
    let stored = hub.store_agent_text(
        &store,
        &id,
        agent_says("a file"),
        &[out("a6.png")],
        &home,
        &From::Agent,
    );
    // Not stored, so not acknowledged: the plugin sends it again, and its
    // file is still there for it.
    assert!(stored.is_err());
    assert!(!store.has_message("m-1").unwrap());
    assert!(inbox.join("a6.png").exists());
    assert_eq!(copies(&media), 0, "no orphan");
}

#[test]
fn a_message_sent_again_is_stored_once_and_its_files_left_behind_are_removed() {
    let (dir, home, inbox, media) = folders();
    let (hub, _) = hub_with(dir.path(), &[]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    std::fs::write(inbox.join("a7.png"), b"x").unwrap();
    let id = MessageId::new("m-1").unwrap();
    let say = || {
        hub.store_agent_text(
            &store,
            &id,
            agent_says("a file"),
            &[out("a7.png")],
            &home,
            &From::Agent,
        )
    };
    assert!(say().unwrap().is_some());
    assert_eq!(store.attachments_of("m-1").unwrap().len(), 1);
    // The bridge stopped after storing it, before removing the plugin's
    // copy, and before its `ack`: the plugin sends it again.
    std::fs::write(inbox.join("a7.png"), b"x").unwrap();
    assert_eq!(say().unwrap(), None);
    assert!(!inbox.join("a7.png").exists());
    assert_eq!(store.attachments_of("m-1").unwrap().len(), 1);
    assert_eq!(copies(&media), 1);
}

#[test]
fn a_name_whose_devices_cannot_be_read_answers_internal() {
    use enclos_protocol::plugin::ErrorCode;
    let (dir, hub, store) = diagnostic_approval_hub();
    hub.add_served([AgentEndpoint {
        name: "lab/main".into(),
        runtime: "hermes".into(),
        socket: dir.path().join("not-connected.sock"),
        token: "fixture".into(),
    }]);
    let owner = avatar_device("phone", "owner@example.com");
    store.add_device(&owner).unwrap();
    rusqlite::Connection::open(&hub.store_path)
        .unwrap()
        .execute_batch("DROP TABLE devices; CREATE TABLE devices (broken INTEGER);")
        .unwrap();
    let agent = hub.agents()[0].name.clone();
    let error = hub
        .get_agent_name(&store, &owner, &owner.person, &agent, "get".into())
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
}

#[test]
fn a_photos_orientation_tag_is_applied_before_it_is_dropped() {
    use image::ImageEncoder;
    // Red left, blue right; tagged "rotate 90° clockwise": red on top
    let wide = image::RgbImage::from_fn(40, 20, |x, _| {
        if x < 20 {
            image::Rgb([255, 0, 0])
        } else {
            image::Rgb([0, 0, 255])
        }
    });
    let exif = [
        0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x01, 0x12, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut jpeg = Vec::new();
    let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 95);
    encoder.set_exif_metadata(exif.to_vec()).unwrap();
    encoder
        .write_image(&wide, 40, 20, image::ExtendedColorType::Rgb8)
        .unwrap();
    let stored = image::load_from_memory(&super::avatars::normalize(&jpeg).unwrap())
        .unwrap()
        .to_rgb8();
    let (top, bottom) = (stored.get_pixel(128, 20), stored.get_pixel(128, 235));
    assert!(top[0] > 200 && top[2] < 60, "{top:?}");
    assert!(bottom[2] > 200 && bottom[0] < 60, "{bottom:?}");
}

#[test]
fn home_keeps_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let (hub, _received) = hub_with(dir.path(), &["alice@example.com"]);
    let hub = Arc::new(hub);
    let store = hub.store().unwrap();
    store
        .ensure_home("lab/main", "alice@example.com", true)
        .unwrap();
    let home = ConversationId::new("home.lab.main").unwrap();
    // Neither renamed nor cleared, which would let the runtime's names in
    for title in ["Mine", ""] {
        rename(&hub, &store, "alice@example.com", &home, title).unwrap();
    }
    let titled = store
        .conversations("alice@example.com")
        .unwrap()
        .into_iter()
        .find(|c| c.id == "home.lab.main")
        .unwrap();
    assert_eq!(titled.title.as_deref(), Some("Home"));
}

#[test]
fn a_capability_the_bridge_does_not_know_is_not_shown() {
    let announced: Vec<Capability> =
        serde_json::from_value(serde_json::json!(["notify", "commands"])).unwrap();
    assert_eq!(known(announced), vec![Capability::Commands]);
}

#[test]
fn an_approval_request_is_one_per_scope_and_a_failed_one_is_asked_again() {
    let (_dir, hub, store) = approval_hub();
    hub.request_access(&store, "lab/main", None, network("api.example.com"), "")
        .unwrap();
    hub.request_access(&store, "lab/main", None, network("API.example.com"), "")
        .unwrap();
    let saved = store.approvals().unwrap();
    assert_eq!(saved.len(), 1, "{saved:?}");
    // It failed, changing nothing: the agent may ask again
    let mut failed = saved[0].clone();
    assert!(store.claim_approval(&failed.request).unwrap());
    failed.state = "failed".into();
    store.put_approval(&failed).unwrap();
    hub.request_access(&store, "lab/main", None, network("api.example.com"), "")
        .unwrap();
    assert_eq!(
        store.approval(&failed.request).unwrap().unwrap().state,
        "pending"
    );
}

#[test]
fn review_presentation_import_is_recorded_in_the_device_log() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    store
        .import_presentation("lab/coder", Some("Imported name"), Some(b"photo"))
        .unwrap();
    let log = store.log_lines(10).unwrap();
    assert!(log.iter().any(|line| line.event == "agent.name.set"));
    assert!(log.iter().any(|line| line.event == "agent.avatar.set"));
}

#[test]
fn review_imported_presentation_reaches_connected_paired_devices_without_relisting() {
    let (_dir, hub, store) = photo_hub();
    let phone = avatar_device("phone", "owner@example.com");
    store.add_device(&phone).unwrap();
    let (tx, rx) = channel();
    let (unpaired_tx, unpaired_rx) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert(phone.id.clone(), (phone.person.clone(), tx, 1));
    hub.devices
        .lock()
        .unwrap()
        .insert("unpaired".into(), (phone.person.clone(), unpaired_tx, 2));
    hub.broadcast_presentation_changes(&store).unwrap();
    assert!(rx.try_recv().is_err());
    store
        .import_presentation("lab/coder", Some("Imported name"), Some(b"photo"))
        .unwrap();
    hub.broadcast_presentation_changes(&store).unwrap();
    let ToDevice::AgentName(name) = rx.try_recv().unwrap() else {
        panic!("missing name")
    };
    assert_eq!(name.display_name.as_deref(), Some("Imported name"));
    let ToDevice::AgentAvatar(photo) = rx.try_recv().unwrap() else {
        panic!("missing photo")
    };
    assert!(photo.image.is_some());
    assert!(unpaired_rx.try_recv().is_err());
    hub.broadcast_presentation_changes(&store).unwrap();
    assert!(rx.try_recv().is_err());
    store.import_presentation("lab/coder", None, None).unwrap();
    hub.broadcast_presentation_changes(&store).unwrap();
    let ToDevice::AgentName(name) = rx.try_recv().unwrap() else {
        panic!("missing clear")
    };
    assert!(name.display_name.is_none());
    let ToDevice::AgentAvatar(photo) = rx.try_recv().unwrap() else {
        panic!("missing clear")
    };
    assert!(photo.image.is_none());
}

#[test]
fn a_file_the_bridge_cannot_copy_fails_its_message_and_one_the_sandbox_spoiled_is_left_out() {
    let (dir, home, inbox, media) = folders();
    let (hub, _) = hub_with(dir.path(), &[]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    std::fs::write(inbox.join("a8.png"), b"x").unwrap();
    std::fs::write(inbox.join("a9.png"), b"y").unwrap();
    // The bridge's media folder cannot be made, as on a full disk.
    std::fs::write(&media, b"not a folder").unwrap();
    let say = |id: &str, files: &[OutAttachment]| {
        hub.store_agent_text(
            &store,
            &MessageId::new(id).unwrap(),
            agent_says("a chart"),
            files,
            &home,
            &From::Agent,
        )
    };
    // Not stored, so not acknowledged: the plugin sends it again, its
    // files still there.
    assert!(say("m-1", &[out("a8.png"), out("a9.png")]).is_err());
    assert!(!store.has_message("m-1").unwrap());
    assert!(inbox.join("a8.png").exists() && inbox.join("a9.png").exists());
    // Room again: stored with both.
    std::fs::remove_file(&media).unwrap();
    assert!(
        say("m-1", &[out("a8.png"), out("a9.png")])
            .unwrap()
            .is_some()
    );
    assert_eq!(store.attachments_of("m-1").unwrap().len(), 2);
    assert_eq!(copies(&media), 2);
    assert!(!inbox.join("a8.png").exists());
    // A file the sandbox spoiled (here a link) is left out, and the
    // message stored without it: sent again, it would carry it again.
    std::os::unix::fs::symlink(dir.path().join("secret"), inbox.join("link.png")).unwrap();
    assert!(say("m-2", &[out("link.png")]).unwrap().is_some());
    assert!(store.attachments_of("m-2").unwrap().is_empty());
}

#[test]
fn files_copied_for_a_message_the_bridge_had_not_stored_when_it_stopped_are_removed_at_start() {
    let (dir, home, inbox, media) = folders();
    let (hub, _) = hub_with(dir.path(), &[]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    std::fs::write(inbox.join("b1.png"), b"x").unwrap();
    std::fs::write(inbox.join("b2.png"), b"y").unwrap();
    // The bridge stopped after copying b1, before storing its message.
    let lost = take_attachment(&home, &media, "c-1", &out("b1.png")).unwrap();
    // And after storing b2's, before moving its copy into place.
    let kept = take_attachment(&home, &media, "c-1", &out("b2.png")).unwrap();
    let pieces = [("m-2".to_owned(), "a chart".to_owned())];
    store
        .add_pieces(
            &pieces,
            "c-1",
            &From::Agent,
            "reply",
            std::slice::from_ref(&kept.stored),
        )
        .unwrap()
        .unwrap();
    sweep_incoming(&store, &media);
    assert!(!lost.copy.exists());
    assert!(!media.join(&lost.stored.id).exists());
    assert_eq!(std::fs::read(media.join(&kept.stored.id)).unwrap(), b"y");
    assert_eq!(copies(&media), 1);
}

#[test]
fn a_policy_or_list_too_large_for_one_message_is_answered_with_why() {
    use enclos_protocol::device::SandboxInfo;
    use enclos_protocol::plugin::ErrorCode;
    use enclos_protocol::policy::PolicyState;
    let policy = |reason: usize| {
        ToDevice::SandboxPolicy(PolicyState {
            sandbox: "lab".into(),
            version: 1,
            base: "b".into(),
            editable: true,
            reason: Some("x".repeat(reason)),
            fields: Vec::new(),
            of: "get-1".into(),
        })
    };
    let of = MessageId::new("get-1").unwrap();
    assert_eq!(policy::fitting(policy(10), &of), policy(10));
    let ToDevice::Error(error) = policy::fitting(policy(70_000), &of) else {
        panic!("sent as it is");
    };
    assert_eq!(error.of, Some(of.clone()));
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert!(
        error.message.contains("enclos policy show lab"),
        "{}",
        error.message
    );
    let sandboxes = (0..3_000)
        .map(|n| SandboxInfo {
            sandbox: format!("sandbox-{n}"),
            runtime: Some("hermes".into()),
            state: "running".into(),
            runtime_version: None,
            runtime_release: None,
            runtime_outdated: None,
        })
        .collect();
    assert!(matches!(
        policy::fitting(ToDevice::SandboxesList { sandboxes }, &of),
        ToDevice::Error(_)
    ));
    // Not broadcast at all: sealed, it would end the device's connection.
    let dir = tempfile::tempdir().unwrap();
    let (hub, received) = hub_with(dir.path(), &["alice@example.com"]);
    hub.deliver_fitting("alice@example.com", policy(70_000));
    hub.deliver_fitting("alice@example.com", policy(10));
    assert_eq!(received[0].try_recv().ok(), Some(policy(10)));
    assert!(received[0].try_recv().is_err());
}

#[test]
fn a_long_provisioning_failure_still_fits_one_message() {
    let of = MessageId::new("install-1").unwrap();
    let long = format!("installer refused: {}", "line of output\n".repeat(5_000));
    let failed = operation_failed(of.clone(), &long);
    assert!(agent_names::agent_message_fits(&failed).unwrap());
    let ToDevice::Error(error) = failed else {
        panic!("not an error");
    };
    assert_eq!(error.of, Some(of.clone()));
    assert_eq!(error.code, ErrorCode::OperationFailed);
    assert!(
        error
            .message
            .starts_with("installer refused: line of output line")
    );
    // A short one goes as it is
    let ToDevice::Error(error) = operation_failed(of, "installer refused the operation") else {
        panic!("not an error");
    };
    assert_eq!(error.message, "installer refused the operation");
}

#[test]
fn an_edit_is_measured_against_the_policy_it_would_make() {
    use enclos_protocol::policy::{PolicyChange, PolicyField, PolicyState, PolicyValue};
    let of = MessageId::new("apply-1").unwrap();
    let state = |reason: usize| PolicyState {
        sandbox: "lab".into(),
        version: 1,
        base: "b".into(),
        editable: true,
        reason: Some("x".repeat(reason)),
        fields: vec![PolicyField {
            key: "allow".into(),
            label: "Allowed destinations".into(),
            multiple: true,
            editable: true,
            choices: Vec::new(),
            values: vec![PolicyValue {
                value: "example.com".into(),
                source: "Sandbox".into(),
                locked: false,
            }],
        }],
        of: String::new(),
    };
    let fits = |reason: usize| {
        let mut s = state(reason);
        s.of = of.to_string();
        agent_names::agent_message_fits(&ToDevice::SandboxPolicy(s)).unwrap()
    };
    // The longest reason that still lets the policy reach the phone
    let (mut low, mut high) = (0, 70_000);
    while low + 1 < high {
        let middle = (low + high) / 2;
        if fits(middle) {
            low = middle
        } else {
            high = middle
        }
    }
    let change = |after: Option<usize>| PolicyChange {
        field: "allow".into(),
        before: None,
        after: after.map(|n| format!("{}.example.com", "a".repeat(n))),
    };
    // At the limit, an added entry would not reach it
    assert!(!policy::fits_once_applied(
        &state(low),
        &change(Some(1)),
        &of
    ));
    // With room, it would; a removal never grows it
    assert!(policy::fits_once_applied(
        &state(low - 2_000),
        &change(Some(200)),
        &of
    ));
    assert!(!policy::fits_once_applied(
        &state(low - 2_000),
        &change(Some(2_000)),
        &of
    ));
    assert!(policy::fits_once_applied(
        &state(low - 1_000),
        &change(None),
        &of
    ));
}

/// A stand-in plugin at `socket` that says hello with `capabilities`, then
/// sends what the test gives it (`None` closes the connection), and passes
/// on what the bridge sends it.
fn scripted_plugin(
    socket: &std::path::Path,
    capabilities: Vec<Capability>,
) -> (
    std::sync::mpsc::Sender<Option<FromPlugin>>,
    std::sync::mpsc::Receiver<FromBridge>,
) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    let (script, lines) = channel::<Option<FromPlugin>>();
    let (heard, from_bridge) = channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut out = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).unwrap();
        let mut send = |body: FromPlugin| {
            let id = MessageId::new(new_id().unwrap()).unwrap();
            out.write_all(&encode_line(&Envelope::new(id, body)))
                .unwrap();
        };
        send(FromPlugin::Hello {
            runtime: "hermes".into(),
            agent: "main".into(),
            capabilities,
        });
        std::thread::spawn(move || {
            loop {
                let mut line = Vec::new();
                if reader.read_until(b'\n', &mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Ok(message) = enclos_protocol::plugin::decode_from_bridge(&line) {
                    let _ = heard.send(message.body);
                }
            }
        });
        while let Ok(Some(body)) = lines.recv() {
            send(body);
        }
        let _ = out.shutdown(std::net::Shutdown::Both);
    });
    (script, from_bridge)
}

#[test]
fn approval_request_results_correlate_and_leave_access_pending() {
    use enclos_protocol::plugin::ApprovalOutcome;

    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["main"]);
    let store = hub.store().unwrap();
    hub.ensure_homes(&store);
    let (plugin, from_bridge) = scripted_plugin(&dir.path().join("main.sock"), vec![]);
    hub.plugin("lab/main").unwrap();
    let send = |conversation: &str, target, reply| {
        plugin
            .send(Some(FromPlugin::ApprovalRequest {
                conversation: ConversationId::new(conversation).unwrap(),
                access: network(target),
                action: "Fetch data".into(),
                reply,
            }))
            .unwrap();
    };
    let next = || from_bridge.recv_timeout(Duration::from_secs(5)).unwrap();

    send("home.lab.main", "accepted.example.com", true);
    let FromBridge::ApprovalResult {
        of,
        outcome: ApprovalOutcome::Pending,
    } = next()
    else {
        panic!("expected a pending result");
    };
    assert_eq!(next(), FromBridge::Ack { of: of.clone() });

    send("foreign", "foreign.example.com", true);
    let FromBridge::ApprovalResult {
        of: refused,
        outcome: ApprovalOutcome::Rejected { reason },
    } = next()
    else {
        panic!("expected a rejected result");
    };
    assert_ne!(of, refused);
    assert!(reason.contains("conversation of this agent"));
    assert_eq!(next(), FromBridge::Ack { of: refused });

    send("home.lab.main", "*.example.com", true);
    let FromBridge::ApprovalResult {
        of,
        outcome: ApprovalOutcome::Rejected { reason },
    } = next()
    else {
        panic!("expected intake to reject the wildcard");
    };
    assert!(reason.contains("one destination, without a wildcard"));
    assert_eq!(next(), FromBridge::Ack { of });

    send("home.lab.main", "", true);
    let FromBridge::ApprovalResult {
        of,
        outcome: ApprovalOutcome::Rejected { reason },
    } = next()
    else {
        panic!("expected intake to reject the invalid target");
    };
    assert_eq!(reason, "invalid access target");
    assert_eq!(next(), FromBridge::Ack { of });

    send("foreign", "foreign.example.com", false);
    let FromBridge::Error(ErrorBody {
        of: Some(legacy),
        code: ErrorCode::NotAllowed,
        ..
    }) = next()
    else {
        panic!("expected the legacy error");
    };
    assert_eq!(next(), FromBridge::Ack { of: legacy });

    send("home.lab.main", "accepted.example.com", false);
    assert!(matches!(next(), FromBridge::Ack { .. }));

    let approvals = store.approvals().unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].access.target, "accepted.example.com");
    assert_eq!(approvals[0].state, "pending");
}

fn reported(
    id: &str,
    assignee: &str,
    state: enclos_protocol::task::TaskState,
) -> enclos_protocol::task::Task {
    enclos_protocol::task::Task {
        id: id.into(),
        title: format!("Task {id}"),
        assignee: assignee.into(),
        parent_id: None,
        asked_by: None,
        conversation: None,
        state,
        since: 1,
        summary: None,
        comments: None,
    }
}

/// The next message to a device that is not `except`, within 5 seconds.
fn next_except(
    device: &std::sync::mpsc::Receiver<ToDevice>,
    skip: impl Fn(&ToDevice) -> bool,
) -> ToDevice {
    loop {
        let got = device.recv_timeout(Duration::from_secs(5)).unwrap();
        if !skip(&got) {
            return got;
        }
    }
}

#[test]
fn tasks_from_the_assignees_plugin_reach_the_hosts_person_only_and_a_list_replaces_them() {
    use enclos_protocol::task::TaskState;
    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["main"]);
    let (plugin, from_bridge) = scripted_plugin(
        &dir.path().join("main.sock"),
        vec![Capability::Activity, Capability::Tasks],
    );
    let (alice, from_alice) = channel();
    let (bob, from_bob) = channel();
    {
        let mut devices = hub.devices.lock().unwrap();
        devices.insert("d-1".to_owned(), ("alice@example.com".to_owned(), alice, 1));
        devices.insert("d-2".to_owned(), ("bob@example.com".to_owned(), bob, 2));
    }
    hub.plugin("lab/main").unwrap();
    // The plugin's first word, idle, changes nothing for the devices
    let activity = |m: &ToDevice| matches!(m, ToDevice::AgentActivity { .. });

    // Another agent's task: refused, and acknowledged so it is not sent again
    plugin
        .send(Some(FromPlugin::TaskUpdate {
            task: reported("t0", "lead", TaskState::Running),
        }))
        .unwrap();
    let error = from_bridge.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(matches!(
        error,
        FromBridge::Error(ErrorBody { code: ErrorCode::BadMessage, ref message, .. }) if message.contains("main")
    ));
    assert!(matches!(
        from_bridge.recv_timeout(Duration::from_secs(5)).unwrap(),
        FromBridge::Ack { .. }
    ));

    plugin
        .send(Some(FromPlugin::Tasks {
            tasks: vec![
                reported("t1", "main", TaskState::Running),
                reported("t2", "main", TaskState::Queued),
            ],
        }))
        .unwrap();
    assert!(matches!(
        from_bridge.recv_timeout(Duration::from_secs(5)).unwrap(),
        FromBridge::Ack { .. }
    ));
    for id in ["t1", "t2"] {
        let got = next_except(&from_alice, activity);
        assert!(
            matches!(&got, ToDevice::Task { task } if task.id == id && task.assignee == "lab/main"),
            "{got:?}"
        );
    }
    // A list without t1: the runtime no longer has it
    plugin
        .send(Some(FromPlugin::Tasks {
            tasks: vec![reported("t2", "main", TaskState::Done)],
        }))
        .unwrap();
    assert_eq!(
        next_except(&from_alice, activity),
        ToDevice::TaskRemoved {
            agent: "lab/main".into(),
            task: "t1".into()
        }
    );
    assert!(matches!(
        next_except(&from_alice, activity),
        ToDevice::Task { task } if task.id == "t2" && task.state == TaskState::Done
    ));
    // Another person never gets a task
    while let Ok(got) = from_bob.recv_timeout(Duration::from_millis(200)) {
        assert!(activity(&got), "{got:?}");
    }
    // A device that was away gets what is kept at its sync
    let kept = hub
        .tasks_for_sync(&hub.store().unwrap(), "alice@example.com")
        .unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, "t2");
    plugin.send(None).unwrap();
}

#[test]
fn activity_is_shown_as_each_person_may_see_it_and_ends_with_the_plugins_connection() {
    use enclos_protocol::task::{Activity, Doing};
    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["main"]);
    let store = hub.store().unwrap();
    store
        .conversation("c-main", "lab", "main", "alice@example.com")
        .unwrap();
    let (plugin, _from_bridge) =
        scripted_plugin(&dir.path().join("main.sock"), vec![Capability::Activity]);
    let (alice, from_alice) = channel();
    let (bob, from_bob) = channel();
    {
        let mut devices = hub.devices.lock().unwrap();
        devices.insert("d-1".to_owned(), ("alice@example.com".to_owned(), alice, 1));
        devices.insert("d-2".to_owned(), ("bob@example.com".to_owned(), bob, 2));
    }
    hub.plugin("lab/main").unwrap();
    let conversation = |id: &str| ConversationId::new(id).unwrap();
    plugin
        .send(Some(FromPlugin::Activity(Activity {
            doing: vec![
                Doing::Answering {
                    conversation: conversation("c-main"),
                },
                // Not one of its conversations: left out
                Doing::Answering {
                    conversation: conversation("c-elsewhere"),
                },
                Doing::Task { task: "t1".into() },
            ],
            since: 1,
        })))
        .unwrap();
    let working = Activity {
        doing: vec![
            Doing::Answering {
                conversation: conversation("c-main"),
            },
            Doing::Task { task: "t1".into() },
        ],
        since: 1,
    };
    assert_eq!(
        from_alice.recv_timeout(Duration::from_secs(5)).unwrap(),
        ToDevice::AgentActivity {
            agent: "lab/main".into(),
            activity: working.clone()
        }
    );
    // Bob owns neither the conversation nor the host: his part of it is
    // still nothing, so he is sent nothing, not even when the host's changes
    assert!(from_bob.recv_timeout(Duration::from_millis(300)).is_err());
    // Given after the agents' list, and recorded for `enclos status`
    let answer = hub
        .agents_answer(&store, "alice@example.com")
        .unwrap()
        .unwrap();
    assert_eq!(
        answer.last(),
        Some(&ToDevice::AgentActivity {
            agent: "lab/main".into(),
            activity: working.clone()
        })
    );
    let bobs = hub
        .agents_answer(&store, "bob@example.com")
        .unwrap()
        .unwrap();
    assert!(
        !bobs
            .iter()
            .any(|m| matches!(m, ToDevice::AgentActivity { .. }))
    );
    let path = dir.path().join("bridge.db");
    assert_eq!(Store::read_activity(&path).unwrap()["lab/main"], working);

    // The plugin's connection ends: idle
    plugin.send(None).unwrap();
    assert_eq!(
        from_alice.recv_timeout(Duration::from_secs(5)).unwrap(),
        ToDevice::AgentActivity {
            agent: "lab/main".into(),
            activity: Activity::default()
        }
    );
    assert!(Store::read_activity(&path).unwrap().is_empty());
}

#[test]
fn a_list_with_a_refused_task_keeps_the_others_and_says_why() {
    use enclos_protocol::task::TaskState;
    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["main"]);
    let (plugin, from_bridge) = scripted_plugin(
        &dir.path().join("main.sock"),
        vec![Capability::Activity, Capability::Tasks],
    );
    let (alice, from_alice) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert("d-1".to_owned(), ("alice@example.com".to_owned(), alice, 1));
    hub.plugin("lab/main").unwrap();
    plugin
        .send(Some(FromPlugin::Tasks {
            tasks: vec![
                reported("t1", "main", TaskState::Running),
                reported("t2", "lead", TaskState::Running),
            ],
        }))
        .unwrap();
    assert!(matches!(
        from_bridge.recv_timeout(Duration::from_secs(5)).unwrap(),
        FromBridge::Error(ErrorBody { code: ErrorCode::BadMessage, ref message, .. })
            if message.starts_with("1 of the tasks")
    ));
    assert!(matches!(
        from_bridge.recv_timeout(Duration::from_secs(5)).unwrap(),
        FromBridge::Ack { .. }
    ));
    assert!(matches!(
        from_alice.recv_timeout(Duration::from_secs(5)).unwrap(),
        ToDevice::Task { task } if task.id == "t1"
    ));
    assert!(from_alice.recv_timeout(Duration::from_millis(300)).is_err());
    let kept = hub
        .tasks_for_sync(&hub.store().unwrap(), "alice@example.com")
        .unwrap();
    assert_eq!(kept.len(), 1);
    plugin.send(None).unwrap();
}

#[test]
fn a_bridge_that_starts_forgets_the_activity_recorded_before() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bridge.db");
    Store::open(&path)
        .unwrap()
        .set_activity(
            "lab/main",
            &enclos_protocol::task::Activity {
                doing: vec![enclos_protocol::task::Doing::Task { task: "t1".into() }],
                since: 1,
            },
        )
        .unwrap();
    let _hub = hub(dir.path(), &["main"]);
    assert!(Store::read_activity(&path).unwrap().is_empty());
    // And holds the lock that tells `enclos status` it runs
    assert!(crate::bridge::store::bridge_runs(&path).unwrap());
}

#[test]
fn a_plugin_that_no_longer_reports_tasks_has_its_kept_tasks_dropped() {
    use enclos_protocol::task::TaskState;
    let dir = tempfile::tempdir().unwrap();
    let hub = hub(dir.path(), &["main"]);
    let mut kept = reported("t1", "lab/main", TaskState::Running);
    kept.title = "Kept".into();
    hub.store().unwrap().put_task("lab", &kept, 1).unwrap();
    let (plugin, _from_bridge) =
        scripted_plugin(&dir.path().join("main.sock"), vec![Capability::Activity]);
    let (alice, from_alice) = channel();
    hub.devices
        .lock()
        .unwrap()
        .insert("d-1".to_owned(), ("alice@example.com".to_owned(), alice, 1));
    hub.plugin("lab/main").unwrap();
    assert_eq!(
        from_alice.recv_timeout(Duration::from_secs(5)).unwrap(),
        ToDevice::TaskRemoved {
            agent: "lab/main".into(),
            task: "t1".into()
        }
    );
    assert!(
        hub.tasks_for_sync(&hub.store().unwrap(), "alice@example.com")
            .unwrap()
            .is_empty()
    );
    plugin.send(None).unwrap();
}

/// A push service that records what it is asked to send.
struct Recorder(std::sync::mpsc::Sender<(String, super::super::push::Payload)>);

impl super::super::push::PushService for Recorder {
    fn send(
        &mut self,
        token: &str,
        payload: &super::super::push::Payload,
    ) -> Option<super::super::push::Outcome> {
        let _ = self.0.send((token.to_owned(), payload.clone()));
        Some(super::super::push::Outcome::Sent)
    }
}

/// A hub pushing through a [`Recorder`], with `connected` people's devices
/// connected, and a device of Alice's with a push token paired.
fn pushing_hub(
    dir: &std::path::Path,
    connected: &[&str],
) -> (
    Hub,
    std::sync::mpsc::Receiver<(String, super::super::push::Payload)>,
) {
    let (hub, _) = hub_with(dir, connected);
    let (sent, pushed) = channel();
    let pusher = super::super::push::Pusher::start(
        Box::new(Recorder(sent)),
        "mac".to_owned(),
        dir.join("app.db"),
    );
    let hub = hub.with_push(pusher, "mac".to_owned());
    let store = hub.store().unwrap();
    store
        .add_device(&super::super::store::Device {
            id: "phone".to_owned(),
            name: "Pixel".to_owned(),
            person: "alice@example.com".to_owned(),
            noise_key: vec![1; 32],
            device_key: vec![2; 32],
            push_key: super::super::push::test_push_key(),
            push_token: Some("token-phone".to_owned()),
            paired: 1,
            seen: None,
            node: None,
        })
        .unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    (hub, pushed)
}

#[test]
fn an_agent_message_reaches_an_away_owner_as_a_push_only_their_device_opens() {
    use base64::Engine as _;
    let (dir, home, _inbox, _media) = folders();
    let (hub, pushed) = pushing_hub(dir.path(), &[]);
    let store = hub.store().unwrap();
    let text = format!("**The weather** in Lyon:\n\n{}", "sunny ".repeat(40));
    let seq = hub
        .store_agent_text(
            &store,
            &MessageId::new("m-1").unwrap(),
            agent_says(&text),
            &[],
            &home,
            &From::Agent,
        )
        .unwrap()
        .unwrap();
    let (token, payload) = pushed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        (token.as_str(), payload.host.as_str(), payload.seq),
        ("token-phone", "mac", seq)
    );
    let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&payload.preview)
        .unwrap();
    let opened = enclos_protocol::preview::open(
        &super::super::push::test_push_key(),
        &enclos_protocol::preview::PushFields { host: "mac", seq },
        &sealed,
    )
    .unwrap();
    let preview: serde_json::Value = serde_json::from_slice(&opened).unwrap();
    assert_eq!(preview["agent"], "lab/main");
    assert_eq!(preview["conversation"], "c-1");
    let shown = preview["text"].as_str().unwrap();
    assert!(
        shown.starts_with("**The weather** in Lyon: sunny"),
        "{shown}"
    );
    assert_eq!(
        shown.chars().count(),
        crate::bridge::store::MAX_PREVIEW_CHARS
    );
}

/// A device of `person`'s, paired with a push token.
fn pushable(id: &str, person: &str) -> super::super::store::Device {
    super::super::store::Device {
        id: id.to_owned(),
        name: "Pixel".to_owned(),
        person: person.to_owned(),
        noise_key: id.as_bytes().to_vec(),
        device_key: vec![2; 32],
        push_key: super::super::push::test_push_key(),
        push_token: Some(format!("token-{id}")),
        paired: 1,
        seen: None,
        node: None,
    }
}

/// A hub whose pushes wait in a queue the test reads, nothing sent: with
/// `connected` people's devices connected, a device of Alice's and one of
/// Bob's with a push token paired, and Alice's conversation `c-1`.
fn queued_hub(
    dir: &std::path::Path,
    connected: &[&str],
) -> (Hub, std::sync::mpsc::Receiver<super::super::push::Job>) {
    let (hub, _) = hub_with(dir, connected);
    let (pusher, queue) = super::super::push::Pusher::queued();
    let hub = hub.with_push(pusher, "mac".to_owned());
    let store = hub.store().unwrap();
    store
        .add_device(&pushable("alice-phone", "alice@example.com"))
        .unwrap();
    store
        .add_device(&pushable("bob-phone", "bob@example.com"))
        .unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    (hub, queue)
}

fn agent_stores(
    hub: &Hub,
    home: &std::path::Path,
    id: &str,
    message: ConversationMessage,
) -> Option<i64> {
    hub.store_agent_text(
        &hub.store().unwrap(),
        &MessageId::new(id).unwrap(),
        message,
        &[],
        home,
        &From::Agent,
    )
    .unwrap()
}

#[test]
fn no_push_while_a_device_of_the_owner_is_connected() {
    let (dir, home, _inbox, _media) = folders();
    let (hub, queue) = queued_hub(dir.path(), &["alice@example.com"]);
    agent_stores(&hub, &home, "m-1", agent_says("hello")).unwrap();
    assert!(queue.try_recv().is_err());
}

#[test]
fn an_away_owners_message_is_pushed_to_their_devices_alone() {
    let (dir, home, _inbox, _media) = folders();
    // Bob connected neither holds Alice's push back nor gets it.
    let (hub, queue) = queued_hub(dir.path(), &["bob@example.com"]);
    let seq = agent_stores(&hub, &home, "m-1", agent_says("hello")).unwrap();
    let job = queue.try_recv().unwrap();
    assert_eq!(
        (job.device.as_str(), job.token.as_str(), job.seq),
        ("alice-phone", "token-alice-phone", seq)
    );
    assert!(queue.try_recv().is_err());
}

#[test]
fn a_message_in_pieces_is_pushed_once_with_its_last_seq_and_not_again() {
    let (dir, home, _inbox, _media) = folders();
    let (hub, queue) = queued_hub(dir.path(), &[]);
    let long = agent_says(&"word ".repeat(30_000));
    let id = MessageId::new("m-1").unwrap();
    assert!(pieces(&id, &long).unwrap().len() > 1);
    let last = agent_stores(&hub, &home, "m-1", long.clone()).unwrap();
    assert_eq!(queue.try_recv().unwrap().seq, last);
    assert!(queue.try_recv().is_err());
    // Sent again by the plugin (its ack lost): stored once, pushed once.
    assert_eq!(agent_stores(&hub, &home, "m-1", long), None);
    assert!(queue.try_recv().is_err());
}

#[test]
fn only_successful_plain_routine_reports_get_the_push_hint() {
    let (dir, home, _inbox, _media) = folders();
    let (hub, queue) = queued_hub(dir.path(), &[]);
    let mut report = ConversationMessage {
        kind: "notify".into(),
        routine: Some(enclos_protocol::routine::RoutineRef {
            success: Some(true),
            id: "job1".into(),
            name: Some("Private name".into()),
        }),
        ..agent_says("Report")
    };
    agent_stores(&hub, &home, "m-1", report.clone()).unwrap();
    let preview: serde_json::Value =
        serde_json::from_slice(&queue.try_recv().unwrap().preview).unwrap();
    assert_eq!(
        preview,
        serde_json::json!({
            "kind": "routine_success", "agent": "lab/main", "conversation": "c-1", "text": "Report"
        })
    );
    assert!(ConversationPush::for_agent(&report, &From::Agent, true) == ConversationPush::Message);
    assert!(
        ConversationPush::for_agent(&report, &From::Member("main".into()), false)
            == ConversationPush::Message
    );
    report.suggested_replies.push("Review".into());
    assert!(ConversationPush::for_agent(&report, &From::Agent, false) == ConversationPush::Message);
    report.suggested_replies.clear();
    report.kind = "reply".into();
    assert!(ConversationPush::for_agent(&report, &From::Agent, false) == ConversationPush::Message);
    report.kind = "notify".into();
    for (id, success) in [("failed", Some(false)), ("unknown", None)] {
        report.routine.as_mut().unwrap().success = success;
        agent_stores(&hub, &home, id, report.clone()).unwrap();
        let preview: serde_json::Value =
            serde_json::from_slice(&queue.try_recv().unwrap().preview).unwrap();
        assert_eq!(preview["kind"], "message");
    }
    report.routine = None;
    agent_stores(&hub, &home, "m-2", report).unwrap();
    let ordinary: serde_json::Value =
        serde_json::from_slice(&queue.try_recv().unwrap().preview).unwrap();
    assert_eq!(ordinary["kind"], "message");
}

/// A task event whose task cannot be used is kept as its text, a `notify`. It
/// came as a task event all the same, so a routine it names makes it no result.
#[test]
fn a_task_event_without_a_usable_task_is_never_a_routine_success() {
    use enclos_protocol::task_event::{TaskEvent, TaskEventKind};
    let dir = tempfile::tempdir().unwrap();
    let (pusher, queue) = super::super::push::Pusher::queued();
    let hub = Arc::into_inner(hub(dir.path(), &["main"])).unwrap();
    let hub = Arc::new(hub.with_push(pusher, "mac".to_owned()));
    let store = hub.store().unwrap();
    store
        .add_device(&pushable("alice-phone", "alice@example.com"))
        .unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    let (plugin, from_bridge) =
        scripted_plugin(&dir.path().join("main.sock"), vec![Capability::TaskEvents]);
    hub.plugin("lab/main").unwrap();
    let blank = TaskEvent {
        task: "t_1".into(),
        title: " \u{200B}".into(),
        assignee: None,
        event: TaskEventKind::Done,
        state: None,
    };
    for (kind, task_event, pushed) in [
        (OutKind::TaskEvent, None, "message"),
        (OutKind::TaskEvent, Some(blank), "message"),
        // The same message, sent as the `notify` a result is.
        (OutKind::Notify, None, "routine_success"),
    ] {
        plugin
            .send(Some(FromPlugin::MessageOut {
                spoken: false,
                suggested_replies: vec![],
                conversation: ConversationId::new("c-1").unwrap(),
                text: "Report".into(),
                kind,
                reply_to: None,
                attachments: vec![],
                task_event,
                routine: Some(enclos_protocol::routine::RoutineRef {
                    success: Some(true),
                    id: "job1".into(),
                    name: None,
                }),
            }))
            .unwrap();
        let answer = from_bridge.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(answer, FromBridge::Ack { .. }), "{answer:?}");
        let preview: serde_json::Value =
            serde_json::from_slice(&queue.try_recv().unwrap().preview).unwrap();
        assert_eq!(
            (&preview["kind"], &preview["text"]),
            (&pushed.into(), &"Report".into())
        );
        let kept = store.since("alice@example.com", 0).unwrap();
        let kept = kept.last().unwrap();
        assert_eq!((kept.kind.as_str(), &kept.task_event), ("notify", &None));
        assert_eq!(kept.routine.is_some(), pushed == "routine_success");
    }
}

#[test]
fn a_refused_file_still_keeps_a_routine_success_as_ordinary() {
    let (dir, home, _inbox, _media) = folders();
    let (hub, queue) = queued_hub(dir.path(), &[]);
    let report = ConversationMessage {
        kind: "notify".into(),
        routine: Some(enclos_protocol::routine::RoutineRef {
            success: Some(true),
            id: "job1".into(),
            name: None,
        }),
        ..agent_says("Report with a file")
    };
    hub.store_agent_text(
        &hub.store().unwrap(),
        &MessageId::new("with-refused-file").unwrap(),
        report,
        &[out("missing.png")],
        &home,
        &From::Agent,
    )
    .unwrap();
    let preview: serde_json::Value =
        serde_json::from_slice(&queue.try_recv().unwrap().preview).unwrap();
    assert_eq!(preview["kind"], "message");
}

#[test]
fn a_runtime_status_line_is_not_pushed() {
    let (dir, home, _inbox, _media) = folders();
    let (hub, queue) = queued_hub(dir.path(), &[]);
    let status = ConversationMessage {
        kind: "status".to_owned(),
        ..agent_says("Hermes is restarting")
    };
    agent_stores(&hub, &home, "m-1", status).unwrap();
    assert!(queue.try_recv().is_err());
}

#[test]
fn a_runtime_task_event_is_not_pushed_and_is_one_line() {
    let (dir, home, _inbox, _media) = folders();
    let (hub, queue) = queued_hub(dir.path(), &[]);
    let event = enclos_protocol::task_event::TaskEvent {
        task: "t_1".into(),
        title: "Ship it".into(),
        assignee: Some("lab/engineer".into()),
        event: enclos_protocol::task_event::TaskEventKind::Done,
        state: None,
    };
    let line = ConversationMessage {
        kind: "task_event".to_owned(),
        task_event: Some(event.clone()),
        ..agent_says(&"✔ Kanban t_1 done — Ship it ".repeat(5_000))
    };
    agent_stores(&hub, &home, "m-1", line).unwrap();
    assert!(queue.try_recv().is_err());
    // Too long for one device message, it is cut, not repeated.
    let kept = hub.store().unwrap().since("alice@example.com", 0).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].task_event.as_ref(), Some(&event));
}

#[test]
fn only_an_fcm_token_is_kept_and_any_other_is_logged_as_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("app.db")).unwrap();
    let token = |kind: &str, token: &str| enclos_protocol::device::PushToken {
        kind: kind.to_owned(),
        token: token.to_owned(),
    };
    assert_eq!(
        kept_token(
            &store,
            "d-1",
            "alice@example.com",
            token("fcm", "abc:DEF-1_2.3")
        ),
        Some("abc:DEF-1_2.3".to_owned())
    );
    assert!(store.log_lines(10).unwrap().is_empty());
    for refused in [
        token("apns", "abc"),
        token("fcm", "has space"),
        token("fcm", ""),
    ] {
        assert_eq!(
            kept_token(&store, "d-1", "alice@example.com", refused),
            None
        );
    }
    let lines = store.log_lines(10).unwrap();
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|l| l.event == "push token refused"
        && l.device.as_deref() == Some("d-1")
        && l.reason.as_deref() == Some("not an FCM token")));
}

mod pause {
    use super::*;
    use crate::bridge::pausing::{
        PauseActionResult, PauseError, PauseStateRow, PauseStateView, Pausing,
    };
    use crate::bridge::server::connection_end_tests::{
        PERSON, PhoneLink, bridge_with_pausing, connect_with, error_of, paired, paired_as,
    };
    use crate::engine::PauseScope;
    use crate::model::audit::Actor;
    use enclos_protocol::device::{
        PAUSE, PAUSE_SUBSET, PauseOutcome, PauseSandboxOutcome, PauseWhy,
    };
    use std::sync::mpsc::{Receiver, Sender, channel};

    #[derive(Debug, Clone)]
    struct RecordedCall {
        verb: &'static str,
        by: Actor,
        scope: PauseScope,
        expected_revision: Option<u64>,
    }

    struct FakePausing {
        state: Mutex<PauseStateView>,
        calls: Mutex<Vec<RecordedCall>>,
        partial_fail: Mutex<Option<String>>,
        /// Optional gate to hold a call in flight so single-flight can be tested.
        gate: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    }

    impl FakePausing {
        fn new(state: PauseStateView) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(state),
                calls: Mutex::new(Vec::new()),
                partial_fail: Mutex::new(None),
                gate: Mutex::new(None),
            })
        }

        fn with_partial_fail(self: &Arc<Self>, sandbox: &str) {
            *self.partial_fail.lock().unwrap() = Some(sandbox.to_owned());
        }

        fn block_next_call(self: &Arc<Self>) -> (Receiver<()>, Sender<()>) {
            let (entered_tx, entered_rx) = channel();
            let (release_tx, release_rx) = channel();
            *self.gate.lock().unwrap() = Some((entered_tx, release_rx));
            (entered_rx, release_tx)
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Pausing for FakePausing {
        fn state(&self) -> Result<PauseStateView, PauseError> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn pause(
            &self,
            by: &Actor,
            scope: PauseScope,
            expected_revision: Option<u64>,
        ) -> Result<PauseActionResult, PauseError> {
            if let Some((entered, release)) = self.gate.lock().unwrap().take() {
                let _ = entered.send(());
                let _ = release.recv();
            }
            self.calls.lock().unwrap().push(RecordedCall {
                verb: "pause",
                by: by.clone(),
                scope: scope.clone(),
                expected_revision,
            });
            let mut st = self.state.lock().unwrap();
            if let Some(expected) = expected_revision
                && expected != st.revision
            {
                return Err(PauseError::Conflict("stale revision".into()));
            }
            st.revision += 1;
            st.by = Some(by.user.clone());
            st.since = Some("2026-11-25T17:00:00Z".into());
            let fail = self.partial_fail.lock().unwrap().clone();
            let outcomes = match scope {
                PauseScope::All => {
                    for row in &mut st.sandboxes {
                        row.covered = true;
                        if fail.as_deref() == Some(row.sandbox.as_str()) {
                            row.paused = false;
                            row.why = Some(PauseWhy::WouldNotStop);
                        } else {
                            row.paused = true;
                            row.why = None;
                        }
                    }
                    Vec::new()
                }
                PauseScope::Names(names) => {
                    let mut out = Vec::with_capacity(names.len());
                    for name in &names {
                        if let Some(row) =
                            st.sandboxes.iter_mut().find(|r| r.sandbox == name.as_str())
                        {
                            row.covered = true;
                            if fail.as_deref() == Some(name.as_str()) {
                                row.paused = false;
                                row.why = Some(PauseWhy::WouldNotStop);
                                out.push(PauseSandboxOutcome {
                                    sandbox: name.to_string(),
                                    outcome: PauseOutcome::WouldNotStop,
                                });
                            } else {
                                row.paused = true;
                                row.why = None;
                                out.push(PauseSandboxOutcome {
                                    sandbox: name.to_string(),
                                    outcome: PauseOutcome::Paused,
                                });
                            }
                        }
                    }
                    out
                }
            };
            let any_not_paused = st
                .sandboxes
                .iter()
                .any(|r| !r.paused && r.state == "running");
            st.paused = !any_not_paused;
            st.partly = any_not_paused;
            Ok(PauseActionResult {
                paused: st.paused,
                partly: st.partly,
                revision: st.revision,
                outcomes,
            })
        }

        fn resume(
            &self,
            by: &Actor,
            scope: PauseScope,
            expected_revision: Option<u64>,
        ) -> Result<PauseActionResult, PauseError> {
            self.calls.lock().unwrap().push(RecordedCall {
                verb: "resume",
                by: by.clone(),
                scope: scope.clone(),
                expected_revision,
            });
            let mut st = self.state.lock().unwrap();
            if let Some(expected) = expected_revision
                && expected != st.revision
            {
                return Err(PauseError::Conflict("stale revision".into()));
            }
            st.revision += 1;
            let outcomes = match scope {
                PauseScope::All => {
                    for row in &mut st.sandboxes {
                        row.covered = false;
                        row.paused = false;
                        row.why = Some(PauseWhy::NotCovered);
                    }
                    st.paused = false;
                    st.partly = false;
                    st.since = None;
                    st.by = None;
                    Vec::new()
                }
                PauseScope::Names(names) => {
                    let mut out = Vec::with_capacity(names.len());
                    for name in &names {
                        if let Some(row) =
                            st.sandboxes.iter_mut().find(|r| r.sandbox == name.as_str())
                        {
                            row.covered = false;
                            row.paused = false;
                            row.why = Some(PauseWhy::Released);
                            out.push(PauseSandboxOutcome {
                                sandbox: name.to_string(),
                                outcome: PauseOutcome::Resumed,
                            });
                        }
                    }
                    let any_paused = st.sandboxes.iter().any(|r| r.paused);
                    st.paused = false;
                    st.partly = any_paused;
                    out
                }
            };
            Ok(PauseActionResult {
                paused: st.paused,
                partly: st.partly,
                revision: st.revision,
                outcomes,
            })
        }
    }

    fn initial_state() -> PauseStateView {
        PauseStateView {
            paused: false,
            partly: false,
            since: None,
            by: None,
            revision: 5,
            sandboxes: vec![
                PauseStateRow {
                    sandbox: "lab".into(),
                    paused: false,
                    covered: false,
                    state: "running".into(),
                    why: Some(PauseWhy::NotCovered),
                },
                PauseStateRow {
                    sandbox: "home".into(),
                    paused: false,
                    covered: false,
                    state: "running".into(),
                    why: Some(PauseWhy::NotCovered),
                },
            ],
        }
    }

    fn sync_collect(device: &mut PhoneLink) -> Vec<ToDevice> {
        device.send(
            "sync-1",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let mut got = Vec::new();
        loop {
            match device.receive().expect("bridge closed during sync") {
                ToDevice::Synced { .. } => break,
                other => got.push(other),
            }
        }
        got
    }

    #[test]
    fn capability_offered_only_to_host_person_and_only_with_seam() {
        // Without seam: host's person sees neither capability and requests fail not_allowed.
        let folder = tempfile::tempdir().unwrap();
        let no_seam = bridge_with_pausing(folder.path(), None);
        let phone = paired(&no_seam, "n-pixel");
        Store::open(&no_seam.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, auth) = connect_with(&no_seam, &phone, PERSON, vec![Capability::Pause]);
        let Some(ToDevice::Authenticated { capabilities, .. }) = auth else {
            panic!("expected authenticated");
        };
        assert!(!capabilities.iter().any(|c| c == PAUSE || c == PAUSE_SUBSET));
        dev.send(
            "p-1",
            FromDevice::Pause {
                revision: None,
                sandboxes: None,
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::NotAllowed, Some("p-1".into()))
        );

        // With seam: offered to host's person only, not to another person.
        let folder2 = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let with_seam = bridge_with_pausing(folder2.path(), Some(fake));
        let host_phone = paired(&with_seam, "n-pixel");
        let guest_phone = paired_as(&with_seam, "n-pixel", "guest@example.com");
        Store::open(&with_seam.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (_dev_host, host_auth) = connect_with(&with_seam, &host_phone, PERSON, vec![]);
        let Some(ToDevice::Authenticated { capabilities, .. }) = host_auth else {
            panic!("expected authenticated");
        };
        assert!(capabilities.iter().any(|c| c == PAUSE));
        assert!(capabilities.iter().any(|c| c == PAUSE_SUBSET));

        *with_seam.whois_login.lock().unwrap() = "guest@example.com".into();
        let (_dev_guest, guest_auth) = connect_with(
            &with_seam,
            &guest_phone,
            "guest@example.com",
            vec![Capability::Pause],
        );
        let Some(ToDevice::Authenticated { capabilities, .. }) = guest_auth else {
            panic!("expected authenticated");
        };
        assert!(!capabilities.iter().any(|c| c == PAUSE || c == PAUSE_SUBSET));
    }

    #[test]
    fn non_host_person_request_returns_not_allowed() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let guest = paired_as(&bridge, "n-pixel", "guest@example.com");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        *bridge.whois_login.lock().unwrap() = "guest@example.com".into();
        let (mut dev, _) = connect_with(
            &bridge,
            &guest,
            "guest@example.com",
            vec![Capability::Pause, Capability::PauseSubset],
        );
        dev.send(
            "g-1",
            FromDevice::Pause {
                revision: None,
                sandboxes: None,
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::NotAllowed, Some("g-1".into()))
        );
        dev.send(
            "g-2",
            FromDevice::Resume {
                revision: None,
                sandboxes: Some(vec!["lab".into()]),
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::NotAllowed, Some("g-2".into()))
        );
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn bad_message_for_empty_over_64_invalid_name_and_undeclared_subset() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();

        // Device that declared `pause.subset`: empty, >64, invalid SandboxName -> bad_message.
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );
        dev.send(
            "b-empty",
            FromDevice::Pause {
                revision: None,
                sandboxes: Some(vec![]),
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::BadMessage, Some("b-empty".into()))
        );

        let too_many: Vec<String> = (0..65).map(|i| format!("sb-{i:02}")).collect();
        dev.send(
            "b-many",
            FromDevice::Pause {
                revision: None,
                sandboxes: Some(too_many),
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::BadMessage, Some("b-many".into()))
        );

        dev.send(
            "b-invalid",
            FromDevice::Resume {
                revision: None,
                sandboxes: Some(vec!["../evil".into()]),
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::BadMessage, Some("b-invalid".into()))
        );

        // Device that did NOT declare `pause.subset`: valid subset -> bad_message.
        let phone2 = paired(&bridge, "n-pixel");
        let (mut no_subset, _) = connect_with(&bridge, &phone2, PERSON, vec![Capability::Pause]);
        no_subset.send(
            "b-undeclared",
            FromDevice::Pause {
                revision: None,
                sandboxes: Some(vec!["lab".into()]),
            },
        );
        assert_eq!(
            error_of(no_subset.receive()),
            (ErrorCode::BadMessage, Some("b-undeclared".into()))
        );
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn null_sandboxes_returns_bad_message_and_pauses_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        // Test with a device that declared ONLY `pause` (not `pause.subset`)
        // to prove explicit `null` never bypasses `pause.subset` as host-wide.
        let (mut dev, _) = connect_with(&bridge, &phone, PERSON, vec![Capability::Pause]);

        dev.send_raw(br#"{"v":1,"id":"p-null","type":"pause","sandboxes":null}"#);
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::BadMessage, Some("p-null".into()))
        );

        dev.send_raw(br#"{"v":1,"id":"r-null","type":"resume","sandboxes":null}"#);
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::BadMessage, Some("r-null".into()))
        );

        assert!(fake.calls().is_empty());
    }

    #[test]
    fn not_found_refuses_whole_request_and_records_no_call() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );
        dev.send(
            "nf-1",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: Some(vec!["lab".into(), "gone".into(), "home".into()]),
            },
        );
        let Some(ToDevice::Error(err)) = dev.receive() else {
            panic!("expected error");
        };
        assert_eq!(err.code, ErrorCode::NotFound);
        assert_eq!(err.of.as_ref().map(|id| id.as_str()), Some("nf-1"));
        assert!(err.message.contains("gone"), "{}", err.message);
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn stale_revision_returns_conflict_and_changes_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );
        dev.send(
            "c-1",
            FromDevice::Pause {
                revision: Some(4),
                sandboxes: None,
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::Conflict, Some("c-1".into()))
        );
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn subset_result_keeps_named_order_and_host_switch_has_no_rows() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );

        // Subset pause: rows in the exact order named ("home", "lab").
        dev.send(
            "sub-1",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: Some(vec!["home".into(), "lab".into()]),
            },
        );
        let Some(ToDevice::PauseResult {
            of,
            paused,
            partly,
            revision,
            sandboxes,
        }) = dev.receive()
        else {
            panic!("expected pause.result");
        };
        assert_eq!(of.as_str(), "sub-1");
        assert!(paused);
        assert!(!partly);
        assert_eq!(revision, 6);
        assert_eq!(
            sandboxes,
            Some(vec![
                PauseSandboxOutcome {
                    sandbox: "home".into(),
                    outcome: PauseOutcome::Paused,
                },
                PauseSandboxOutcome {
                    sandbox: "lab".into(),
                    outcome: PauseOutcome::Paused,
                },
            ])
        );
        assert!(matches!(
            dev.receive(),
            Some(ToDevice::PauseState {
                paused: true,
                partly: false,
                revision: 6,
                ..
            })
        ));
        // Audited as device_actor(person, device, Some(request)).
        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].verb, "pause");
        assert_eq!(calls[0].expected_revision, Some(5));
        assert!(matches!(calls[0].scope, PauseScope::Names(ref names) if names.len() == 2));
        assert_eq!(
            calls[0].by.user,
            format!("{PERSON} (device {}, request sub-1)", phone.id)
        );

        // Host switch resume: rows are ABSENT.
        dev.send(
            "all-1",
            FromDevice::Resume {
                revision: Some(6),
                sandboxes: None,
            },
        );
        let Some(ToDevice::PauseResult {
            of,
            paused,
            partly,
            revision,
            sandboxes,
        }) = dev.receive()
        else {
            panic!("expected pause.result");
        };
        assert_eq!(of.as_str(), "all-1");
        assert!(!paused);
        assert!(!partly);
        assert_eq!(revision, 7);
        assert_eq!(sandboxes, None);
        assert!(matches!(
            dev.receive(),
            Some(ToDevice::PauseState {
                paused: false,
                partly: false,
                revision: 7,
                ..
            })
        ));
    }

    #[test]
    fn partial_failure_is_reported_as_pause_result_with_partly() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        fake.with_partial_fail("home");
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );
        dev.send(
            "part-1",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: Some(vec!["lab".into(), "home".into()]),
            },
        );
        let Some(ToDevice::PauseResult {
            of,
            paused,
            partly,
            sandboxes,
            ..
        }) = dev.receive()
        else {
            panic!("expected pause.result");
        };
        assert_eq!(of.as_str(), "part-1");
        assert!(!paused);
        assert!(partly);
        assert_eq!(
            sandboxes,
            Some(vec![
                PauseSandboxOutcome {
                    sandbox: "lab".into(),
                    outcome: PauseOutcome::Paused,
                },
                PauseSandboxOutcome {
                    sandbox: "home".into(),
                    outcome: PauseOutcome::WouldNotStop,
                },
            ])
        );
        assert!(matches!(
            dev.receive(),
            Some(ToDevice::PauseState { partly: true, .. })
        ));
    }

    #[test]
    fn pause_state_at_sync_only_to_declaring_device_and_filtered_for_other_person() {
        let mut st = initial_state();
        st.partly = true;
        st.since = Some("2026-11-25T17:00:00Z".into());
        st.by = Some("victor".into());
        st.sandboxes[0].covered = true;
        st.sandboxes[0].paused = true;
        st.sandboxes[0].why = None;
        // st.sandboxes[1] ("home") is uncovered.

        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(st);
        let bridge = bridge_with_pausing(folder.path(), Some(fake));
        let host_declaring = paired(&bridge, "n-pixel");
        let host_older = paired(&bridge, "n-pixel");
        let guest_declaring = paired_as(&bridge, "n-pixel", "guest@example.com");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();

        let (mut dev_host, _) =
            connect_with(&bridge, &host_declaring, PERSON, vec![Capability::Pause]);
        let (mut dev_old, _) = connect_with(&bridge, &host_older, PERSON, vec![]);
        *bridge.whois_login.lock().unwrap() = "guest@example.com".into();
        let (mut dev_guest, _) = connect_with(
            &bridge,
            &guest_declaring,
            "guest@example.com",
            vec![Capability::Pause],
        );

        // Host person declaring `pause`: receives pause.state with BOTH sandboxes.
        let host_frames = sync_collect(&mut dev_host);
        let pause_frames: Vec<_> = host_frames
            .iter()
            .filter(|m| matches!(m, ToDevice::PauseState { .. }))
            .collect();
        assert_eq!(pause_frames.len(), 1);
        let ToDevice::PauseState {
            partly,
            waiting,
            sandboxes,
            ..
        } = pause_frames[0]
        else {
            unreachable!();
        };
        assert!(*partly);
        assert!(waiting.is_none());
        assert_eq!(sandboxes.len(), 2);

        // Other person declaring `pause`: receives pause.state with ONLY covered rows.
        let guest_frames = sync_collect(&mut dev_guest);
        let guest_pause: Vec<_> = guest_frames
            .iter()
            .filter(|m| matches!(m, ToDevice::PauseState { .. }))
            .collect();
        assert_eq!(guest_pause.len(), 1);
        let ToDevice::PauseState { sandboxes, .. } = guest_pause[0] else {
            unreachable!();
        };
        assert_eq!(sandboxes.len(), 1);
        assert_eq!(sandboxes[0].sandbox, "lab");

        // Older device declaring nothing: receives NO pause.state at sync, existing sync untouched.
        let old_frames = sync_collect(&mut dev_old);
        assert!(
            !old_frames
                .iter()
                .any(|m| matches!(m, ToDevice::PauseState { .. }))
        );
    }

    #[test]
    fn second_request_while_one_runs_returns_conflict() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let (entered, release) = fake.block_next_call();
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );
        dev.send(
            "first",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: None,
            },
        );
        entered
            .recv_timeout(Duration::from_secs(3))
            .expect("first pause did not start");
        dev.send(
            "second",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: None,
            },
        );
        assert_eq!(
            error_of(dev.receive()),
            (ErrorCode::Conflict, Some("second".into()))
        );
        release.send(()).unwrap();
        assert!(matches!(
            dev.receive(),
            Some(ToDevice::PauseResult { of, .. }) if of.as_str() == "first"
        ));
    }

    #[test]
    fn duplicate_names_in_subset_request_produce_one_result_row_each() {
        let folder = tempfile::tempdir().unwrap();
        let fake = FakePausing::new(initial_state());
        let bridge =
            bridge_with_pausing(folder.path(), Some(Arc::clone(&fake) as Arc<dyn Pausing>));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );

        dev.send(
            "dup-1",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: Some(vec!["home".into(), "lab".into(), "home".into()]),
            },
        );
        let Some(ToDevice::PauseResult { of, sandboxes, .. }) = dev.receive() else {
            panic!("expected pause.result");
        };
        assert_eq!(of.as_str(), "dup-1");
        assert_eq!(
            sandboxes,
            Some(vec![
                PauseSandboxOutcome {
                    sandbox: "home".into(),
                    outcome: PauseOutcome::Paused,
                },
                PauseSandboxOutcome {
                    sandbox: "lab".into(),
                    outcome: PauseOutcome::Paused,
                },
            ])
        );
    }

    #[test]
    fn bridge_sends_pause_result_when_post_work_host_read_fails() {
        /// Seam whose `state()` fails after the first `pause()`, simulating a
        /// host-state read failure after the pause work already finished.
        struct UnreadableAfterPause {
            failed_after: std::sync::atomic::AtomicBool,
        }

        impl Pausing for UnreadableAfterPause {
            fn state(&self) -> Result<PauseStateView, PauseError> {
                if self.failed_after.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(PauseError::Internal("corrupt host_pause".into()));
                }
                Ok(initial_state())
            }

            fn pause(
                &self,
                _by: &crate::model::audit::Actor,
                scope: PauseScope,
                _expected_revision: Option<u64>,
            ) -> Result<PauseActionResult, PauseError> {
                self.failed_after
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let named = match scope {
                    PauseScope::All => None,
                    PauseScope::Names(names) => Some(names),
                };
                let report = crate::engine::PauseReport {
                    sandboxes: vec![crate::engine::SandboxPauseResult {
                        sandbox: "lab".parse().unwrap(),
                        outcome: crate::engine::PauseOutcome::Paused,
                        services: vec!["enclos.lab.gateway".into()],
                        agents: Vec::new(),
                        error: None,
                    }],
                    host: crate::engine::pause_state::HostPauseRead::Unreadable(
                        "corrupt host_pause".into(),
                    ),
                };
                Ok(crate::bridge::pausing::pause_report_to_action_result(
                    named.as_deref(),
                    report,
                ))
            }

            fn resume(
                &self,
                _by: &crate::model::audit::Actor,
                scope: PauseScope,
                _expected_revision: Option<u64>,
            ) -> Result<PauseActionResult, PauseError> {
                self.failed_after
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let named = match scope {
                    PauseScope::All => None,
                    PauseScope::Names(names) => Some(names),
                };
                let report = crate::engine::ResumeReport {
                    no_record: false,
                    sandboxes: vec![crate::engine::SandboxResumeResult {
                        sandbox: "lab".parse().unwrap(),
                        outcome: crate::engine::ResumeOutcome::Resumed,
                        services: vec!["enclos.lab.gateway".into()],
                        agents: Vec::new(),
                        error: None,
                    }],
                    host: crate::engine::pause_state::HostPauseRead::Unreadable(
                        "corrupt sandbox_pauses".into(),
                    ),
                    cleanup_error: None,
                };
                Ok(crate::bridge::pausing::resume_report_to_action_result(
                    named.as_deref(),
                    report,
                ))
            }
        }

        let folder = tempfile::tempdir().unwrap();
        let seam = Arc::new(UnreadableAfterPause {
            failed_after: std::sync::atomic::AtomicBool::new(false),
        });
        let bridge = bridge_with_pausing(folder.path(), Some(seam));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );

        dev.send(
            "unreadable-1",
            FromDevice::Pause {
                revision: Some(5),
                sandboxes: Some(vec!["lab".into()]),
            },
        );
        let Some(ToDevice::PauseResult {
            of,
            paused,
            partly,
            revision,
            sandboxes,
        }) = dev.receive()
        else {
            panic!("expected pause.result even when host read fails");
        };
        assert_eq!(of.as_str(), "unreadable-1");
        assert!(!paused);
        assert!(partly);
        assert_eq!(revision, 0);
        assert_eq!(
            sandboxes,
            Some(vec![PauseSandboxOutcome {
                sandbox: "lab".into(),
                outcome: PauseOutcome::Paused,
            }])
        );
    }

    #[test]
    fn bridge_sends_pause_result_when_post_work_resume_read_fails() {
        /// Seam whose `state()` fails after `resume()`, simulating a post-work
        /// host-state read failure (`HostPauseRead::Unreadable` with
        /// `cleanup_error: None`) after services were resumed, while exercising
        /// the real `resume_report_to_action_result` mapping.
        struct UnreadableAfterResume {
            failed_after: std::sync::atomic::AtomicBool,
        }

        impl Pausing for UnreadableAfterResume {
            fn state(&self) -> Result<PauseStateView, PauseError> {
                if self.failed_after.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(PauseError::Internal("corrupt sandbox_pauses".into()));
                }
                Ok(initial_state())
            }

            fn pause(
                &self,
                _by: &crate::model::audit::Actor,
                _scope: PauseScope,
                _expected_revision: Option<u64>,
            ) -> Result<PauseActionResult, PauseError> {
                unreachable!()
            }

            fn resume(
                &self,
                _by: &crate::model::audit::Actor,
                scope: PauseScope,
                _expected_revision: Option<u64>,
            ) -> Result<PauseActionResult, PauseError> {
                self.failed_after
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let named = match scope {
                    PauseScope::All => None,
                    PauseScope::Names(names) => Some(names),
                };
                let report = crate::engine::ResumeReport {
                    no_record: false,
                    sandboxes: vec![crate::engine::SandboxResumeResult {
                        sandbox: "lab".parse().unwrap(),
                        outcome: crate::engine::ResumeOutcome::Resumed,
                        services: vec!["enclos.lab.gateway".into()],
                        agents: Vec::new(),
                        error: None,
                    }],
                    host: crate::engine::pause_state::HostPauseRead::Unreadable(
                        "corrupt sandbox_pauses".into(),
                    ),
                    cleanup_error: None,
                };
                Ok(crate::bridge::pausing::resume_report_to_action_result(
                    named.as_deref(),
                    report,
                ))
            }
        }

        let folder = tempfile::tempdir().unwrap();
        let seam = Arc::new(UnreadableAfterResume {
            failed_after: std::sync::atomic::AtomicBool::new(false),
        });
        let bridge = bridge_with_pausing(folder.path(), Some(seam));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );

        dev.send(
            "unreadable-resume-1",
            FromDevice::Resume {
                revision: Some(5),
                sandboxes: Some(vec!["lab".into()]),
            },
        );
        let Some(ToDevice::PauseResult {
            of,
            paused,
            partly,
            revision,
            sandboxes,
        }) = dev.receive()
        else {
            panic!("expected pause.result even when resume post-work read fails");
        };
        assert_eq!(of.as_str(), "unreadable-resume-1");
        assert!(!paused);
        assert!(partly);
        assert_eq!(revision, 0);
        assert_eq!(
            sandboxes,
            Some(vec![PauseSandboxOutcome {
                sandbox: "lab".into(),
                outcome: PauseOutcome::Resumed,
            }])
        );
    }

    #[test]
    fn bridge_sends_pause_result_partly_when_resume_cleanup_fails_over_readable_host() {
        /// Seam whose `resume()` returns a `ResumeReport` with a readable
        /// `Paused` host state and `cleanup_error: Some(...)` (the silent
        /// clean-up failure case), exercising `resume_report_to_action_result`.
        struct CleanupFailedAfterResume;

        impl Pausing for CleanupFailedAfterResume {
            fn state(&self) -> Result<PauseStateView, PauseError> {
                Ok(initial_state())
            }

            fn pause(
                &self,
                _by: &crate::model::audit::Actor,
                _scope: PauseScope,
                _expected_revision: Option<u64>,
            ) -> Result<PauseActionResult, PauseError> {
                unreachable!()
            }

            fn resume(
                &self,
                _by: &crate::model::audit::Actor,
                scope: PauseScope,
                _expected_revision: Option<u64>,
            ) -> Result<PauseActionResult, PauseError> {
                let named = match scope {
                    PauseScope::All => None,
                    PauseScope::Names(names) => Some(names),
                };
                let report = crate::engine::ResumeReport {
                    no_record: false,
                    sandboxes: vec![crate::engine::SandboxResumeResult {
                        sandbox: "lab".parse().unwrap(),
                        outcome: crate::engine::ResumeOutcome::Resumed,
                        services: vec!["enclos.lab.gateway".into()],
                        agents: Vec::new(),
                        error: None,
                    }],
                    host: crate::engine::pause_state::HostPauseRead::Readable(
                        crate::engine::pause_state::HostPauseView {
                            word: crate::engine::pause_state::HostPauseWord::Running,
                            revision: 77,
                            since: None,
                            by: None,
                            pause_all: false,
                            runs: vec!["lab".parse().unwrap()],
                            owed: Vec::new(),
                            nothing_to_pause_all: false,
                        },
                    ),
                    cleanup_error: Some("state lock busy".into()),
                };
                Ok(crate::bridge::pausing::resume_report_to_action_result(
                    named.as_deref(),
                    report,
                ))
            }
        }

        let folder = tempfile::tempdir().unwrap();
        let seam = Arc::new(CleanupFailedAfterResume);
        let bridge = bridge_with_pausing(folder.path(), Some(seam));
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut dev, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::Pause, Capability::PauseSubset],
        );

        dev.send(
            "cleanup-fail-resume-1",
            FromDevice::Resume {
                revision: Some(5),
                sandboxes: Some(vec!["lab".into()]),
            },
        );
        let Some(ToDevice::PauseResult {
            of,
            paused,
            partly,
            revision,
            sandboxes,
        }) = dev.receive()
        else {
            panic!("expected pause.result when resume clean-up fails");
        };
        assert_eq!(of.as_str(), "cleanup-fail-resume-1");
        assert!(!paused);
        assert!(partly);
        assert_eq!(revision, 77);
        assert_eq!(
            sandboxes,
            Some(vec![PauseSandboxOutcome {
                sandbox: "lab".into(),
                outcome: PauseOutcome::Resumed,
            }])
        );
    }
}

#[test]
fn a_report_sent_with_a_file_is_no_plain_success_live_or_at_sync_even_when_it_is_refused() {
    let (dir, home, inbox, _media) = folders();
    let (hub, received) = hub_with(dir.path(), &["alice@example.com"]);
    let store = hub.store().unwrap();
    store
        .conversation("c-1", "lab", "main", "alice@example.com")
        .unwrap();
    std::fs::write(inbox.join("report.png"), b"x").unwrap();
    // The outcome sent, the files sent, then the files kept and the outcome.
    let cases = [
        (true, vec![], 0, Some(true)),
        (true, vec![out("missing.png")], 0, None),
        (true, vec![out("missing.png"), out("../bad.png")], 0, None),
        (true, vec![out("report.png")], 1, None),
        (false, vec![out("missing.png")], 0, Some(false)),
    ];
    for (i, (success, files, kept, expected)) in cases.into_iter().enumerate() {
        let report = ConversationMessage {
            kind: "notify".into(),
            routine: Some(enclos_protocol::routine::RoutineRef {
                id: "job".into(),
                name: None,
                success: Some(success),
            }),
            ..agent_says("Report")
        };
        hub.store_agent_text(
            &store,
            &MessageId::new(format!("m-{i}")).unwrap(),
            report,
            &files,
            &home,
            &From::Agent,
        )
        .unwrap()
        .unwrap();
        let ToDevice::Message(live) = received[0].try_recv().unwrap() else {
            panic!()
        };
        let saved = store.since("alice@example.com", 0).unwrap().pop().unwrap();
        assert_eq!(saved.seq, live.seq);
        assert_eq!(live.attachments.len(), kept, "case {i}");
        assert_eq!(live.routine.unwrap().success, expected, "case {i}, live");
        assert_eq!(saved.routine.unwrap().success, expected, "case {i}, synced");
    }
}

#[test]
fn a_text_only_multipart_report_is_no_plain_success_pushed_live_or_at_sync() {
    for (success, expected) in [(Some(true), None), (Some(false), Some(false)), (None, None)] {
        let report = ConversationMessage {
            kind: "notify".into(),
            routine: Some(enclos_protocol::routine::RoutineRef {
                id: "job".into(),
                name: None,
                success,
            }),
            ..agent_says(&"word ".repeat(30_000))
        };
        // Its owner away: one push, of the ordinary kind.
        let (dir, home, _inbox, _media) = folders();
        let (hub, queue) = queued_hub(dir.path(), &[]);
        let last = agent_stores(&hub, &home, "long", report.clone()).unwrap();
        let job = queue.try_recv().unwrap();
        assert_eq!(job.seq, last);
        let preview: serde_json::Value = serde_json::from_slice(&job.preview).unwrap();
        assert_eq!(preview["kind"], "message", "{success:?}");
        assert!(queue.try_recv().is_err());

        // Its owner connected: every piece, live and as synced later.
        let (dir, home, _inbox, _media) = folders();
        let (hub, received) = hub_with(dir.path(), &["alice@example.com"]);
        let store = hub.store().unwrap();
        store
            .conversation("c-1", "lab", "main", "alice@example.com")
            .unwrap();
        agent_stores(&hub, &home, "long", report).unwrap();
        let saved = store.since("alice@example.com", 0).unwrap();
        assert!(saved.len() > 1);
        for piece in saved {
            let ToDevice::Message(live) = received[0].try_recv().unwrap() else {
                panic!()
            };
            assert_eq!((piece.seq, &piece.text), (live.seq, &live.text));
            assert_eq!(piece.routine, live.routine);
            let routine = live.routine.unwrap();
            assert_eq!(routine.id, "job");
            assert_eq!(routine.success, expected, "sent as {success:?}");
        }
        assert!(received[0].try_recv().is_err());
    }
}

#[test]
fn multipart_reports_with_files_or_choices_stay_visible_live_and_at_sync() {
    for file in [true, false] {
        let (dir, home, inbox, _media) = folders();
        let (hub, received) = hub_with(dir.path(), &["alice@example.com"]);
        let store = hub.store().unwrap();
        store
            .conversation("c-1", "lab", "main", "alice@example.com")
            .unwrap();
        let mut report = ConversationMessage {
            kind: "notify".into(),
            routine: Some(enclos_protocol::routine::RoutineRef {
                id: "job".into(),
                name: None,
                success: Some(true),
            }),
            ..agent_says(&"word ".repeat(30000))
        };
        let mut files = vec![];
        if file {
            std::fs::write(inbox.join("report.png"), b"x").unwrap();
            files.push(out("report.png"));
        } else {
            report.suggested_replies.push("Review".into());
        }
        hub.store_agent_text(
            &store,
            &MessageId::new("long").unwrap(),
            report,
            &files,
            &home,
            &From::Agent,
        )
        .unwrap()
        .unwrap();
        let saved = store.since("alice@example.com", 0).unwrap();
        assert!(saved.len() > 1);
        for piece in saved {
            let ToDevice::Message(live) = received[0].try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(piece.routine, live.routine);
            assert_eq!(live.routine.unwrap().success, None);
        }
    }
}
