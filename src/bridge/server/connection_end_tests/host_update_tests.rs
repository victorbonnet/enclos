//! `host.update.preview` from a paired device (ADR 0093, proposed), over its
//! connection to a bridge in this process. These show who is answered and with
//! what. They show nothing of an update, its recovery or a real host.

use super::*;
use enclos_protocol::device::host_update_v1::{PreviewRequest, Refusal};

const OTHER: &str = "another@example.com";

fn unavailable() -> Refusal {
    if cfg!(target_os = "macos") {
        Refusal::Unsupported
    } else if crate::build::Build::this().is_none() {
        Refusal::UnmarkedBuild
    } else {
        Refusal::SelectionUnavailable
    }
}

fn ask(device: &mut PhoneLink, id: &str) {
    device.send(id, FromDevice::HostUpdatePreview(PreviewRequest {}));
}

#[track_caller]
fn assert_refused(device: &mut PhoneLink, id: &str, reason: Refusal) {
    assert_eq!(
        device.receive(),
        Some(ToDevice::HostUpdatePreviewRefused {
            of: MessageId::new(id).unwrap(),
            reason,
        })
    );
}

/// A bridge whose host's person is [`PERSON`], and their device connected.
fn hosted(folder: &Path) -> (Bridge, Store, Phone, PhoneLink) {
    let bridge = bridge(folder);
    let phone = paired(&bridge, "n-pixel");
    let store = Store::open(&bridge.store).unwrap();
    store.set_host(PERSON).unwrap();
    let (device, first) = connect(&bridge, &phone);
    let Some(ToDevice::Authenticated { capabilities, .. }) = first else {
        panic!("not authenticated: {first:?}");
    };
    assert!(
        !capabilities.iter().any(|c| c.starts_with("host.update")),
        "{capabilities:?}"
    );
    (bridge, store, phone, device)
}

#[test]
fn the_hosts_person_is_told_why_no_preview_is_available() {
    let folder = tempfile::tempdir().unwrap();
    let (_bridge, _store, _phone, mut device) = hosted(folder.path());
    // Asked again, it is answered alike: nothing is held or used up.
    for id in ["h-1", "h-2", "h-2"] {
        ask(&mut device, id);
        assert_refused(&mut device, id, unavailable());
    }
    // Neither the track selection nor an update's folder was made.
    let layout = crate::layout::Layout::at(folder.path().join("enclos"));
    assert!(!layout.host_update_selection().exists());
    assert!(!layout.host_update_selection_lock().exists());
    assert!(!layout.data().join("host-update-recovery").exists());
}

#[test]
fn a_person_who_is_not_or_no_longer_the_hosts_is_not_allowed() {
    let folder = tempfile::tempdir().unwrap();
    let (bridge, store, _phone, mut device) = hosted(folder.path());

    *bridge.whois_login.lock().unwrap() = OTHER.to_owned();
    let guest = paired_as(&bridge, "n-pixel", OTHER);
    let (mut guest_device, first) = connect_as(&bridge, &guest, OTHER);
    assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
    ask(&mut guest_device, "g-1");
    assert_refused(&mut guest_device, "g-1", Refusal::NotAllowed);

    // The host's person changes while both stay connected.
    store.set_host(OTHER).unwrap();
    ask(&mut device, "h-1");
    assert_refused(&mut device, "h-1", Refusal::NotAllowed);
    ask(&mut guest_device, "g-2");
    assert_refused(&mut guest_device, "g-2", unavailable());
}

#[test]
fn a_device_paired_again_with_another_key_is_not_allowed() {
    let folder = tempfile::tempdir().unwrap();
    let (_bridge, store, phone, mut device) = hosted(folder.path());
    store
        .db
        .execute(
            "UPDATE devices SET device_key = ?1 WHERE id = ?2",
            rusqlite::params![vec![9u8; 65], phone.id],
        )
        .unwrap();
    ask(&mut device, "h-1");
    assert_refused(&mut device, "h-1", Refusal::NotAllowed);
}

/// Not over a connection, which a store that cannot be read ends.
#[test]
fn an_authority_that_cannot_be_read_is_not_taken_for_one() {
    let folder = tempfile::tempdir().unwrap();
    let (bridge, store, phone, _device) = hosted(folder.path());
    let device = store.device(&phone.id).unwrap().unwrap();
    store.db.execute("DROP TABLE settings", []).unwrap();
    let of = MessageId::new("h-1").unwrap();
    assert_eq!(
        bridge
            .hub
            .host_update_preview(&store, &device, PERSON, of.clone()),
        ToDevice::HostUpdatePreviewRefused {
            of,
            reason: Refusal::AuthorityUnavailable,
        }
    );
}

/// The device cannot choose any other input.
#[test]
fn extra_update_fields_are_rejected() {
    let folder = tempfile::tempdir().unwrap();
    let (_bridge, _store, _phone, mut device) = hosted(folder.path());
    for (request, code) in [
        (
            r#"{"v":1,"id":"x-1","type":"host.update.preview","track":"dev"}"#,
            ErrorCode::BadMessage,
        ),
        (
            r#"{"v":1,"id":"x-1","type":"host.update.confirm","preview":"p","track":"dev"}"#,
            ErrorCode::BadMessage,
        ),
        (
            r#"{"v":1,"id":"x-1","type":"host.update.status","operation":"h-1","track":"dev"}"#,
            ErrorCode::BadMessage,
        ),
    ] {
        device.send_raw(request.as_bytes());
        assert_eq!(
            error_of(device.receive()),
            (code, Some("x-1".to_owned())),
            "{request}"
        );
    }
    ask(&mut device, "h-1");
    assert_refused(&mut device, "h-1", unavailable());
}

#[test]
fn status_and_confirm_require_current_authority() {
    let folder = tempfile::tempdir().unwrap();
    let (_bridge, store, _phone, mut device) = hosted(folder.path());
    let ask = |device: &mut PhoneLink| {
        device.send_raw(br#"{"v":1,"id":"s","type":"host.update.status","operation":"op"}"#);
        device.receive()
    };
    if cfg!(target_os = "linux") {
        assert_eq!(
            ask(&mut device),
            Some(ToDevice::HostUpdateState {
                of: MessageId::new("s").unwrap(),
                operation: MessageId::new("op").unwrap(),
                state: enclos_protocol::device::host_update_v1::State::Unknown,
            })
        );
    } else {
        assert_eq!(error_of(ask(&mut device)).0, ErrorCode::Unsupported);
    }
    store.set_host(OTHER).unwrap();
    assert_eq!(error_of(ask(&mut device)).0, ErrorCode::NotAllowed);
    device.send_raw(br#"{"v":1,"id":"op","type":"host.update.confirm","preview":"p"}"#);
    assert_eq!(error_of(device.receive()).0, ErrorCode::NotAllowed);
}
