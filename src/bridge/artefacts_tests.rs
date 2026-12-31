//! Tests for the per-sandbox artefacts folder (ADR 0078).

use super::*;
use crate::bridge::server::artefacts::{
    Candidate, Excluded, ExcludedReason, FETCH_UNAVAILABLE, MAX_ARTEFACT_BYTES, MAX_ARTEFACT_TOTAL,
    MAX_ARTEFACTS, MAX_REFUSALS_REMEMBERED, apply_limits, artefact_id, artefact_mime,
    exclusion_line, log_name, log_once, walk_sandbox,
};
use enclos_protocol::device::{
    ARTEFACTS as ARTEFACTS_CAP, Artefact, FROM_DEVICE_TYPES, TO_DEVICE_TYPES, decode_from_device,
    decode_to_device,
};
use enclos_protocol::pairing::{decode, encode};
use std::collections::HashSet;
use std::os::unix::fs::symlink;
use std::sync::Mutex;

/// Builds a sandbox home at `<root>/<sandbox>/home`, creates its
/// `.enclos-app` folder, and returns an `AgentEndpoint` whose socket is
/// `<home>/.enclos-app/<agent>.sock` (as `Layout::agent_app_socket` puts it)
/// together with `<home>/.enclos-app/artefacts`.
fn sandbox_endpoint(root: &Path, sandbox: &str, agent: &str) -> (AgentEndpoint, PathBuf) {
    let home = root.join(sandbox).join("home");
    let app_dir = home.join(".enclos-app");
    std::fs::create_dir_all(&app_dir).unwrap();
    let artefacts_dir = app_dir.join("artefacts");
    let endpoint = AgentEndpoint {
        name: format!("{sandbox}/{agent}"),
        runtime: "hermes".to_owned(),
        socket: app_dir.join(format!("{agent}.sock")),
        token: TOKEN.to_owned(),
    };
    (endpoint, artefacts_dir)
}

/// Builds a test bridge serving `agents`.
fn bridge_for(root: &Path, agents: Vec<AgentEndpoint>) -> Bridge {
    bridge_built(
        root,
        SILENCE,
        Host::new(
            crate::layout::Layout::at(root.join("enclos")),
            "/unused/enclos".into(),
        ),
        agents,
        None,
    )
}

/// Sets `path`'s mtime to `secs` since the Unix epoch using `rustix::fs::utimensat`.
fn set_mtime(path: &Path, secs: i64) {
    let ts = rustix::fs::Timespec {
        tv_sec: secs,
        tv_nsec: 0,
    };
    rustix::fs::utimensat(
        rustix::fs::CWD,
        path,
        &rustix::fs::Timestamps {
            last_access: ts,
            last_modification: ts,
        },
        rustix::fs::AtFlags::empty(),
    )
    .unwrap();
}

/// Collects all `artefacts.list` frames answering one `artefacts` request.
fn receive_list(device: &mut PhoneLink, of: &str) -> (u32, Vec<Artefact>, usize) {
    let mut all = Vec::new();
    let mut frames = 0usize;
    let mut expected_count = 0u32;
    loop {
        match device.receive().expect("artefacts.list frame") {
            ToDevice::ArtefactsList {
                of: got_of,
                count,
                files,
                ..
            } => {
                assert_eq!(got_of.as_str(), of);
                if frames == 0 {
                    expected_count = count;
                } else {
                    assert_eq!(count, expected_count);
                }
                frames += 1;
                all.extend(files);
                if all.len() >= expected_count as usize {
                    return (expected_count, all, frames);
                }
            }
            other => panic!("expected artefacts.list, got {other:?}"),
        }
    }
}

#[test]
fn hand_dropped_files_are_listed_newest_first_with_ties_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    // Missing folder is an empty list, never an error.
    device.send(
        "l-0",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (count, files, frames) = receive_list(&mut device, "l-0");
    assert_eq!(count, 0);
    assert!(files.is_empty());
    assert_eq!(frames, 1);

    std::fs::create_dir_all(&artefacts_dir).unwrap();
    let f_old = artefacts_dir.join("report.HTML");
    let f_tie_b = artefacts_dir.join("beta.apk");
    let f_tie_a = artefacts_dir.join("alpha.png");
    let f_unknown = artefacts_dir.join("blob.custom");
    std::fs::write(&f_old, b"<h1>hi</h1>").unwrap();
    std::fs::write(&f_tie_b, b"apk-bytes").unwrap();
    std::fs::write(&f_tie_a, b"png!").unwrap();
    std::fs::write(&f_unknown, b"012345").unwrap();

    set_mtime(&f_old, 1_700_000_100);
    set_mtime(&f_tie_b, 1_700_000_200);
    set_mtime(&f_tie_a, 1_700_000_200);
    set_mtime(&f_unknown, 1_700_000_300);

    device.send(
        "l-1",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (count, files, _) = receive_list(&mut device, "l-1");
    assert_eq!(count, 4);
    assert_eq!(
        files
            .iter()
            .map(|f| (f.name.as_str(), f.mime.as_str(), f.size, f.arrived))
            .collect::<Vec<_>>(),
        vec![
            ("blob.custom", "application/octet-stream", 6, 1_700_000_300),
            ("alpha.png", "image/png", 4, 1_700_000_200),
            (
                "beta.apk",
                "application/vnd.android.package-archive",
                9,
                1_700_000_200,
            ),
            ("report.HTML", "text/html", 11, 1_700_000_100),
        ]
    );
    assert_eq!(artefact_mime("page.htm"), "text/html");
    assert_eq!(artefact_mime("noext"), "application/octet-stream");
}

#[test]
fn every_refusal_is_excluded_and_logged_once_per_bridge_run() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("lab").join("home");
    let artefacts_dir = home.join(".enclos-app").join("artefacts");
    std::fs::create_dir_all(&artefacts_dir).unwrap();

    // One valid file to confirm valid files still come through.
    std::fs::write(artefacts_dir.join("good.txt"), b"ok").unwrap();

    // 1. Symlink
    let outside = dir.path().join("outside.txt");
    std::fs::write(&outside, b"secret").unwrap();
    symlink(&outside, artefacts_dir.join("link.txt")).unwrap();

    // 2. FIFO
    let fifo = artefacts_dir.join("pipe.fifo");
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );

    // 3. Directory
    std::fs::create_dir(artefacts_dir.join("subdir")).unwrap();

    // 4. Leading dot
    std::fs::write(artefacts_dir.join(".hidden"), b"dot").unwrap();

    // 5. Hidden character (BiDi override U+202E)
    std::fs::write(artefacts_dir.join("bad\u{202e}txt"), b"bidi").unwrap();

    // 6. Larger than 25 MiB (25 MiB + 1 byte sparse file)
    let big = std::fs::File::create(artefacts_dir.join("huge.bin")).unwrap();
    big.set_len(MAX_ARTEFACT_BYTES + 1).unwrap();

    // 7. Second hard link
    let linked = artefacts_dir.join("hardlinked.txt");
    std::fs::write(&linked, b"shared").unwrap();
    std::fs::hard_link(&linked, dir.path().join("other-link.txt")).unwrap();

    let seen = Mutex::new(HashSet::new());
    let (listed, first_log) = walk_sandbox("lab", &home, &seen);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "good.txt");

    // Every refusal is named once with the sandbox and expected reason.
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ~/.enclos-app/artefacts/link.txt")
                && l.contains("is not a file")
        }),
        "missing symlink refusal: {first_log:?}"
    );
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ~/.enclos-app/artefacts/pipe.fifo")
                && l.contains("is not a file")
        }),
        "missing FIFO refusal: {first_log:?}"
    );
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ~/.enclos-app/artefacts/subdir")
                && l.contains("is not a file")
        }),
        "missing directory refusal: {first_log:?}"
    );
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ~/.enclos-app/artefacts/.hidden")
                && l.contains("is not a name of the folder")
        }),
        "missing leading-dot refusal: {first_log:?}"
    );
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ")
                && l.contains("⟨U+202E⟩")
                && l.contains("is not a name of the folder")
        }),
        "missing hidden-char refusal: {first_log:?}"
    );
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ~/.enclos-app/artefacts/huge.bin")
                && l.contains("is larger than 25 MiB")
        }),
        "missing size refusal: {first_log:?}"
    );
    assert!(
        first_log.iter().any(|l| {
            l.contains("enclos app: lab: ~/.enclos-app/artefacts/hardlinked.txt")
                && l.contains("has other links to it")
        }),
        "missing hard-link refusal: {first_log:?}"
    );
    assert_eq!(first_log.len(), 7, "expected 7 refusals: {first_log:?}");

    // A second walk of the same folder adds no second line.
    let (listed_again, second_log) = walk_sandbox("lab", &home, &seen);
    assert_eq!(listed_again.len(), 1);
    assert!(second_log.is_empty(), "second walk logged: {second_log:?}");

    // Another sandbox with the same refused file name produces its own line
    // naming that sandbox.
    let other_home = dir.path().join("other").join("home");
    let other_artefacts = other_home.join(".enclos-app").join("artefacts");
    std::fs::create_dir_all(&other_artefacts).unwrap();
    std::fs::write(other_artefacts.join(".hidden"), b"dot").unwrap();
    let (_, other_log) = walk_sandbox("other", &other_home, &seen);
    assert_eq!(other_log.len(), 1);
    let lab_hidden = first_log
        .iter()
        .find(|l| l.contains("/.hidden"))
        .expect("lab .hidden line");
    assert_eq!(
        lab_hidden,
        "enclos app: lab: ~/.enclos-app/artefacts/.hidden is not a name of the folder"
    );
    assert_eq!(
        other_log[0],
        "enclos app: other: ~/.enclos-app/artefacts/.hidden is not a name of the folder"
    );
    assert_ne!(lab_hidden, &other_log[0]);
}

#[test]
fn count_and_total_limits_are_exclusions_named_in_the_log() {
    // 257 files: keep the newest 256 and name the oldest excluded one.
    let candidates: Vec<Candidate> = (0..=MAX_ARTEFACTS)
        .map(|i| Candidate {
            name: format!("file-{i:03}.txt"),
            size: 100,
            arrived: 1_700_000_000 + i as u64,
        })
        .collect();
    let (kept, excluded) = apply_limits(candidates);
    assert_eq!(kept.len(), MAX_ARTEFACTS);
    assert_eq!(kept[0].name, "file-256.txt");
    assert_eq!(kept[MAX_ARTEFACTS - 1].name, "file-001.txt");
    assert_eq!(excluded.len(), 1);
    assert_eq!(excluded[0].name, "file-000.txt");
    assert_eq!(
        excluded[0].reason,
        ExcludedReason::CountLimit {
            limit: MAX_ARTEFACTS
        }
    );
    let line = exclusion_line("lab", &excluded[0]);
    assert!(
        line.contains("enclos app: lab: ~/.enclos-app/artefacts/file-000.txt")
            && line.contains("left out")
            && line.contains("256"),
        "unexpected count exclusion line: {line}"
    );

    // Synthetic set crossing 1 GiB: 45 files of 25 MiB each (40 fit = 1000 MiB,
    // 41st would reach 1025 MiB > 1024 MiB), plus a tiny older file that must
    // also be left out because everything after the crossing file is excluded.
    let mut big: Vec<Candidate> = (0..45)
        .map(|i| Candidate {
            name: format!("chunk-{i:02}.bin"),
            size: MAX_ARTEFACT_BYTES,
            arrived: 2_000_000_000 + i as u64,
        })
        .collect();
    big.push(Candidate {
        name: "tiny-oldest.txt".into(),
        size: 1,
        arrived: 1_000_000_000,
    });
    let (kept, excluded) = apply_limits(big);
    assert_eq!(kept.len(), 40);
    let expected_used = 40 * MAX_ARTEFACT_BYTES;
    assert!(expected_used <= MAX_ARTEFACT_TOTAL);
    assert_eq!(excluded.len(), 6);
    assert_eq!(excluded[0].name, "chunk-04.bin");
    assert_eq!(excluded[5].name, "tiny-oldest.txt");
    assert_eq!(
        excluded[0].reason,
        ExcludedReason::TotalLimit {
            used: expected_used,
            size: MAX_ARTEFACT_BYTES,
            limit: MAX_ARTEFACT_TOTAL,
        }
    );
    // The total listed is below the limit: the line says that adding the
    // file would pass it, naming the total listed and the file's size, and
    // never that the total listed exceeds it.
    assert!(expected_used < MAX_ARTEFACT_TOTAL);
    let total_line = exclusion_line("lab", &excluded[0]);
    assert_eq!(
        total_line,
        "enclos app: lab: ~/.enclos-app/artefacts/chunk-04.bin is left out: its 26214400 \
         bytes would take the artefacts listed from 1048576000 bytes past 1 GiB"
    );
    assert!(!total_line.contains("exceeds"), "{total_line}");
    // A file after the one that did not fit is left out on its own
    // grounds, even though it alone would fit.
    assert_eq!(
        excluded[5].reason,
        ExcludedReason::AfterTotal {
            used: expected_used,
            limit: MAX_ARTEFACT_TOTAL,
        }
    );
    assert_eq!(
        exclusion_line("lab", &excluded[5]),
        "enclos app: lab: ~/.enclos-app/artefacts/tiny-oldest.txt is left out: it comes \
         after an artefact that did not fit within 1 GiB, in list order (newest first, ties \
         by name; 1048576000 bytes listed)"
    );
}

/// Files with one recorded time are listed by name: the first 40 of 25 MiB
/// fit, the 41st would carry the total past 1 GiB, and the ones after it
/// (one as large, one of a single byte) are left out because they come
/// after it by name, not because they are older. The log says so.
#[test]
fn a_tie_past_the_total_limit_is_left_out_by_list_order() {
    let arrived = 1_700_000_000;
    let mut tied: Vec<Candidate> = (0..42)
        .map(|i| Candidate {
            name: format!("chunk-{i:02}.bin"),
            size: MAX_ARTEFACT_BYTES,
            arrived,
        })
        .collect();
    // Alone it would fit; as new as the rest, it comes last by name.
    tied.push(Candidate {
        name: "zz-tiny.txt".into(),
        size: 1,
        arrived,
    });
    // Offered out of order: the order is the limit's, not the walk's.
    tied.reverse();
    let (kept, excluded) = apply_limits(tied);
    let used = 40 * MAX_ARTEFACT_BYTES;
    assert_eq!(
        kept.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        (0..40)
            .map(|i| format!("chunk-{i:02}.bin"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        excluded,
        vec![
            Excluded {
                name: "chunk-40.bin".into(),
                reason: ExcludedReason::TotalLimit {
                    used,
                    size: MAX_ARTEFACT_BYTES,
                    limit: MAX_ARTEFACT_TOTAL,
                },
            },
            Excluded {
                name: "chunk-41.bin".into(),
                reason: ExcludedReason::AfterTotal {
                    used,
                    limit: MAX_ARTEFACT_TOTAL,
                },
            },
            Excluded {
                name: "zz-tiny.txt".into(),
                reason: ExcludedReason::AfterTotal {
                    used,
                    limit: MAX_ARTEFACT_TOTAL,
                },
            },
        ]
    );
    for ex in &excluded[1..] {
        let line = exclusion_line("lab", ex);
        assert_eq!(
            line,
            format!(
                "enclos app: lab: ~/.enclos-app/artefacts/{} is left out: it comes after an \
                 artefact that did not fit within 1 GiB, in list order (newest first, ties by \
                 name; 1048576000 bytes listed)",
                ex.name
            )
        );
        // Its time is the same as the one that did not fit: never "older".
        assert!(!line.contains("older"), "{line}");
    }
}

#[test]
fn a_file_name_with_a_line_break_stays_on_one_log_line() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("lab").join("home");
    let artefacts_dir = home.join(".enclos-app").join("artefacts");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    std::fs::write(
        artefacts_dir.join("x\nenclos app: other: FORGED is not a file"),
        b"n",
    )
    .unwrap();
    std::fs::write(artefacts_dir.join("y\renclos app: other: FORGED"), b"r").unwrap();
    let not_utf8: &std::ffi::OsStr =
        std::os::unix::ffi::OsStrExt::from_bytes(b"z\xff\nenclos app: other: FORGED");
    // Some filesystems reject invalid UTF-8 at file creation with EILSEQ.
    let created_not_utf8 = match std::fs::File::create(artefacts_dir.join(not_utf8)) {
        Ok(_) => true,
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) => {
            eprintln!("Non-UTF-8 filename fixture rejected by the filesystem: {err}");
            false
        }
        Err(err) => panic!("could not create non-UTF-8 filename fixture: {err}"),
    };
    let seen = Mutex::new(HashSet::new());
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert!(listed.is_empty(), "listed: {listed:?}");
    assert_eq!(log.len(), 2 + usize::from(created_not_utf8), "log: {log:?}");
    assert!(
        log.iter().all(|l| !l.contains(['\n', '\r'])),
        "a log line holds a line break: {log:?}"
    );
    assert!(
        log.iter().any(|l| l.starts_with("enclos app: lab: ")
            && l.contains("x⟨U+000A⟩enclos app: other: FORGED")),
        "log: {log:?}"
    );
    assert!(
        log.iter().any(|l| l.starts_with("enclos app: lab: ")
            && l.contains("y⟨U+000D⟩enclos app: other: FORGED")),
        "log: {log:?}"
    );
    if created_not_utf8 {
        assert!(
            log.iter().any(|l| l.starts_with("enclos app: lab: ")
                && l.contains("z⟨0xFF⟩⟨U+000A⟩enclos app: other: FORGED")),
            "log: {log:?}"
        );
    }

    // Walking again logs nothing new: each refusal is still logged once.
    let (_, again) = walk_sandbox("lab", &home, &seen);
    assert!(again.is_empty(), "logged again: {again:?}");

    for reason in [
        ExcludedReason::CountLimit {
            limit: MAX_ARTEFACTS,
        },
        ExcludedReason::TotalLimit {
            used: MAX_ARTEFACT_TOTAL,
            size: 1,
            limit: MAX_ARTEFACT_TOTAL,
        },
        ExcludedReason::AfterTotal {
            used: MAX_ARTEFACT_TOTAL,
            limit: MAX_ARTEFACT_TOTAL,
        },
    ] {
        let line = exclusion_line(
            "lab",
            &Excluded {
                name: "a\nenclos app: other: b\r.txt".into(),
                reason,
            },
        );
        assert!(!line.contains(['\n', '\r']), "line: {line:?}");
        assert!(
            line.starts_with("enclos app: lab: ~/.enclos-app/artefacts/")
                && line.contains("a⟨U+000A⟩enclos app: other: b⟨U+000D⟩.txt"),
            "line: {line:?}"
        );
    }
}

#[test]
fn byte_budget_splits_256_long_names_across_frames_with_exact_count() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    let mut expected = Vec::with_capacity(MAX_ARTEFACTS);
    for i in 0..MAX_ARTEFACTS {
        // 120 characters with 2-byte UTF-8 padding: 3-digit index + "-" + 112 × 'é' + ".txt".
        let name = format!("{i:03}-{}.txt", "é".repeat(112));
        assert_eq!(name.chars().count(), MAX_ATTACHMENT_NAME_CHARS);
        let path = artefacts_dir.join(&name);
        std::fs::write(&path, b"x").unwrap();
        // Distinct mtimes with one tie pair (i = 9 and i = 10) to verify both
        // arrived-descending and name-ascending tie-breaking across frames.
        let mtime = if i == 10 {
            1_700_000_009
        } else {
            1_700_000_000 + i as i64
        };
        set_mtime(&path, mtime);
        expected.push((name, mtime as u64));
    }
    expected.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    device.send(
        "l-big",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let mut got = Vec::new();
    let mut frame_count = 0usize;
    loop {
        let msg = device.receive().expect("artefacts.list frame");
        assert!(fits_device(&msg), "frame exceeded device byte budget");
        match msg {
            ToDevice::ArtefactsList {
                of,
                sandbox,
                count,
                files,
            } => {
                assert_eq!(of.as_str(), "l-big");
                assert_eq!(sandbox, "lab");
                assert_eq!(count, MAX_ARTEFACTS as u32);
                if frame_count == 0 {
                    assert!(
                        files.len() < count as usize,
                        "first frame should hold fewer than {count} entries, got {}",
                        files.len()
                    );
                }
                frame_count += 1;
                got.extend(files);
                if got.len() >= count as usize {
                    break;
                }
            }
            other => panic!("expected artefacts.list, got {other:?}"),
        }
    }
    assert!(
        frame_count > 1,
        "expected list to split across multiple frames, got {frame_count}"
    );
    assert_eq!(got.len(), MAX_ARTEFACTS);
    let got_order: Vec<(String, u64)> = got.iter().map(|f| (f.name.clone(), f.arrived)).collect();
    assert_eq!(got_order, expected);
    let unique_ids: HashSet<&str> = got.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(unique_ids.len(), MAX_ARTEFACTS);
}

/// The one answer every authorized `artefact.get` gets.
const UNAVAILABLE: (ErrorCode, &str) = (ErrorCode::Unsupported, FETCH_UNAVAILABLE);

/// Asks part `offset` of `artefact` in `sandbox` as request `req` and
/// returns the refusal. Panics on anything but an `error` naming `req`: in
/// particular on any `artefact.data`, since no bridge sends one.
fn fetch(
    device: &mut PhoneLink,
    req: &str,
    sandbox: &str,
    artefact: &str,
    offset: u64,
) -> (ErrorCode, String) {
    device.send(
        req,
        FromDevice::ArtefactGet {
            sandbox: sandbox.to_owned(),
            artefact: artefact.to_owned(),
            offset,
        },
    );
    match device.receive().expect("an answer") {
        ToDevice::Error(err) => {
            assert_eq!(err.of.as_ref().map(MessageId::as_str), Some(req));
            (err.code, err.message)
        }
        other => panic!("expected a refusal of {req}, got {other:?}"),
    }
}

/// Asserts that `got` is the one refusal an authorized fetch gets.
fn assert_unavailable(got: (ErrorCode, String), what: &str) {
    assert_eq!(
        (got.0, got.1.as_str()),
        UNAVAILABLE,
        "{what}: not the uniform refusal"
    );
}

/// How many refusals of the folder walk the bridge remembers. The walk
/// writes one for each ineligible entry it opens or names, so a request
/// that walks a folder holding such an entry leaves this above zero.
fn walk_refusals(b: &Bridge) -> usize {
    b.hub.artefact_refusals.lock().unwrap().len()
}

#[test]
fn every_fetch_is_refused_alike_whatever_the_offset_and_no_bytes_are_sent() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();

    // Larger than two ATTACHMENT_CHUNK parts (45,000 * 2 + 1,234).
    let payload: Vec<u8> = (0..(ATTACHMENT_CHUNK * 2 + 1234))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(artefacts_dir.join("app.apk"), &payload).unwrap();

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    device.send(
        "l-1",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (_, files, _) = receive_list(&mut device, "l-1");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].size, payload.len() as u64);
    let id = files[0].id.clone();

    let size = payload.len() as u64;
    for (i, offset) in [
        0,
        1,
        ATTACHMENT_CHUNK as u64,
        2 * ATTACHMENT_CHUNK as u64,
        size - 1,
        size,
        size + 100,
        u64::MAX,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        assert_unavailable(
            fetch(&mut device, &format!("g-{i}"), "lab", &id, offset),
            &format!("offset {offset}"),
        );
    }

    // A fresh connection, continuing past the start: the same.
    drop(device);
    let (mut again, _) = connect(&b, &phone);
    assert_unavailable(
        fetch(&mut again, "g-resume", "lab", &id, ATTACHMENT_CHUNK as u64),
        "a resumed fetch",
    );

    // Nothing was copied beside the bridge's database.
    assert!(!dir.path().join("app-artefact-copies").exists());
}

/// A full part of a file, of `attachment.data` (or of a later artefact
/// fetch), is 45,000 bytes, written as 60,000 unpadded base64url
/// characters: the decoded and encoded limits `docs/protocol.md` gives.
#[test]
fn a_full_part_is_45000_bytes_and_60000_characters() {
    assert_eq!(ATTACHMENT_CHUNK, 45_000);
    let full = encode(&vec![0xFF; ATTACHMENT_CHUNK]);
    assert_eq!(full.len(), 60_000);
    assert!(
        full.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "not unpadded base64url"
    );
    assert_eq!(decode("data", &full).unwrap().len(), ATTACHMENT_CHUNK);
}

#[test]
fn malformed_requests_are_bad_message_and_every_well_formed_id_is_refused_alike() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    std::fs::write(artefacts_dir.join("ok.txt"), b"hello").unwrap();

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    for (i, bad_id) in ["../x", "/etc/passwd", "short", "has space 012345678901"]
        .iter()
        .enumerate()
    {
        let req_id = format!("bad-{i}");
        device.send(
            &req_id,
            FromDevice::ArtefactGet {
                sandbox: "lab".into(),
                artefact: (*bad_id).into(),
                offset: 0,
            },
        );
        match device.receive().expect("error") {
            ToDevice::Error(err) => {
                assert_eq!(
                    err.of.as_ref().map(MessageId::as_str),
                    Some(req_id.as_str())
                );
                assert_eq!(err.code, ErrorCode::BadMessage, "for id {bad_id:?}");
            }
            other => panic!("expected bad_message for {bad_id:?}, got {other:?}"),
        }
    }

    // Empty and over-long sandbox names are bad_message.
    device.send(
        "bad-sb-empty",
        FromDevice::Artefacts {
            sandbox: String::new(),
        },
    );
    match device.receive().expect("error") {
        ToDevice::Error(err) => assert_eq!(err.code, ErrorCode::BadMessage),
        other => panic!("expected bad_message, got {other:?}"),
    }
    device.send(
        "bad-sb-long",
        FromDevice::Artefacts {
            sandbox: "s".repeat(129),
        },
    );
    match device.receive().expect("error") {
        ToDevice::Error(err) => assert_eq!(err.code, ErrorCode::BadMessage),
        other => panic!("expected bad_message, got {other:?}"),
    }

    // A malformed sandbox name on a fetch is bad_message too.
    assert_eq!(
        fetch(
            &mut device,
            "bad-sb-get",
            "",
            &artefact_id("lab", "ok.txt"),
            0
        )
        .0,
        ErrorCode::BadMessage
    );

    // On the wire `sandbox` is checked for length alone, looser than the
    // sandbox naming rule: a nonempty text of at most 128 characters that
    // is no valid sandbox name is well formed, names no sandbox the person
    // is shown, and both list and fetch are refused `not_allowed`.
    let longest = "s".repeat(128);
    for (i, text) in ["../lab", "Lab", "lab/main", "lab ", longest.as_str()]
        .into_iter()
        .enumerate()
    {
        assert!(!crate::model::sandbox::is_short_name(text), "{text:?}");
        let req = format!("odd-l-{i}");
        device.send(
            &req,
            FromDevice::Artefacts {
                sandbox: text.to_owned(),
            },
        );
        match device.receive().expect("error") {
            ToDevice::Error(err) => {
                assert_eq!(err.of.as_ref().map(MessageId::as_str), Some(req.as_str()));
                assert_eq!(
                    (err.code, err.message.as_str()),
                    (ErrorCode::NotAllowed, "no such artefact"),
                    "list of {text:?}"
                );
            }
            other => panic!("expected not_allowed for {text:?}, got {other:?}"),
        }
        let (code, message) = fetch(
            &mut device,
            &format!("odd-g-{i}"),
            text,
            &artefact_id("lab", "ok.txt"),
            0,
        );
        assert_eq!(
            (code, message.as_str()),
            (ErrorCode::NotAllowed, "no such artefact"),
            "fetch of {text:?}"
        );
    }

    // The id of a file the folder holds, of a name it does not hold, and a
    // well-formed id that is no file's at all are refused alike: the answer
    // tells nothing about the folder.
    let listed = artefact_id("lab", "ok.txt");
    let missing = artefact_id("lab", "does-not-exist.txt");
    let arbitrary = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
    for (req, id) in [("held", listed), ("missing", missing), ("any", arbitrary)] {
        assert_unavailable(fetch(&mut device, req, "lab", &id, 0), req);
    }
}

#[test]
fn per_sandbox_ids_are_isolated_and_unserved_sandbox_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (ep_a, dir_a) = sandbox_endpoint(dir.path(), "alpha", "main");
    let (ep_b, dir_b) = sandbox_endpoint(dir.path(), "beta", "main");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(dir_a.join("same.txt"), b"from-alpha").unwrap();
    std::fs::write(dir_b.join("same.txt"), b"from-beta").unwrap();

    let b = bridge_for(dir.path(), vec![ep_a, ep_b]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    device.send(
        "la",
        FromDevice::Artefacts {
            sandbox: "alpha".into(),
        },
    );
    let (_, files_a, _) = receive_list(&mut device, "la");
    device.send(
        "lb",
        FromDevice::Artefacts {
            sandbox: "beta".into(),
        },
    );
    let (_, files_b, _) = receive_list(&mut device, "lb");

    assert_eq!(files_a.len(), 1);
    assert_eq!(files_b.len(), 1);
    assert_eq!(files_a[0].name, "same.txt");
    assert_eq!(files_b[0].name, "same.txt");
    assert_ne!(files_a[0].id, files_b[0].id);

    // Alpha's id under beta gets the refusal beta's own id gets.
    assert_unavailable(
        fetch(&mut device, "cross", "beta", &files_a[0].id, 0),
        "alpha's id under beta",
    );
    assert_unavailable(
        fetch(&mut device, "own", "beta", &files_b[0].id, 0),
        "beta's id",
    );

    // A sandbox the bridge serves no agent of is refused on both list and get.
    device.send(
        "unserved-l",
        FromDevice::Artefacts {
            sandbox: "ghost".into(),
        },
    );
    match device.receive().expect("error") {
        ToDevice::Error(err) => assert_eq!(err.code, ErrorCode::NotAllowed),
        other => panic!("expected not_allowed, got {other:?}"),
    }
    let (code, message) = fetch(&mut device, "unserved-g", "ghost", &files_a[0].id, 0);
    assert_eq!(code, ErrorCode::NotAllowed);
    assert_eq!(message, "no such artefact");
}

#[test]
fn folder_is_the_truth_when_file_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    let path = artefacts_dir.join("ephemeral.txt");
    std::fs::write(&path, b"transient").unwrap();

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    device.send(
        "l-1",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (_, files, _) = receive_list(&mut device, "l-1");
    assert_eq!(files.len(), 1);
    let id = files[0].id.clone();
    assert_unavailable(fetch(&mut device, "g-0", "lab", &id, 0), "before removal");

    std::fs::remove_file(&path).unwrap();

    // Next list omits it.
    device.send(
        "l-2",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (count, files, _) = receive_list(&mut device, "l-2");
    assert_eq!(count, 0);
    assert!(files.is_empty());

    // A fetch of the same id gets the same answer as before.
    assert_unavailable(fetch(&mut device, "g-1", "lab", &id, 0), "after removal");
}

#[test]
fn capability_is_offered_to_every_person_and_protocol_types_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, _) = sandbox_endpoint(dir.path(), "lab", "main");
    let b = bridge_for(dir.path(), vec![ep]);
    // Host person is victor@example.com; pair a second person (not host's person).
    let guest = paired_as(&b, "n-guest", "guest@example.com");
    *b.whois_login.lock().unwrap() = "guest@example.com".to_owned();
    *b.node.lock().unwrap() = "n-guest".to_owned();
    let (_device, first) = connect_as(&b, &guest, "guest@example.com");
    match first {
        Some(ToDevice::Authenticated { capabilities, .. }) => {
            // `artefacts` names the list; no capability names a fetch.
            assert_eq!(
                capabilities
                    .iter()
                    .filter(|c| c.contains("artefact"))
                    .collect::<Vec<_>>(),
                [ARTEFACTS_CAP],
                "{capabilities:?}"
            );
        }
        other => panic!("expected authenticated, got {other:?}"),
    }

    // Wire round-trip for FromDevice and ToDevice types and type lists:
    // `artefact.get` and `artefact.data` stay readable, though no bridge
    // sends `artefact.data`.
    assert!(FROM_DEVICE_TYPES.contains(&"artefacts"));
    assert!(FROM_DEVICE_TYPES.contains(&"artefact.get"));
    assert!(TO_DEVICE_TYPES.contains(&"artefacts.list"));
    assert!(TO_DEVICE_TYPES.contains(&"artefact.data"));

    let list_req = Envelope::new(
        MessageId::new("a-1").unwrap(),
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    assert_eq!(
        decode_from_device(&encode_line(&list_req)).unwrap(),
        list_req
    );

    let get_req = Envelope::new(
        MessageId::new("a-2").unwrap(),
        FromDevice::ArtefactGet {
            sandbox: "lab".into(),
            artefact: "aaaaaaaaaaaaaaaaaaaaaa".into(),
            offset: 45_000,
        },
    );
    assert_eq!(decode_from_device(&encode_line(&get_req)).unwrap(), get_req);

    let list_resp = Envelope::new(
        MessageId::new("a-3").unwrap(),
        ToDevice::ArtefactsList {
            of: MessageId::new("a-1").unwrap(),
            sandbox: "lab".into(),
            count: 1,
            files: vec![Artefact {
                id: "aaaaaaaaaaaaaaaaaaaaaa".into(),
                name: "build.apk".into(),
                mime: "application/vnd.android.package-archive".into(),
                size: 1024,
                arrived: 1_700_000_000,
            }],
        },
    );
    assert_eq!(
        decode_to_device(&encode_line(&list_resp)).unwrap(),
        list_resp
    );

    let data_resp = Envelope::new(
        MessageId::new("a-4").unwrap(),
        ToDevice::ArtefactData {
            of: MessageId::new("a-2").unwrap(),
            artefact: "aaaaaaaaaaaaaaaaaaaaaa".into(),
            offset: 0,
            size: 4,
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            data: encode(b"test"),
        },
    );
    assert_eq!(
        decode_to_device(&encode_line(&data_resp)).unwrap(),
        data_resp
    );
}

#[test]
fn a_file_the_limits_exclude_is_refused_as_a_listed_one_is() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    // 257 files: the count limit keeps the newest 256.
    for i in 0..=MAX_ARTEFACTS {
        let path = artefacts_dir.join(format!("f-{i:03}.txt"));
        std::fs::write(&path, b"x").unwrap();
        set_mtime(&path, 1_700_000_000 + i as i64);
    }

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    device.send(
        "l-1",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (count, files, _) = receive_list(&mut device, "l-1");
    assert_eq!(count, MAX_ARTEFACTS as u32);
    assert_eq!(files.len(), MAX_ARTEFACTS);
    let oldest = "f-000.txt";
    assert!(files.iter().all(|f| f.name != oldest));

    // An id the list left out and one it holds get the same refusal, so a
    // fetch tells nothing the list does not.
    assert_unavailable(
        fetch(
            &mut device,
            "g-excluded",
            "lab",
            &artefact_id("lab", oldest),
            0,
        ),
        "an excluded file",
    );
    assert_unavailable(
        fetch(&mut device, "g-listed", "lab", &files[0].id, 0),
        "a listed file",
    );

    // Room appears and the list holds it: the limit is a live sum. Its
    // fetch is refused as before.
    std::fs::remove_file(artefacts_dir.join("f-256.txt")).unwrap();
    device.send(
        "l-2",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (_, files, _) = receive_list(&mut device, "l-2");
    assert!(files.iter().any(|f| f.name == oldest));
    assert_unavailable(
        fetch(
            &mut device,
            "g-again",
            "lab",
            &artefact_id("lab", oldest),
            0,
        ),
        "once room appears",
    );
}

/// Pins that list and the fetch refusal follow `Hub::sees_agent`, not
/// `Hub::serves`: fails if the `sees_agent` filter in `served_sandbox_home`
/// is removed or if `person` stops being threaded through `list`/`get`.
/// Together with the next test, the only reader of `Hub::show_to`.
#[test]
fn the_folder_a_person_is_shown_follows_the_audience_rule_not_what_the_bridge_serves() {
    let dir = tempfile::tempdir().unwrap();
    let (ep_lab, dir_lab) = sandbox_endpoint(dir.path(), "lab", "main");
    let (ep_beta, dir_beta) = sandbox_endpoint(dir.path(), "beta", "main");
    std::fs::create_dir_all(&dir_lab).unwrap();
    std::fs::create_dir_all(&dir_beta).unwrap();
    std::fs::write(dir_lab.join("lab.txt"), b"from-lab").unwrap();
    std::fs::write(dir_beta.join("beta.txt"), b"from-beta").unwrap();

    let b = bridge_for(dir.path(), vec![ep_lab, ep_beta]);
    assert!(b.hub.serves("lab/main"));
    assert!(b.hub.serves("beta/main"));
    b.hub.show_to("victor@example.com", ["lab/main"]);
    b.hub.show_to("guest@example.com", ["beta/main"]);
    assert!(b.hub.sees_agent("victor@example.com", "lab/main").unwrap());
    assert!(!b.hub.sees_agent("victor@example.com", "beta/main").unwrap());
    assert!(!b.hub.sees_agent("guest@example.com", "lab/main").unwrap());
    assert!(b.hub.sees_agent("guest@example.com", "beta/main").unwrap());

    // Host's person (victor@example.com) sees lab, not beta.
    let phone = paired(&b, "n-pixel");
    let (mut device, first) = connect(&b, &phone);
    assert!(matches!(first, Some(ToDevice::Authenticated { .. })));

    device.send(
        "v-lab-list",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (_, lab_files, _) = receive_list(&mut device, "v-lab-list");
    assert_eq!(lab_files.len(), 1);
    assert_eq!(lab_files[0].name, "lab.txt");

    assert_unavailable(
        fetch(&mut device, "v-lab-get", "lab", &lab_files[0].id, 0),
        "lab, shown",
    );

    device.send(
        "v-beta-list",
        FromDevice::Artefacts {
            sandbox: "beta".into(),
        },
    );
    match device.receive().expect("error") {
        ToDevice::Error(err) => {
            assert_eq!(err.code, ErrorCode::NotAllowed);
            assert_eq!(err.message, "no such artefact");
        }
        other => panic!("expected not_allowed for beta list, got {other:?}"),
    }

    device.send(
        "v-beta-get",
        FromDevice::ArtefactGet {
            sandbox: "beta".into(),
            artefact: artefact_id("beta", "beta.txt"),
            offset: 0,
        },
    );
    match device.receive().expect("error") {
        ToDevice::Error(err) => {
            assert_eq!(err.code, ErrorCode::NotAllowed);
            assert_eq!(err.message, "no such artefact");
        }
        other => panic!("expected not_allowed for beta get, got {other:?}"),
    }

    // Second person (guest@example.com) sees beta, not lab.
    *b.whois_login.lock().unwrap() = "guest@example.com".to_owned();
    *b.node.lock().unwrap() = "n-guest".to_owned();
    let guest = paired_as(&b, "n-guest", "guest@example.com");
    let (mut guest_device, first) = connect_as(&b, &guest, "guest@example.com");
    assert!(matches!(first, Some(ToDevice::Authenticated { .. })));

    guest_device.send(
        "g-beta-list",
        FromDevice::Artefacts {
            sandbox: "beta".into(),
        },
    );
    let (_, beta_files, _) = receive_list(&mut guest_device, "g-beta-list");
    assert_eq!(beta_files.len(), 1);
    assert_eq!(beta_files[0].name, "beta.txt");

    assert_unavailable(
        fetch(
            &mut guest_device,
            "g-beta-get",
            "beta",
            &beta_files[0].id,
            0,
        ),
        "beta, shown",
    );

    guest_device.send(
        "g-lab-list",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    match guest_device.receive().expect("error") {
        ToDevice::Error(err) => {
            assert_eq!(err.code, ErrorCode::NotAllowed);
            assert_eq!(err.message, "no such artefact");
        }
        other => panic!("expected not_allowed for lab list, got {other:?}"),
    }

    guest_device.send(
        "g-lab-get",
        FromDevice::ArtefactGet {
            sandbox: "lab".into(),
            artefact: artefact_id("lab", "lab.txt"),
            offset: 0,
        },
    );
    match guest_device.receive().expect("error") {
        ToDevice::Error(err) => {
            assert_eq!(err.code, ErrorCode::NotAllowed);
            assert_eq!(err.message, "no such artefact");
        }
        other => panic!("expected not_allowed for lab get, got {other:?}"),
    }
}

/// Each fetch reads the audience rule afresh: on one connection, a fetch is
/// refused `unsupported` while the person is shown an agent of the sandbox,
/// `not_allowed` once they are not, and `unsupported` again once they are.
#[test]
fn each_fetch_checks_the_audience_rule_again_on_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (ep_lab, dir_lab) = sandbox_endpoint(dir.path(), "lab", "main");
    let (ep_beta, _) = sandbox_endpoint(dir.path(), "beta", "main");
    std::fs::create_dir_all(&dir_lab).unwrap();
    std::fs::write(dir_lab.join("lab.txt"), b"from-lab").unwrap();
    let id = artefact_id("lab", "lab.txt");

    let b = bridge_for(dir.path(), vec![ep_lab, ep_beta]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    assert_unavailable(fetch(&mut device, "shown-1", "lab", &id, 0), "shown");

    b.hub.show_to("victor@example.com", ["beta/main"]);
    let (code, message) = fetch(&mut device, "hidden", "lab", &id, 0);
    assert_eq!(code, ErrorCode::NotAllowed);
    assert_eq!(message, "no such artefact");
    device.send(
        "hidden-list",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    match device.receive().expect("error") {
        ToDevice::Error(err) => assert_eq!(err.code, ErrorCode::NotAllowed),
        other => panic!("expected not_allowed for the list, got {other:?}"),
    }

    b.hub.show_to("victor@example.com", ["lab/main"]);
    assert_unavailable(fetch(&mut device, "shown-2", "lab", &id, 0), "shown again");
}

/// Pairing is read again between receiving a fetch and answering it. The
/// device is unpaired in exactly that window, after the session's check at
/// the top of its loop and its `receive`, before the request is handled
/// (the hub's test hook runs there), and while the person is still shown
/// the sandbox: the fetch gets no answer, not even its refusal, and the
/// connection ends as any unpaired device's does.
#[test]
fn a_device_unpaired_while_its_fetch_arrives_gets_no_answer() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    std::fs::write(artefacts_dir.join("ok.txt"), b"hello").unwrap();
    let id = artefact_id("lab", "ok.txt");

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    // Paired: the fetch gets the refusal every authorized one gets.
    assert_unavailable(fetch(&mut device, "g-paired", "lab", &id, 0), "paired");

    // Unpaired once the next fetch is read, before it is handled.
    let unpaired = std::sync::Arc::new(AtomicBool::new(false));
    let (store_path, device_id, done) = (b.store.clone(), phone.id.clone(), unpaired.clone());
    *b.hub.received.lock().unwrap() = Some(Box::new(move |body| {
        if matches!(body, FromDevice::ArtefactGet { .. })
            && !done.load(SeqCst)
            && Store::open(&store_path)
                .unwrap()
                .remove_device(&device_id)
                .unwrap()
        {
            done.store(true, SeqCst);
        }
    }));
    device.send(
        "g-unpaired",
        FromDevice::ArtefactGet {
            sandbox: "lab".into(),
            artefact: id.clone(),
            offset: 0,
        },
    );
    // No refusal, no other answer: the connection ends.
    assert_eq!(device.receive(), None);
    assert!(unpaired.load(SeqCst), "the hook did not unpair the device");

    let store = Store::open(&b.store).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let log = store.log_lines(10).unwrap();
        if log
            .iter()
            .any(|l| l.event == "disconnected" && l.reason.as_deref() == Some(UNPAIRED))
        {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{log:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The person was still shown the sandbox: only pairing stopped it.
    // Checked after the session records its disconnect so the 200ms read-only
    // host check does not race the session thread's final SQLite write.
    assert!(b.hub.sees_agent(PERSON, "lab/main").unwrap());
    // And it cannot come back.
    let (_, first) = connect(&b, &phone);
    assert_eq!(first, None);
}

/// A list request is held to the same rule as a fetch: the device is
/// unpaired after the session's check at the top of its loop and its
/// `receive`, before the request is handled (the hub's test hook runs
/// there), while the person is still shown the sandbox. The list request
/// gets no answer, neither the list nor a refusal, so nothing about the
/// folder reaches it, and the connection ends as any unpaired device's does.
#[test]
fn a_device_unpaired_while_its_list_request_arrives_gets_no_answer() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    std::fs::write(artefacts_dir.join("ok.txt"), b"hello").unwrap();

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);

    // Paired: the list is answered as before.
    device.send(
        "l-paired",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (count, files, _) = receive_list(&mut device, "l-paired");
    assert_eq!(count, 1);
    assert_eq!(
        files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["ok.txt"]
    );

    // Unpaired once the next list request is read, before it is handled.
    let unpaired = std::sync::Arc::new(AtomicBool::new(false));
    let (store_path, device_id, done) = (b.store.clone(), phone.id.clone(), unpaired.clone());
    *b.hub.received.lock().unwrap() = Some(Box::new(move |body| {
        if matches!(body, FromDevice::Artefacts { .. })
            && !done.load(SeqCst)
            && Store::open(&store_path)
                .unwrap()
                .remove_device(&device_id)
                .unwrap()
        {
            done.store(true, SeqCst);
        }
    }));
    device.send(
        "l-unpaired",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    // No list, no refusal: the connection ends.
    assert_eq!(device.receive(), None);
    assert!(unpaired.load(SeqCst), "the hook did not unpair the device");

    let store = Store::open(&b.store).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let log = store.log_lines(10).unwrap();
        if log
            .iter()
            .any(|l| l.event == "disconnected" && l.reason.as_deref() == Some(UNPAIRED))
        {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{log:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The person was still shown the sandbox: only pairing stopped it.
    // Checked after the session records its disconnect so the 200ms read-only
    // host check does not race the session thread's final SQLite write.
    assert!(b.hub.sees_agent(PERSON, "lab/main").unwrap());
    // And it cannot come back.
    let (_, first) = connect(&b, &phone);
    assert_eq!(first, None);
}

#[test]
fn refusal_memory_is_bounded_at_max_refusals_remembered() {
    let seen = Mutex::new(HashSet::new());
    let total = MAX_REFUSALS_REMEMBERED * 3;
    for i in 0..total {
        let file = format!("bad-{i}.bin");
        let line = format!("enclos app: lab: ~/.enclos-app/artefacts/{file} is not a file");
        let first = log_once(&seen, "lab", file.as_bytes(), "is not a file", line.clone());
        assert_eq!(first.as_deref(), Some(line.as_str()));
        let len = seen.lock().unwrap().len();
        assert!(
            len <= MAX_REFUSALS_REMEMBERED,
            "refusal set grew to {len} > {MAX_REFUSALS_REMEMBERED}"
        );
        // Repeating the same key while it is remembered produces no second line.
        let repeat = log_once(&seen, "lab", file.as_bytes(), "is not a file", line);
        assert!(repeat.is_none(), "expected None for already-seen key {i}");
        assert!(seen.lock().unwrap().len() <= MAX_REFUSALS_REMEMBERED);
    }
    // A brand-new key past the cap is still logged.
    let extra = "enclos app: lab: ~/.enclos-app/artefacts/after-cap.bin is not a file".to_owned();
    assert_eq!(
        log_once(
            &seen,
            "lab",
            b"after-cap.bin",
            "is not a file",
            extra.clone()
        ),
        Some(extra)
    );
    assert!(seen.lock().unwrap().len() <= MAX_REFUSALS_REMEMBERED);
}

/// A file that changes between and around fetches, in place within one
/// second at the same size, to another size, to a link, to a FIFO, and
/// away, never changes the answer; and no fetch walks the folder. The
/// folder holds an entry the walk refuses (and so remembers) from the
/// start: the remembered refusals stay empty through every fetch, and the
/// first list fills them, which shows the probe would see a walk.
#[test]
fn a_changing_file_never_changes_the_answer_and_a_fetch_never_reads_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let (ep, artefacts_dir) = sandbox_endpoint(dir.path(), "lab", "main");
    std::fs::create_dir_all(&artefacts_dir).unwrap();
    std::fs::write(artefacts_dir.join(".hidden"), b"dot").unwrap();
    let path = artefacts_dir.join("report.bin");
    let second = 1_700_000_500;
    let v1: Vec<u8> = (0..ATTACHMENT_CHUNK * 2).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &v1).unwrap();
    set_mtime(&path, second);
    let id = artefact_id("lab", "report.bin");

    let b = bridge_for(dir.path(), vec![ep]);
    let phone = paired(&b, "n-pixel");
    let (mut device, _) = connect(&b, &phone);
    assert_eq!(walk_refusals(&b), 0);

    let mut n = 0usize;
    let mut fetch_both = |device: &mut PhoneLink, what: &str| {
        for offset in [0, ATTACHMENT_CHUNK as u64] {
            n += 1;
            assert_unavailable(
                fetch(device, &format!("g-{n}"), "lab", &id, offset),
                &format!("{what}, offset {offset}"),
            );
        }
    };
    fetch_both(&mut device, "first version");

    // The same size, the same whole second: inode, size and st_mtime stay.
    let before = rustix::fs::stat(&path).unwrap();
    let v2: Vec<u8> = v1.iter().map(|b| b ^ 0xA5).collect();
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    std::io::Write::write_all(&mut file, &v2).unwrap();
    drop(file);
    set_mtime(&path, second);
    let after = rustix::fs::stat(&path).unwrap();
    assert_eq!(
        (before.st_ino, before.st_size, before.st_mtime),
        (after.st_ino, after.st_size, after.st_mtime)
    );
    fetch_both(&mut device, "rewritten in place");

    std::fs::write(&path, b"short").unwrap();
    fetch_both(&mut device, "another size");

    std::fs::remove_file(&path).unwrap();
    let outside = dir.path().join("outside.bin");
    std::fs::write(&outside, b"not the sandbox's").unwrap();
    symlink(&outside, &path).unwrap();
    fetch_both(&mut device, "a link");

    std::fs::remove_file(&path).unwrap();
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    fetch_both(&mut device, "a FIFO");

    std::fs::remove_file(&path).unwrap();
    fetch_both(&mut device, "removed");

    // With no sandbox home at all, a shown sandbox's fetch is still the
    // same refusal: it never needed the folder.
    let home = artefacts_dir.parent().unwrap().parent().unwrap().to_owned();
    std::fs::rename(&home, dir.path().join("lab").join("moved")).unwrap();
    fetch_both(&mut device, "no home");
    std::fs::rename(dir.path().join("lab").join("moved"), &home).unwrap();

    assert_eq!(walk_refusals(&b), 0, "a fetch walked the folder");

    // The probe sees a walk: a list writes the refusal of `.hidden`.
    device.send(
        "l-1",
        FromDevice::Artefacts {
            sandbox: "lab".into(),
        },
    );
    let (count, _, _) = receive_list(&mut device, "l-1");
    assert_eq!(count, 0);
    assert_eq!(walk_refusals(&b), 1);
}

const NOT_A_NAME: &str = "is not a name of the folder";

/// Makes `<home>/.enclos-app/artefacts` and returns it.
fn artefacts_folder(home: &Path) -> PathBuf {
    let folder = home.join(".enclos-app").join("artefacts");
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// Makes a file named exactly `bytes` in `folder`. False when the
/// filesystem refuses a name that is not UTF-8 with EILSEQ (as APFS and
/// some others do), so a test checks what such a filesystem allows.
fn create_named(folder: &Path, bytes: &[u8]) -> bool {
    let name: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(bytes);
    match std::fs::write(folder.join(name), b"x") {
        Ok(()) => true,
        Err(err)
            if std::str::from_utf8(bytes).is_err()
                && err.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) =>
        {
            eprintln!("Non-UTF-8 filename fixture {bytes:?} rejected by the filesystem: {err}");
            false
        }
        Err(err) => panic!("could not create filename fixture {bytes:?}: {err}"),
    }
}

/// The name as a refusal line of `sandbox` for `reason` shows it.
fn shown_in<'a>(line: &'a str, sandbox: &str, reason: &str) -> &'a str {
    line.strip_prefix(&format!("enclos app: {sandbox}: ~/.enclos-app/artefacts/"))
        .and_then(|rest| rest.strip_suffix(&format!(" {reason}")))
        .unwrap_or_else(|| panic!("not a {reason:?} line of {sandbox}: {line:?}"))
}

/// Reads a name's bytes back from how a log line shows it: `⟨U+XXXX⟩` is
/// that character, `⟨tab⟩` a tab, `⟨0xHH⟩` that byte, anything else itself.
/// Panics on any other `⟨`, so a test also pins that every `⟨` shown opens
/// a mark.
fn read_back(shown: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = shown;
    while let Some(c) = rest.chars().next() {
        if c != '⟨' {
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let end = rest
            .find('⟩')
            .unwrap_or_else(|| panic!("unclosed mark in {shown:?}"));
        let mark = &rest['⟨'.len_utf8()..end];
        if mark == "tab" {
            out.push(b'\t');
        } else if let Some(hex) = mark.strip_prefix("U+") {
            let c = char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap();
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        } else if let Some(hex) = mark.strip_prefix("0x") {
            assert_eq!(hex.len(), 2, "byte mark {mark:?} in {shown:?}");
            out.push(u8::from_str_radix(hex, 16).unwrap());
        } else {
            panic!("unknown mark {mark:?} in {shown:?}");
        }
        rest = &rest[end + '⟩'.len_utf8()..];
    }
    out
}

#[test]
fn a_name_shown_in_a_log_line_reads_back_to_its_bytes_and_stays_on_one_line() {
    let names: [&[u8]; 14] = [
        b"plain.txt",
        b"invalid-\xff",
        b"invalid-\xfe",
        "invalid-\u{FFFD}".as_bytes(),
        "invalid-⟨0xFF⟩".as_bytes(),
        b"a\nb",
        "a⟨U+000A⟩b".as_bytes(),
        b"t\tb",
        "t⟨tab⟩b".as_bytes(),
        "\u{202E}x".as_bytes(),
        "⟨U+202E⟩x".as_bytes(),
        // A joiner beside a literal `⟨` reads as it did before marking.
        "\u{1F469}\u{200D}⟨".as_bytes(),
        b"\xc3\n\xe2\x80",
        b"\xff\xfe\r",
    ];
    let mut shown_all = HashSet::new();
    for name in names {
        let shown = log_name(name);
        assert!(!shown.contains(['\n', '\r', '\t']), "{shown:?}");
        assert_eq!(read_back(&shown), name, "{shown:?}");
        assert!(shown_all.insert(shown.clone()), "{shown:?} shown twice");
    }
    assert_eq!(log_name(b"invalid-\xff"), "invalid-⟨0xFF⟩");
    assert_eq!(
        log_name("invalid-⟨0xFF⟩".as_bytes()),
        "invalid-⟨U+27E8⟩0xFF⟩"
    );
    // Text with no mark is shown as `visible::revealed` shows it.
    assert_eq!(
        log_name("\u{1F469}\u{200D}\u{1F4BB}".as_bytes()),
        "\u{1F469}\u{200D}\u{1F4BB}"
    );
    assert_eq!(log_name("ma\u{200D}in".as_bytes()), "ma⟨U+200D⟩in");
}

/// The bridge walks a folder holding one name that is not UTF-8, then the
/// same folder with a second such name the lossy reading of UTF-8 cannot
/// tell from the first: the second is a refusal of its own.
#[test]
fn a_second_name_that_is_not_utf8_is_refused_on_its_own_line() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("lab").join("home");
    let folder = artefacts_folder(&home);
    std::fs::write(folder.join("ordinary.txt"), b"ok").unwrap();
    let seen = Mutex::new(HashSet::new());
    let listed_only_ordinary = |listed: &[Artefact]| {
        assert_eq!(listed.len(), 1, "listed: {listed:?}");
        assert_eq!(listed[0].name, "ordinary.txt");
        assert_eq!(listed[0].id, artefact_id("lab", "ordinary.txt"));
    };

    let ff = create_named(&folder, b"invalid-\xff");
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    listed_only_ordinary(&listed);
    assert_eq!(log.len(), usize::from(ff), "log: {log:?}");
    if ff {
        assert_eq!(
            log[0],
            "enclos app: lab: ~/.enclos-app/artefacts/invalid-⟨0xFF⟩ is not a name of the folder"
        );
    }

    let fe = create_named(&folder, b"invalid-\xfe");
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    listed_only_ordinary(&listed);
    assert_eq!(log.len(), usize::from(fe), "log: {log:?}");
    if fe {
        assert_eq!(
            log[0],
            "enclos app: lab: ~/.enclos-app/artefacts/invalid-⟨0xFE⟩ is not a name of the folder"
        );
        assert_eq!(
            read_back(shown_in(&log[0], "lab", NOT_A_NAME)),
            b"invalid-\xfe"
        );
    }

    // The same names again: each is still remembered, nothing new.
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    listed_only_ordinary(&listed);
    assert!(log.is_empty(), "logged again: {log:?}");

    // The same names under another sandbox are that sandbox's refusals.
    let (_, other) = walk_sandbox("other", &home, &seen);
    assert_eq!(other.len(), usize::from(ff) + usize::from(fe), "{other:?}");
    let other_names: HashSet<Vec<u8>> = other
        .iter()
        .map(|l| read_back(shown_in(l, "other", NOT_A_NAME)))
        .collect();
    let expected: HashSet<Vec<u8>> = [(ff, &b"invalid-\xff"[..]), (fe, &b"invalid-\xfe"[..])]
        .into_iter()
        .filter(|(made, _)| *made)
        .map(|(_, name)| name.to_vec())
        .collect();
    assert_eq!(other_names, expected);
    let (_, other_again) = walk_sandbox("other", &home, &seen);
    assert!(other_again.is_empty(), "logged again: {other_again:?}");
}

/// Names a folder holds at once, which the old lossy or escaped reading
/// showed alike, are each refused once, on lines that name each exactly.
#[test]
fn names_that_once_read_alike_are_refused_once_each_in_one_walk() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("lab").join("home");
    let folder = artefacts_folder(&home);
    std::fs::write(folder.join("good.txt"), b"ok").unwrap();
    let names: [&[u8]; 13] = [
        // Not UTF-8, all read as one U+FFFD by a lossy reading.
        b"same-\xff",
        b"same-\xfe",
        b"same-\xc3",
        b"same-\xe2\x80",
        b"same-\xff\xfe",
        b"same-\xfe\xff",
        // Valid names refused for their leading dot that read as one of
        // the above, lossily or as the log shows bytes.
        ".same-\u{FFFD}".as_bytes(),
        b".same-\xff",
        ".same-⟨0xFF⟩".as_bytes(),
        // Valid names refused for a hidden character, which read alike
        // once a control character is written out.
        "\u{202E}a\nb".as_bytes(),
        "\u{202E}a⟨U+000A⟩b".as_bytes(),
        "\u{202E}t\tb".as_bytes(),
        "\u{202E}t⟨tab⟩b".as_bytes(),
    ];
    let made: HashSet<Vec<u8>> = names
        .iter()
        .filter(|name| create_named(&folder, name))
        .map(|name| name.to_vec())
        .collect();
    // Every valid name is made on any filesystem this runs on.
    assert!(made.len() >= 6, "made: {made:?}");

    let seen = Mutex::new(HashSet::new());
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert_eq!(
        listed.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        ["good.txt"]
    );
    assert_eq!(log.len(), made.len(), "log: {log:?}");
    assert!(
        log.iter().all(|l| !l.contains(['\n', '\r', '\t'])),
        "{log:?}"
    );
    let distinct: HashSet<&String> = log.iter().collect();
    assert_eq!(distinct.len(), log.len(), "two lines alike: {log:?}");
    let named: HashSet<Vec<u8>> = log
        .iter()
        .map(|l| read_back(shown_in(l, "lab", NOT_A_NAME)))
        .collect();
    assert_eq!(named, made);

    let (listed, again) = walk_sandbox("lab", &home, &seen);
    assert_eq!(listed.len(), 1);
    assert!(again.is_empty(), "logged again: {again:?}");
}

/// One name refused for a different reason is a new refusal; the reason it
/// was first refused for is still remembered.
#[test]
fn the_same_name_refused_for_another_reason_is_a_new_line() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("lab").join("home");
    let folder = artefacts_folder(&home);
    let path = folder.join("thing.bin");
    let target = dir.path().join("target.txt");
    std::fs::write(&target, b"t").unwrap();
    let seen = Mutex::new(HashSet::new());
    let line =
        |reason: &str| format!("enclos app: lab: ~/.enclos-app/artefacts/thing.bin {reason}");

    symlink(&target, &path).unwrap();
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert!(listed.is_empty());
    assert_eq!(log, [line("is not a file")]);

    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"linked").unwrap();
    let other_link = dir.path().join("other-link.bin");
    std::fs::hard_link(&path, &other_link).unwrap();
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert!(listed.is_empty());
    assert_eq!(log, [line("has other links to it")]);

    std::fs::remove_file(&other_link).unwrap();
    std::fs::File::create(&path)
        .unwrap()
        .set_len(MAX_ARTEFACT_BYTES + 1)
        .unwrap();
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert!(listed.is_empty());
    assert_eq!(log, [line("is larger than 25 MiB")]);

    std::fs::remove_file(&path).unwrap();
    symlink(&target, &path).unwrap();
    let (_, log) = walk_sandbox("lab", &home, &seen);
    assert!(log.is_empty(), "logged again: {log:?}");

    // The same name, now eligible, is listed.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"fine").unwrap();
    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "thing.bin");
    assert_eq!(listed[0].size, 4);
    assert!(log.is_empty(), "log: {log:?}");
}

/// At `MAX_REFUSALS_REMEMBERED` remembered refusals, a walk's first new
/// refusal restarts the memory: the walk's refusals are written and then
/// remembered, and what was remembered before is written again when seen.
#[test]
fn a_walk_past_the_refusal_bound_restarts_the_memory() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("lab").join("home");
    let folder = artefacts_folder(&home);
    std::fs::write(folder.join("good.txt"), b"ok").unwrap();
    std::fs::write(folder.join(".hidden"), b"dot").unwrap();
    let not_utf8 = create_named(&folder, b"bad-\xff");

    let seen = Mutex::new(HashSet::new());
    let filler = |i: usize| format!("filler-{i}");
    for i in 0..MAX_REFUSALS_REMEMBERED {
        let name = filler(i);
        assert!(log_once(&seen, "lab", name.as_bytes(), NOT_A_NAME, name.clone()).is_some());
    }
    assert_eq!(seen.lock().unwrap().len(), MAX_REFUSALS_REMEMBERED);

    let (listed, log) = walk_sandbox("lab", &home, &seen);
    assert_eq!(listed.len(), 1);
    assert_eq!(log.len(), 1 + usize::from(not_utf8), "log: {log:?}");
    assert_eq!(seen.lock().unwrap().len(), log.len());

    let (_, again) = walk_sandbox("lab", &home, &seen);
    assert!(again.is_empty(), "logged again: {again:?}");
    let first = filler(0);
    assert!(log_once(&seen, "lab", first.as_bytes(), NOT_A_NAME, first.clone()).is_some());
    assert!(seen.lock().unwrap().len() <= MAX_REFUSALS_REMEMBERED);
}
