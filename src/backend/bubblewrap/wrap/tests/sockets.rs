//! The host's listening sockets the root's and the home's masks would show,
//! masked at each launch: which are, from a `/proc/net/unix` table, and
//! where their masks go among bubblewrap's arguments.

use super::super::masks::{mounted, under_own};
use super::*;
use crate::backend::bubblewrap::sockets::paths_in;

const HEADER: &str = "Num       RefCount Protocol Flags    Type St Inode Path\n";

/// A `/proc/net/unix` table with a listening stream socket at each path.
fn table(paths: &[PathBuf]) -> String {
    let lines: Vec<(&str, &str, &Path)> = paths
        .iter()
        .map(|path| ("00010000", "0001", path.as_path()))
        .collect();
    typed_table(&lines)
}

/// A `/proc/net/unix` table with a socket of each flags and type at each
/// path.
fn typed_table(lines: &[(&str, &str, &Path)]) -> String {
    let mut table = HEADER.to_owned();
    for (inode, (flags, kind, path)) in lines.iter().enumerate() {
        table.push_str(&format!(
            "0000000000000000: 00000002 00000000 {flags} {kind} 01 {inode:>8} {}\n",
            path.display()
        ));
    }
    table
}

/// A path beside the user's home, outside it and outside every place the
/// sandbox has its own of, as `/srv` or `/var/lib` are on a host.
fn beside(home: &Home, rest: &str) -> PathBuf {
    real_path(home.dir.path()).join(rest)
}

fn beside_folder(home: &Home, rest: &str) -> PathBuf {
    let path = beside(home, rest);
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// A file standing for a socket: what a mask covers is anything but a
/// folder, and no service is started here.
fn beside_file(home: &Home, rest: &str) -> PathBuf {
    let path = beside(home, rest);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "x").unwrap();
    path
}

fn masks_of(args: &[String], path: &Path) -> usize {
    let path = text(path);
    let words: [&str; 3] = ["--ro-bind", "/dev/null", &path];
    args.windows(3).filter(|w| *w == words).count()
}

/// Only a socket under the home that the sandbox would see is masked: not
/// one in the sandbox's home or a workspace, which are its own, nor one
/// under a deny entry or enclos's folder, hidden already, nor one in the
/// sandbox's own `/tmp`, nor one gone since the table was read.
#[test]
fn a_socket_under_the_home_that_the_sandbox_would_see_is_masked() {
    let home = Home::new();
    let elsewhere = tempfile::tempdir_in("/tmp").unwrap();
    let other_install = home.file("enclos-wal/run/w1/visible/proxy.sock");
    let in_sandbox_home = home.file(".enclos/sandboxes/lab/home/.hermes/gateway.sock");
    let in_workspace = home.file("proj/dev.sock");
    let denied = home.file(".ssh/agent.sock");
    let own_proxy = home.file(".enclos/run/lab/visible/proxy.sock");
    let outside = elsewhere.path().join("x.sock");
    std::fs::write(&outside, "").unwrap();
    let gone = home.at("left/gone.sock");
    let listed = [
        other_install.clone(),
        in_sandbox_home,
        in_workspace,
        denied,
        own_proxy,
        outside,
        gone,
    ];
    let c = compiled(
        &home,
        Lists {
            denied: vec![home.at(".ssh")],
            workspaces: vec![home.folder("proj")],
            ..Lists::default()
        },
    );
    let host = read_host(&c, &home.sandbox_home(), None, &paths_in(&table(&listed))).unwrap();
    assert_eq!(host.sockets, [other_install]);
}

/// A place the sandbox has its own of covers where it really is on the
/// host as well, as `/tmp` is `/private/tmp` on macOS: a path is under it by
/// either name, and one beside it is not. A place that is not there is
/// taken as written. The host's own `/tmp`, named as it really is, holds no
/// socket the sandbox would see.
#[test]
fn a_place_the_sandbox_has_its_own_of_covers_where_it_really_is() {
    let home = Home::outside_tmp();
    let real = beside_folder(&home, "private/tmp");
    let own = beside(&home, "tmp");
    symlink(&real, &own).unwrap();
    let own = text(&own);
    let gone = text(&beside(&home, "gone"));
    assert!(under_own(&beside(&home, "tmp/x.sock"), [own.as_str()]));
    assert!(under_own(&real.join("x.sock"), [own.as_str()]));
    assert!(!under_own(
        &beside(&home, "private/srv/x.sock"),
        [own.as_str()]
    ));
    assert!(under_own(&beside(&home, "gone/x.sock"), [gone.as_str()]));
    assert!(!under_own(&real.join("x.sock"), [gone.as_str()]));

    let host_tmp = tempfile::tempdir_in("/tmp").unwrap();
    let socket = real_path(host_tmp.path()).join("x.sock");
    std::fs::write(&socket, "x").unwrap();
    let c = compiled(&home, Lists::default());
    let host = read_host(&c, &home.sandbox_home(), None, &[socket]).unwrap();
    assert!(host.sockets.is_empty(), "{host:?}");
}

/// Each is masked as a file is, by bubblewrap's `/dev/null`, after the
/// home's mask binds back the folder that holds it, and before the
/// compiled mounts.
#[test]
fn a_socket_is_masked_after_the_homes_mask_and_before_the_mounts() {
    let home = Home::new();
    let socket = home.file("enclos-wal/run/w1/visible/proxy.sock");
    let c = compiled(&home, Lists::default());
    let host = read_host(
        &c,
        &home.sandbox_home(),
        None,
        std::slice::from_ref(&socket),
    )
    .unwrap();
    let args = strings(&arguments(&c, &host, &[]));
    let mask = position(&args, &["--ro-bind", "/dev/null", &text(&socket)]);
    let homes = position(&args, &["--tmpfs", &text(&home.user())]);
    let wal = home.at("enclos-wal");
    let bound_back = position(&args, &["--ro-bind-try", &text(&wal), &text(&wal)]);
    let mounts = position(
        &args,
        &[
            "--bind",
            &text(&home.sandbox_home()),
            &text(&home.sandbox_home()),
        ],
    );
    assert!(
        homes < bound_back && bound_back < mask && mask < mounts,
        "{args:?}"
    );
}

/// Outside the home and the sandbox's own places, the root's view binds a
/// socket's folder back, so the sandbox would reach it: with no socket
/// listed, as before, nothing masks it. Listed, it is masked where it
/// really is, after the root's view binds its folder back and after the
/// masks outside the home, and before the compiled mounts. A file beside it
/// that no socket is bound to is left as it is.
#[test]
fn a_socket_outside_the_home_is_masked_after_the_root_and_before_the_mounts() {
    let home = Home::outside_tmp();
    let socket = beside_file(&home, "srv/svc/api.sock");
    let next_to_it = beside_file(&home, "srv/svc/notes.txt");
    let lxd = beside_folder(&home, "lxd");
    let c = compiled(
        &home,
        Lists {
            elsewhere: vec![lxd.clone()],
            ..Lists::default()
        },
    );

    let unlisted = read_host(&c, &home.sandbox_home(), None, &[]).unwrap();
    assert!(unlisted.sockets.is_empty(), "{unlisted:?}");
    assert_eq!(
        masks_of(&strings(&arguments(&c, &unlisted, &[])), &socket),
        0
    );

    let listed = paths_in(&table(std::slice::from_ref(&socket)));
    let host = read_host(&c, &home.sandbox_home(), None, &listed).unwrap();
    assert_eq!(host.sockets, std::slice::from_ref(&socket));
    let args = strings(&arguments(&c, &host, &[]));
    let root = position(&args, &["--tmpfs", "/"]);
    let srv = text(&beside(&home, "srv"));
    let bound_back = position(&args, &["--ro-bind-try", &srv, &srv]);
    let denied = position(&args, &["--tmpfs", &text(&lxd)]);
    let mask = position(&args, &["--ro-bind", "/dev/null", &text(&socket)]);
    let sandbox_home = text(&home.sandbox_home());
    let mounts = position(&args, &["--bind", &sandbox_home, &sandbox_home]);
    assert!(
        root < bound_back && bound_back < mask && denied < mask && mask < mounts,
        "{args:?}"
    );
    assert_eq!(masks_of(&args, &socket), 1);
    assert!(!args.contains(&text(&next_to_it)), "{args:?}");
}

/// Outside the home, no socket is masked that the sandbox has its own of,
/// that a mask hides already, or that the compiled mounts hide or show on
/// purpose: one in the sandbox's own `/tmp`; one in a workspace; one under
/// a deny entry, at one, or where a denied link leads; the agent's socket,
/// masked already; and in enclos's folder, a protected root with a tmpfs of
/// its own, the sandbox's proxy folder bound back, its way in and another
/// sandbox's proxy socket.
#[test]
fn outside_the_home_a_socket_the_sandbox_has_hides_or_is_given_is_left_alone() {
    let home = Home::outside_tmp();
    let own_tmp = tempfile::tempdir_in("/tmp").unwrap();
    let in_tmp = own_tmp.path().join("x.sock");
    std::fs::write(&in_tmp, "x").unwrap();
    let workspace = beside_folder(&home, "work");
    let in_workspace = beside_file(&home, "work/dev.sock");
    let in_denied = beside_file(&home, "lxd/unix.socket");
    let denied_file = beside_file(&home, "token.sock");
    let in_linked_denied = beside_file(&home, "data/incus/unix.socket");
    symlink(beside(&home, "data/incus"), beside(&home, "incus")).unwrap();
    let through_link = beside(&home, "incus/unix.socket");
    let enclos = beside_folder(&home, "enclos");
    let visible = beside_folder(&home, "enclos/run/lab/visible");
    let own_proxy = beside_file(&home, "enclos/run/lab/visible/proxy.sock");
    let inward = beside_file(&home, "enclos/run/lab/inward.sock");
    let other_proxy = beside_file(&home, "enclos/run/other/visible/proxy.sock");
    let agent = beside_file(&home, "agent/ssh.sock");
    let kept = beside_file(&home, "srv/kept.sock");
    let mut c = compiled(
        &home,
        Lists {
            elsewhere: vec![
                beside(&home, "lxd"),
                denied_file.clone(),
                beside(&home, "incus"),
            ],
            workspaces: vec![workspace],
            sealed: vec![enclos.clone()],
            ..Lists::default()
        },
    );
    let mounts = &mut c.bubblewrap.mounts;
    mounts.insert(0, text(&enclos));
    mounts.insert(0, "--tmpfs".to_owned());
    mounts.extend(["--ro-bind".to_owned(), text(&visible), text(&visible)]);
    let listed = [
        in_tmp,
        in_workspace,
        in_denied,
        denied_file,
        through_link,
        in_linked_denied,
        own_proxy,
        inward,
        other_proxy,
        agent.clone(),
        kept.clone(),
    ];
    let host = read_host(
        &c,
        &home.sandbox_home(),
        Some(&agent),
        &paths_in(&table(&listed)),
    )
    .unwrap();
    assert_eq!(host.sockets, [kept]);
    assert!(host.elsewhere.contains(&(agent, Kind::Other)), "{host:?}");
}

/// A socket listed by a name through a link, with `.` or `//`, or more than
/// once, is masked once, where it really is: outside the home, or in it for
/// one a link outside leads into.
#[test]
fn a_socket_reached_by_more_than_one_name_is_masked_once_where_it_really_is() {
    let home = Home::outside_tmp();
    let real = beside_file(&home, "var/lib/svc/api.sock");
    symlink(beside(&home, "var/lib/svc"), beside(&home, "svc")).unwrap();
    symlink(beside(&home, "var/lib/svc"), home.at("svc-link")).unwrap();
    let in_home = home.file("here/x.sock");
    symlink(home.at("here"), beside(&home, "to-home")).unwrap();
    let aliases = [
        beside(&home, "svc/api.sock"),
        home.at("svc-link/api.sock"),
        beside(&home, "to-home/x.sock"),
    ];
    let mut listed = vec![
        real.clone(),
        beside(&home, "var/lib/./svc/api.sock"),
        beside(&home, "var/lib/svc//api.sock"),
        in_home.clone(),
    ];
    listed.extend(aliases.iter().cloned());
    let c = compiled(&home, Lists::default());
    let host = read_host(&c, &home.sandbox_home(), None, &paths_in(&table(&listed))).unwrap();
    let mut expected = vec![real.clone(), in_home.clone()];
    expected.sort();
    assert_eq!(host.sockets, expected);
    let args = strings(&arguments(&c, &host, &[]));
    assert_eq!(masks_of(&args, &real), 1, "{args:?}");
    assert_eq!(masks_of(&args, &in_home), 1, "{args:?}");
    for alias in &aliases {
        assert_eq!(masks_of(&args, alias), 0, "{alias:?}: {args:?}");
    }
}

/// A stream or seqpacket socket that listens and a datagram socket that is
/// bound each take a client, and are masked; a stream socket that does not
/// listen, and an abstract name, which the sandbox's own network namespace
/// closes, are not.
#[test]
fn each_kind_of_socket_a_client_could_reach_outside_the_home_is_masked() {
    let home = Home::outside_tmp();
    let stream = beside_file(&home, "srv/stream.sock");
    let seqpacket = beside_file(&home, "srv/seqpacket.sock");
    let datagram = beside_file(&home, "srv/datagram.sock");
    let client = beside_file(&home, "srv/client.sock");
    let listed = typed_table(&[
        ("00010000", "0001", &stream),
        ("00010000", "0005", &seqpacket),
        ("00000000", "0002", &datagram),
        ("00000000", "0001", &client),
        ("00010000", "0001", Path::new("@srv/abstract")),
    ]);
    let c = compiled(&home, Lists::default());
    let host = read_host(&c, &home.sandbox_home(), None, &paths_in(&listed)).unwrap();
    let mut expected = vec![stream, seqpacket, datagram];
    expected.sort();
    assert_eq!(host.sockets, expected);
}

/// One gone since the table was read, with or without its folder, or made a
/// folder since, gets no mask, which bubblewrap would make as a file, and
/// does not stop the session.
#[test]
fn a_socket_gone_since_the_table_was_read_gets_no_mask_and_stops_nothing() {
    let home = Home::outside_tmp();
    beside_folder(&home, "srv");
    let listed = [
        beside(&home, "srv/gone.sock"),
        beside(&home, "left/gone.sock"),
        beside_folder(&home, "srv/now-a-folder.sock"),
        home.at("left/gone.sock"),
    ];
    let c = compiled(&home, Lists::default());
    let host = read_host(&c, &home.sandbox_home(), None, &paths_in(&table(&listed))).unwrap();
    assert!(host.sockets.is_empty(), "{host:?}");
    let args = strings(&arguments(&c, &host, &[]));
    for path in &listed {
        assert!(!args.contains(&text(path)), "{path:?}: {args:?}");
    }
}

/// Outside the home, one in a folder this user cannot search gets no mask
/// and does not stop the session: the sandbox, with this user's rights,
/// cannot reach it either, and bubblewrap could not mount on it.
#[test]
fn a_socket_outside_the_home_this_user_cannot_look_up_gets_no_mask() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::outside_tmp();
    let private = beside_folder(&home, "spool/private");
    let socket = beside_file(&home, "spool/private/smtp.sock");
    let kept = beside_file(&home, "srv/kept.sock");
    let c = compiled(&home, Lists::default());
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).unwrap();
    let got = read_host(
        &c,
        &home.sandbox_home(),
        None,
        &[socket.clone(), kept.clone()],
    );
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
    let host = got.unwrap();
    // Root looks it up all the same, and it is masked.
    if rustix::process::geteuid().is_root() {
        assert!(host.sockets.contains(&socket), "{host:?}");
        return;
    }
    assert_eq!(host.sockets, [kept]);
}

/// In the home, as before, one this user cannot look up refuses the
/// session.
#[test]
fn a_socket_in_the_home_this_user_cannot_look_up_still_refuses_the_session() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new();
    let private = home.folder("private");
    let socket = home.file("private/x.sock");
    let c = compiled(&home, Lists::default());
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).unwrap();
    let got = read_host(&c, &home.sandbox_home(), None, &[socket]);
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
    if rustix::process::geteuid().is_root() {
        return;
    }
    let why = got.unwrap_err().to_string();
    assert!(why.contains("cannot look at"), "{why}");
}

/// Thousands of sockets, each listed again and through a link, are each
/// masked once, in order.
#[test]
fn many_sockets_and_their_aliases_are_each_masked_once_in_order() {
    let home = Home::outside_tmp();
    beside_folder(&home, "pool");
    symlink(beside(&home, "pool"), beside(&home, "alias")).unwrap();
    let mut listed = Vec::new();
    let mut expected = Vec::new();
    for n in 0..2048 {
        let socket = beside_file(&home, &format!("pool/{}/s{n}.sock", n % 16));
        listed.push(beside(&home, &format!("alias/{}/s{n}.sock", n % 16)));
        listed.push(socket.clone());
        expected.push(socket);
    }
    listed.extend(expected.iter().rev().cloned());
    expected.sort();
    let c = compiled(&home, Lists::default());
    let host = read_host(&c, &home.sandbox_home(), None, &paths_in(&table(&listed))).unwrap();
    assert_eq!(host.sockets, expected);
    let args = strings(&arguments(&c, &host, &[]));
    let masks = args.iter().filter(|a| *a == "/dev/null").count();
    assert_eq!(masks, expected.len());
}

/// What the compiled mounts hide or show on purpose: each place a tmpfs,
/// `/dev` or `/proc` is mounted on, and each bound on itself, as written
/// and where it really is; not a bind's source elsewhere, nor what
/// `--symlink`, `--perms` or `--size` name, nor a bind cut short.
#[test]
fn the_compiled_mounts_name_what_they_hide_or_show_on_purpose() {
    let home = Home::outside_tmp();
    let routed = beside_folder(&home, "real/visible");
    symlink(beside(&home, "real"), beside(&home, "via")).unwrap();
    let via = text(&beside(&home, "via/visible"));
    let mut c = compiled(&home, Lists::default());
    c.bubblewrap.mounts = [
        "--perms",
        "0700",
        "--tmpfs",
        "/a",
        "--symlink",
        "/x",
        "/b",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        &via,
        &via,
        "--ro-bind",
        "/c",
        "/d",
        "--size",
        "10",
        "--tmpfs",
        "/e",
        "--bind-try",
        "/f",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let expected: Vec<PathBuf> = [
        PathBuf::from("/a"),
        PathBuf::from("/dev"),
        PathBuf::from("/proc"),
        routed,
        PathBuf::from(&via),
        PathBuf::from("/d"),
        PathBuf::from("/e"),
    ]
    .into();
    assert_eq!(mounted(&c), expected);
}
