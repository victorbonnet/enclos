//! A workspace the user reaches through a link made outside every grant,
//! leading to a place the sandbox has its own of, `/run` or `/proc`
//! (design §5): bubblewrap follows the link as it binds the workspace,
//! after the sandbox's own `/run` and `/proc`.

use std::os::unix::fs::{FileTypeExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use super::{Lab, home, on_a_runner, text};

/// What a link in the runner's home holds to reach `target` without a
/// leading `/`: `../../run` from `/home/runner`.
fn relative(target: &str) -> PathBuf {
    let up = home().canonicalize().unwrap().components().count() - 1;
    PathBuf::from("../".repeat(up)).join(target.trim_start_matches('/'))
}

/// Makes `link` point at `to`, in place of what it pointed at.
fn point(link: &Path, to: &Path) {
    let _ = std::fs::remove_file(link);
    symlink(to, link).unwrap();
}

/// `script` under bubblewrap alone, with a `/run` and a `/proc` of its own
/// and `workspace`, if any, bound after them as `wrap` binds one.
fn bubblewrap_alone(workspace: Option<&Path>, script: &str) -> Output {
    let mut bwrap = Command::new("/usr/bin/bwrap");
    bwrap.args([
        "--ro-bind",
        "/",
        "/",
        "--unshare-pid",
        "--proc",
        "/proc",
        "--tmpfs",
        "/run",
    ]);
    if let Some(workspace) = workspace {
        bwrap.arg("--bind-try").arg(workspace).arg(workspace);
    }
    bwrap.args(["/bin/sh", "-c", script]).output().unwrap()
}

impl Lab {
    /// Sets `lab`'s workspaces to `workspaces` in its `policy.toml`, then
    /// stores the file as `policy allow` does, and says what that said.
    fn grant(&self, workspaces: &[&Path]) -> Output {
        self.grant_denying(workspaces, &[])
    }

    /// As `grant`, with `denied` added to the deny list.
    fn grant_denying(&self, workspaces: &[&Path], denied: &[&Path]) -> Output {
        let file = self.root.path().join("sandboxes/lab/policy.toml");
        let listed = |paths: &[&Path]| {
            paths
                .iter()
                .map(|w| format!("\"{}\"", w.display()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let edited: String = std::fs::read_to_string(&file)
            .unwrap()
            .lines()
            .map(|line| {
                if line.starts_with("write_add = ") {
                    format!("write_add = [{}]\n", listed(workspaces))
                } else if line.starts_with("read_deny_add = ") {
                    format!("read_deny_add = [{}]\n", listed(denied))
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        std::fs::write(&file, edited).unwrap();
        self.command(&["policy", "allow", "lab", "example.com", "--yes"])
            .output()
            .unwrap()
    }
}

/// Refused when the policy is stored, relative link or absolute, and at
/// each launch when the link changed since; a link to a folder of the
/// user's is a workspace like any other, and the sandbox's `/run` and
/// `/proc` stay its own there. The control: bubblewrap alone, given such a
/// bind after its own `/run` or `/proc`, shows the host's.
#[test]
fn on_a_runner_a_workspace_that_leads_to_the_sandboxs_own_run_or_proc_is_refused() {
    if !on_a_runner() {
        return;
    }
    let lab = Lab::new();
    let runtime = std::env::var("XDG_RUNTIME_DIR").expect("the job sets XDG_RUNTIME_DIR");
    let bus = Path::new(&runtime).join("bus");
    let init = std::fs::read_to_string("/proc/1/comm").unwrap();
    let init = init.trim();
    // The host's own: its user's bus, and its PID 1.
    let found = std::fs::metadata(&bus).unwrap().file_type();
    assert!(found.is_socket(), "{}: {found:?}", bus.display());
    let look = format!("test -S '{}' && echo BUS; cat /proc/1/comm", bus.display());
    let alias = home().join("enclos-ci-alias");
    let work = home().join("enclos-ci-alias-work");
    std::fs::create_dir_all(&work).unwrap();

    let own = text(&bubblewrap_alone(None, &look).stdout);
    assert!(!own.contains("BUS") && !own.ends_with(init), "{own}");
    point(&alias, &relative("/run"));
    let out = bubblewrap_alone(Some(&alias), &look);
    assert!(text(&out.stdout).contains("BUS"), "{out:?}");
    point(&alias, &relative("/proc"));
    let out = bubblewrap_alone(Some(&alias), &look);
    assert!(text(&out.stdout).ends_with(init), "{init}: {out:?}");

    for (to, place) in [
        (relative("/run"), "/run"),
        (relative("/proc"), "/proc"),
        (PathBuf::from("/run"), "/run"),
    ] {
        point(&alias, &to);
        let out = lab.grant(&[&alias]);
        assert_eq!(out.status.code(), Some(2), "{to:?}: {out:?}");
        let said = format!("would bring back the host's {place},");
        assert!(text(&out.stderr).contains(&said), "{to:?}: {out:?}");
    }

    point(&alias, Path::new("enclos-ci-alias-work"));
    let out = lab.grant(&[&alias]);
    assert!(out.status.success(), "{out:?}");
    let written = alias.join("written");
    let out = lab.connect(&format!(
        "echo through > '{}' && echo WROTE; {look}",
        written.display()
    ));
    let said = text(&out.stdout);
    assert!(said.contains("WROTE"), "{out:?}");
    assert!(!said.contains("BUS") && !said.ends_with(init), "{out:?}");
    let through = std::fs::read_to_string(work.join("written")).unwrap();
    assert_eq!(through, "through\n");

    for (to, place) in [(relative("/run"), "/run"), (relative("/proc"), "/proc")] {
        point(&alias, &to);
        let out = lab.connect(&format!("echo RAN; {look}"));
        assert!(!out.status.success(), "{to:?}: {out:?}");
        assert!(!text(&out.stdout).contains("RAN"), "{to:?}: {out:?}");
        let said = format!("would bring back the host's {place},");
        assert!(text(&out.stderr).contains(&said), "{to:?}: {out:?}");
    }
    let _ = std::fs::remove_file(&alias);
    let _ = std::fs::remove_dir_all(&work);
}

/// A workspace named by an absolute link to a folder of the user's starts
/// a session that writes through the link: `wrap` binds it where it leads.
/// The control: bubblewrap alone, given the bind at the link's name, does
/// not start, as it resolves an absolute link in a bind's destination from
/// its own setup root.
#[test]
fn on_a_runner_a_workspace_named_by_an_absolute_link_starts_a_session() {
    if !on_a_runner() {
        return;
    }
    let lab = Lab::new();
    let alias = home().join("enclos-ci-absolute");
    let work = home().join("enclos-ci-absolute-work");
    std::fs::create_dir_all(&work).unwrap();
    let work = work.canonicalize().unwrap();
    point(&alias, &work);

    let out = bubblewrap_alone(Some(&alias), "echo RAN");
    assert!(!out.status.success(), "{out:?}");
    assert!(!text(&out.stdout).contains("RAN"), "{out:?}");

    let out = lab.grant(&[&alias]);
    assert!(out.status.success(), "{out:?}");
    let written = alias.join("written");
    let out = lab.connect(&format!(
        "echo through > '{}' && echo WROTE",
        written.display()
    ));
    assert!(text(&out.stdout).contains("WROTE"), "{out:?}");
    let through = std::fs::read_to_string(work.join("written")).unwrap();
    assert_eq!(through, "through\n");
    let _ = std::fs::remove_file(&alias);
    let _ = std::fs::remove_dir_all(&work);
}

/// A folder of `/tmp`, the sandbox's own, for this test alone.
fn in_tmp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("enclos-ci-")
        .tempdir_in("/tmp")
        .unwrap()
}

/// A workspace named by an absolute link to a folder under `/tmp` that
/// holds a denied file: `wrap` binds that folder over the sandbox's own
/// `/tmp` and masks the file after the bind, so it reads as nothing and
/// takes no write, through the link or where it leads, while the file
/// beside it is written. The control: the host still reads the file.
#[test]
fn on_a_runner_a_denied_file_where_an_absolute_link_leads_stays_hidden() {
    if !on_a_runner() {
        return;
    }
    let lab = Lab::new();
    let alias = home().join("enclos-ci-absolute-denied");
    let tmp = in_tmp();
    let work = tmp.path().canonicalize().unwrap();
    let env = work.join("config.env");
    std::fs::write(&env, "TOKEN=secret\n").unwrap();
    point(&alias, &work);

    let out = lab.grant_denying(&[&alias], &[&env]);
    assert!(out.status.success(), "{out:?}");
    let through = alias.join("config.env");
    let beside = alias.join("beside");
    let out = lab.connect(&format!(
        "cat '{through}' '{env}'; \
         echo x > '{through}' || echo REFUSED; \
         echo x > '{env}' || echo REFUSED; \
         echo beside > '{beside}' && echo WROTE",
        through = through.display(),
        env = env.display(),
        beside = beside.display(),
    ));
    let said = text(&out.stdout);
    assert!(!said.contains("secret"), "{out:?}");
    assert_eq!(said.matches("REFUSED").count(), 2, "{out:?}");
    assert!(said.contains("WROTE"), "{out:?}");
    assert_eq!(std::fs::read_to_string(&env).unwrap(), "TOKEN=secret\n");
    let written = std::fs::read_to_string(work.join("beside")).unwrap();
    assert_eq!(written, "beside\n");
    let _ = std::fs::remove_file(&alias);
}

/// `~/alias -> /tmp/…/link -> ~/work`: the workspace is bound at `~/work`,
/// and the sandbox's own `/tmp` does not hold the link between, so the
/// alias would lead nowhere there. The session is refused, naming the
/// folder the links reach.
#[test]
fn on_a_runner_a_workspace_through_a_link_in_tmp_is_refused_naming_where_it_leads() {
    if !on_a_runner() {
        return;
    }
    let lab = Lab::new();
    let alias = home().join("enclos-ci-chain");
    let work = home().join("enclos-ci-chain-work");
    std::fs::create_dir_all(&work).unwrap();
    let work = work.canonicalize().unwrap();
    let tmp = in_tmp();
    let between = tmp.path().canonicalize().unwrap().join("link");
    symlink(&work, &between).unwrap();
    point(&alias, &between);

    let out = lab.grant(&[&alias]);
    assert!(out.status.success(), "{out:?}");
    let out = lab.connect("echo RAN");
    assert!(!out.status.success(), "{out:?}");
    assert!(!text(&out.stdout).contains("RAN"), "{out:?}");
    let said = format!(
        "leads to {} through the link {},",
        work.display(),
        between.display()
    );
    assert!(text(&out.stderr).contains(&said), "{out:?}");
    let _ = std::fs::remove_file(&alias);
    let _ = std::fs::remove_dir_all(&work);
}
