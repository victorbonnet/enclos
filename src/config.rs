//! `config.toml`: host-wide settings. Written by `enclos init`; `sandbox
//! create` reads its default backend.

use crate::model::sandbox::BackendKind;

pub const SCHEMA_VERSION: u32 = 1;

/// The line `enclos init` writes in place of `default_backend` while no
/// backend is available.
const NO_BACKEND: &str =
    "# default_backend: no backend in this build of enclos is available on this host yet\n";

/// The `config.toml` that `enclos init` writes.
pub fn initial(default_backend: Option<BackendKind>) -> String {
    let backend = match default_backend {
        Some(kind) => backend_line(kind),
        None => NO_BACKEND.to_owned(),
    };
    format!("# enclos configuration\nschema_version = {SCHEMA_VERSION}\n{backend}")
}

fn backend_line(kind: BackendKind) -> String {
    format!("default_backend = \"{kind}\"\n")
}

/// What an existing `config.toml`'s text says of the default backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendNamed {
    Named,
    /// It names none, and holds the line `enclos init` writes while none is
    /// available, as it wrote it.
    Placeholder,
    /// It names none, and the placeholder is not there: changed by hand.
    NotNamed,
}

/// Whether `text`, a `config.toml`, names the default backend; why not when
/// it does not parse.
pub fn backend_named(text: &str) -> Result<BackendNamed, String> {
    let table = text.parse::<toml::Table>().map_err(|e| e.to_string())?;
    Ok(
        match (
            table.contains_key("default_backend"),
            text.contains(NO_BACKEND),
        ) {
            (true, _) => BackendNamed::Named,
            (false, true) => BackendNamed::Placeholder,
            (false, false) => BackendNamed::NotNamed,
        },
    )
}

/// The default backend `text`, a `config.toml`, names: none when it names
/// none; why not when it does not parse, or names something else than a
/// backend.
pub fn default_backend(text: &str) -> Result<Option<BackendKind>, String> {
    let table = text.parse::<toml::Table>().map_err(|e| e.to_string())?;
    match table.get("default_backend") {
        None => Ok(None),
        Some(toml::Value::String(name)) => name.parse().map(Some).map_err(|e| format!("{e}")),
        Some(other) => Err(format!(
            "`default_backend` is {}, not the name of a backend",
            other.type_str()
        )),
    }
}

/// Whether `text`, a `config.toml`, lets enclos look up the latest release
/// of each runtime on the network (ADR 0074, proposed): unless it sets
/// `runtime_releases = false`. Why not, when the file does not parse or
/// the value is not `true` or `false`: the caller then looks nothing up,
/// as a host that meant to turn lookups off may have written it wrong.
pub fn looks_up_releases(text: &str) -> Result<bool, String> {
    let table = text
        .parse::<toml::Table>()
        .map_err(|e| format!("config.toml does not parse: {e}"))?;
    match table.get("runtime_releases") {
        None => Ok(true),
        Some(toml::Value::Boolean(on)) => Ok(*on),
        Some(other) => Err(format!(
            "`runtime_releases` in config.toml is {}, not true or false",
            other.type_str()
        )),
    }
}

/// How much of each sandbox's network log is kept (ADR 0027): a record goes
/// once it is older than its days, or once as many newer ones of its kind
/// are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetLogLimits {
    /// Of the connections the policy allowed.
    pub days: u32,
    pub rows: u64,
    /// Of the connections refused, which are kept longer.
    pub refusal_days: u32,
    pub refusal_rows: u64,
}

impl Default for NetLogLimits {
    fn default() -> NetLogLimits {
        NetLogLimits {
            days: 30,
            rows: 200_000,
            refusal_days: 90,
            refusal_rows: 100_000,
        }
    }
}

/// The limits `text`, a `config.toml`, sets with `network_log_days`,
/// `network_log_rows`, `network_log_refusal_days` and
/// `network_log_refusal_rows`, each a whole number from 1, and the default
/// for each it does not. Why not, when the file does not parse or one is
/// something else.
pub fn net_log_limits(text: &str) -> Result<NetLogLimits, String> {
    let table = text
        .parse::<toml::Table>()
        .map_err(|e| format!("config.toml does not parse: {e}"))?;
    let read = |key: &str, default: u64| match table.get(key) {
        None => Ok(default),
        Some(toml::Value::Integer(n)) if *n >= 1 => Ok(*n as u64),
        Some(other) => Err(format!(
            "`{key}` in config.toml is {other}, not a whole number from 1"
        )),
    };
    let days =
        |key, default: u32| read(key, default.into()).map(|n| u32::try_from(n).unwrap_or(u32::MAX));
    let default = NetLogLimits::default();
    Ok(NetLogLimits {
        days: days("network_log_days", default.days)?,
        rows: read("network_log_rows", default.rows)?,
        refusal_days: days("network_log_refusal_days", default.refusal_days)?,
        refusal_rows: read("network_log_refusal_rows", default.refusal_rows)?,
    })
}

/// `text` with its placeholder line replaced by `kind`, as [`initial`] would
/// have written it.
pub fn with_backend(text: &str, kind: BackendKind) -> String {
    text.replacen(NO_BACKEND, &backend_line(kind), 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_lookups_are_on_unless_turned_off_and_a_wrong_value_is_not_on() {
        assert_eq!(
            looks_up_releases(&initial(Some(BackendKind::Seatbelt))),
            Ok(true)
        );
        assert_eq!(looks_up_releases("runtime_releases = true\n"), Ok(true));
        assert_eq!(looks_up_releases("runtime_releases = false\n"), Ok(false));
        assert_eq!(
            looks_up_releases("runtime_releases = \"false\"\n"),
            Err("`runtime_releases` in config.toml is string, not true or false".into())
        );
        assert!(looks_up_releases("runtime_releases = 0\n").is_err());
        assert!(looks_up_releases("not toml [").is_err());
    }

    #[test]
    fn the_network_logs_limits_are_whole_numbers_from_1_or_the_defaults() {
        let default = NetLogLimits::default();
        assert_eq!(net_log_limits(&initial(None)), Ok(default));
        assert!(default.refusal_days > default.days);
        assert_eq!(
            net_log_limits("network_log_days = 7\nnetwork_log_refusal_rows = 5\n"),
            Ok(NetLogLimits {
                days: 7,
                refusal_rows: 5,
                ..default
            })
        );
        for bad in ["0", "-1", "\"30\"", "1.5"] {
            let err = net_log_limits(&format!("network_log_days = {bad}\n")).unwrap_err();
            assert!(err.contains("network_log_days"), "{err}");
        }
        assert!(net_log_limits("not toml [").is_err());
    }

    #[test]
    fn records_the_schema_version_and_default_backend() {
        let config = initial(Some(BackendKind::Seatbelt));
        assert!(config.contains("schema_version = 1\n"));
        assert!(config.contains("default_backend = \"seatbelt\"\n"));
        assert!(initial(None).contains("# default_backend"));
        let none = initial(None);
        assert_eq!(
            backend_named(&initial(Some(BackendKind::Seatbelt))),
            Ok(BackendNamed::Named)
        );
        assert_eq!(backend_named(&none), Ok(BackendNamed::Placeholder));
        let filled = with_backend(&none, BackendKind::Seatbelt);
        assert_eq!(filled, initial(Some(BackendKind::Seatbelt)));
        let edited = none.replace("# default_backend", "# mine");
        assert_eq!(backend_named(&edited), Ok(BackendNamed::NotNamed));
        assert!(backend_named("not = [toml").is_err());
    }

    #[test]
    fn reads_the_default_backend_it_names() {
        for kind in [BackendKind::Seatbelt, BackendKind::Bubblewrap] {
            assert_eq!(default_backend(&initial(Some(kind))), Ok(Some(kind)));
        }
        assert_eq!(default_backend(&initial(None)), Ok(None));
        assert_eq!(default_backend(""), Ok(None));
        let unknown = default_backend("default_backend = \"jail\"\n").unwrap_err();
        assert!(unknown.contains("unknown backend `jail`"), "{unknown}");
        let number = default_backend("default_backend = 1\n").unwrap_err();
        assert!(number.contains("not the name of a backend"), "{number}");
        assert!(default_backend("not = [toml").is_err());
    }
}
