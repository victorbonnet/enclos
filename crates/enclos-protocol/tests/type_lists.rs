//! Each list of message types the decoder reads by names exactly the
//! `type`s of its enum: a variant added without its list entry would be
//! answered `unknown_type`, and an entry without a variant would be read as
//! a bad message.

use enclos_protocol::device::{FROM_DEVICE_TYPES, TO_DEVICE_TYPES};
use enclos_protocol::plugin::{FROM_BRIDGE_TYPES, FROM_PLUGIN_TYPES};

/// The `#[serde(rename = "...")]` names of the variants of `pub enum name`
/// in `source`, and how many variants it has.
fn renames(source: &str, name: &str) -> (Vec<String>, usize) {
    let start = source
        .find(&format!("pub enum {name} {{"))
        .unwrap_or_else(|| panic!("no enum {name}"));
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("the enum ends")];
    let names = body
        .lines()
        .filter_map(|line| line.trim().strip_prefix("#[serde(rename = \""))
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect();
    // A variant starts a line at the enum's first indent with a capital.
    let variants = body
        .lines()
        .filter(|line| {
            line.strip_prefix("    ")
                .and_then(|rest| rest.chars().next())
                .is_some_and(|first| first.is_ascii_uppercase())
        })
        .count();
    (names, variants)
}

fn check(source: &str, name: &str, list: &[&str]) {
    let (mut names, variants) = renames(source, name);
    assert_eq!(names.len(), variants, "every variant of {name} is renamed");
    let mut list: Vec<String> = list.iter().map(|kind| (*kind).to_owned()).collect();
    names.sort();
    list.sort();
    assert_eq!(names, list, "{name} and its list of types");
}

#[test]
fn each_list_of_types_names_exactly_its_enums_variants() {
    let plugin = include_str!("../src/plugin.rs");
    let device = include_str!("../src/device.rs");
    check(plugin, "FromBridge", FROM_BRIDGE_TYPES);
    check(plugin, "FromPlugin", FROM_PLUGIN_TYPES);
    check(device, "FromDevice", FROM_DEVICE_TYPES);
    check(device, "ToDevice", TO_DEVICE_TYPES);
}
