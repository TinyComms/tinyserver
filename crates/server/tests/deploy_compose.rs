//! The compose files under `deploy/`, read as text. No Docker and no database.
//!
//! `deploy/compose.yml` gives the serving container its environment. The other files in that
//! directory are laid over it (`-f compose.yml -f compose.passkey.yml ...`). One of them once
//! replaced the whole environment with `!override` and so lost `TINYSERVER_E2EE_KEY_FILE`: the
//! server then looked for its end-to-end key on a tmpfs, did not find it, and would not start.
//! These tests merge every combination of those files the way compose does and fail when a
//! variable from `compose.yml` goes missing or changes without being on the short list below.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const BASE: &str = "compose.yml";
const SERVICE: &str = "tinyserver";
const KEY_FILE: &str = "/var/lib/tinyserver-keys/e2ee-server-key";

/// What an overlay may change. Everything else must reach the container as `compose.yml` wrote
/// it. The provider's settings are emptied by `compose.passkey.yml`, the scanner's are changed
/// by `scan-off.yml`, and the logging switches are tightened by `compose.nologs.yml`.
fn may_change(key: &str) -> bool {
    key.starts_with("TINYSERVER_OIDC_")
        || key == "TINYSERVER_SCAN_ENGINE"
        || key == "TINYSERVER_CLAMD_SOCKET"
        || key == "TINYSERVER_LOG_LEVEL"
        || key == "TINYSERVER_LOG_RING"
        || key == "TINYSERVER_LOG_EXPORT"
}

/// One service of one compose file: its keys with whatever follows the colon, and its
/// environment in file order.
#[derive(Default)]
struct Service {
    keys: BTreeMap<String, String>,
    environment: Vec<(String, String)>,
}

fn deploy_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy")
}

fn read(name: &str) -> String {
    let path = deploy_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    for quote in ['"', '\''] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return value[1..value.len() - 1].to_string();
        }
    }
    value.to_string()
}

/// The compose files here keep to two spaces a level and write `environment` as a map, which is
/// all this reads. A file that does neither fails loudly instead of passing unread.
fn service(file: &str, name: &str) -> Option<Service> {
    let text = read(file);
    let mut in_services = false;
    let mut in_service = false;
    let mut in_environment = false;
    let mut found = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match indent(line) {
            0 => {
                in_services = trimmed == "services:";
                in_service = false;
                in_environment = false;
            }
            2 if in_services => {
                in_service = trimmed == format!("{name}:");
                in_environment = false;
                if in_service {
                    found.get_or_insert_with(Service::default);
                }
            }
            4 if in_service => {
                let (key, rest) = trimmed
                    .split_once(':')
                    .unwrap_or_else(|| panic!("{file}: `{trimmed}` is not a key"));
                in_environment = key == "environment";
                let service = found.as_mut().expect("the service was found above");
                service
                    .keys
                    .insert(key.to_string(), rest.trim().to_string());
            }
            6 if in_service && in_environment => {
                assert!(
                    !trimmed.starts_with('-'),
                    "{file}: write {name}'s environment as a map, not a list"
                );
                let (key, value) = trimmed
                    .split_once(':')
                    .unwrap_or_else(|| panic!("{file}: `{trimmed}` is not a variable"));
                let service = found.as_mut().expect("the service was found above");
                service.environment.push((key.to_string(), unquote(value)));
            }
            _ => {}
        }
    }
    found
}

/// Whether a line says something: it is neither blank nor a comment.
fn says(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && !trimmed.starts_with('#')
}

/// The lines of one service of one compose file, from the line under its name to the next service
/// or section: what `service` reads the keys of, with what lies under them. `None` when the file
/// has no service of that name.
fn block<'a>(text: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let header = format!("  {name}:");
    let mut in_services = false;
    let mut found: Option<Vec<&'a str>> = None;
    for line in text.lines() {
        if says(line) && indent(line) <= 2 {
            // A section, or the name of the next service: the block ends here.
            if found.is_some() {
                break;
            }
            if indent(line) == 0 {
                in_services = line.trim() == "services:";
            } else if in_services && line.starts_with(&header) {
                found = Some(Vec::new());
            }
            continue;
        }
        if let Some(lines) = found.as_mut() {
            lines.push(line);
        }
    }
    found
}

/// `block`, or a panic that names the file and the service.
fn service_block<'a>(text: &'a str, file: &str, name: &str) -> Vec<&'a str> {
    block(text, name).unwrap_or_else(|| panic!("{file} has no service named {name}"))
}

/// What follows `key:` in a block of lines, and the lines under it up to the next key at the
/// block's own level. `None` when the block has no such key. A comment or a blank line between
/// two lines is neither: what lies under a key does not end at one.
fn under<'a>(lines: &[&'a str], key: &str) -> Option<(String, Vec<&'a str>)> {
    let level = indent(lines.iter().find(|line| says(line))?);
    let mut found: Option<(String, Vec<&'a str>)> = None;
    for line in lines {
        if says(line) && indent(line) <= level {
            if found.is_some() {
                break;
            }
            let (name, value) = line
                .trim()
                .split_once(':')
                .unwrap_or_else(|| panic!("`{}` is not a key", line.trim()));
            if name == key {
                found = Some((value.trim().to_string(), Vec::new()));
            }
            continue;
        }
        if let Some((_, nested)) = found.as_mut() {
            nested.push(line);
        }
    }
    found
}

/// `under`, or a panic that says where it looked and shows the block.
fn entry<'a>(lines: &[&'a str], key: &str, place: &str) -> (String, Vec<&'a str>) {
    under(lines, key).unwrap_or_else(|| panic!("{place} has no `{key}`:\n{}", lines.join("\n")))
}

/// Every compose file in `deploy/` that is laid over `compose.yml`.
fn overlays() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(deploy_dir())
        .expect("deploy/ is readable")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".yml") && name != BASE)
        .collect();
    names.sort();
    names
}

/// Every non-empty choice of the overlays, in every order.
fn combinations(names: &[String]) -> Vec<Vec<String>> {
    fn grow(names: &[String], chosen: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        for name in names {
            if chosen.contains(name) {
                continue;
            }
            chosen.push(name.clone());
            out.push(chosen.clone());
            grow(names, chosen, out);
            chosen.pop();
        }
    }
    let mut out = Vec::new();
    grow(names, &mut Vec::new(), &mut out);
    out
}

/// The environment compose gives the service: maps merge key by key, a later file wins,
/// `!override` and `!reset` on the map replace or drop it, and `!reset` on a value drops it.
fn merged(files: &[String]) -> BTreeMap<String, String> {
    let mut environment: BTreeMap<String, String> = service(BASE, SERVICE)
        .expect("compose.yml has the service")
        .environment
        .into_iter()
        .collect();
    for file in files {
        let Some(overlay) = service(file, SERVICE) else {
            continue;
        };
        if overlay
            .keys
            .get("environment")
            .is_some_and(|tag| tag.starts_with('!'))
        {
            environment.clear();
        }
        for (key, value) in overlay.environment {
            if value.starts_with("!reset") {
                environment.remove(&key);
            } else {
                environment.insert(key, value);
            }
        }
    }
    environment
}

#[test]
fn compose_yml_keeps_the_e2ee_key_on_a_volume() {
    let base = service(BASE, SERVICE).expect("compose.yml has the service");
    let environment: BTreeMap<_, _> = base.environment.into_iter().collect();
    assert_eq!(
        environment
            .get("TINYSERVER_E2EE_KEY_FILE")
            .map(String::as_str),
        Some(KEY_FILE)
    );
    // The data directory is a tmpfs there. The key must not be under it.
    let data_dir = &environment["TINYSERVER_DATA_DIR"];
    assert!(read(BASE).contains(&format!("- {data_dir}:uid=10001")));
    assert!(!KEY_FILE.starts_with(&format!("{data_dir}/")));
    assert!(read(BASE)
        .lines()
        .any(|line| line.trim() == "- tinyserver_keys:/var/lib/tinyserver-keys"));
    for required in [
        "DATABASE_URL",
        "BIND",
        "TINYSERVER_PUBLIC_URL",
        "TINYSERVER_MEDIA_HMAC_SECRET",
        "TINYSERVER_UPLOAD_DIR",
        "TINYSERVER_SCAN_ENGINE",
    ] {
        assert!(environment.contains_key(required), "{required}");
    }
}

#[test]
fn the_server_has_a_health_check_and_the_tunnel_waits_for_it() {
    let compose = read(BASE);
    let server = service_block(&compose, BASE, SERVICE);
    // Under `healthcheck`, not anywhere in the service.
    let (_, check) = entry(&server, "healthcheck", BASE);
    let (test, _) = entry(&check, "test", &format!("{BASE}: the health check"));
    assert_eq!(
        test, r#"["CMD", "tinyserver", "health"]"#,
        "{BASE}: the health check does not run `tinyserver health`"
    );
    // The passkey overlay replaces what the tunnel depends on, so it has to say so itself: a list
    // merged with compose.yml would still wait for Pocket ID, which that overlay retires.
    for (file, tag) in [(BASE, ""), ("compose.passkey.yml", "!override")] {
        let text = read(file);
        let tunnel = service_block(&text, file, "tunnel");
        let (found, depends) = entry(&tunnel, "depends_on", file);
        assert_eq!(found, tag, "{file}: the tunnel's `depends_on` is `{found}`");
        let (_, server) = entry(&depends, SERVICE, &format!("{file}: the tunnel"));
        let (condition, _) = entry(
            &server,
            "condition",
            &format!("{file}: the tunnel's {SERVICE}"),
        );
        assert_eq!(
            condition, "service_healthy",
            "{file}: the tunnel does not wait for a healthy server"
        );
    }
}

/// The stand-in that `deploy/tests/isolation.sh` and `deploy/tests/hooks.sh` run in place of the
/// server has a check of its own. The one in compose.yml runs `tinyserver health`, which the
/// stand-in image does not have, and the tunnel waits for a healthy server: with the real check
/// the stand-in was unhealthy, and every `up -d` that started the tunnel failed, the end of a
/// restore in `hooks.sh` among them.
#[test]
fn the_stand_in_for_the_server_brings_a_health_check_that_passes() {
    let file = "tests/compose.test.yml";
    let text = read(file);
    let stand_in = service_block(&text, file, SERVICE);
    let (tag, check) = entry(&stand_in, "healthcheck", file);
    assert!(
        tag.is_empty(),
        "{file}: `healthcheck: {tag}` takes the check away, and the tunnel waits on it"
    );
    let (test, _) = entry(
        &check,
        "test",
        &format!("{file}: the stand-in's health check"),
    );
    assert_ne!(
        test, r#"["CMD", "tinyserver", "health"]"#,
        "{file}: the stand-in image has no tinyserver to run"
    );
    assert_ne!(
        test, r#"["NONE"]"#,
        "{file}: a check that is off never passes"
    );
    assert!(
        !check.iter().any(|line| line.trim() == "disable: true"),
        "{file}: the stand-in's check is off"
    );
}

#[test]
fn every_overlay_combination_keeps_what_compose_yml_gives_the_server() {
    let base = merged(&[]);
    let names = overlays();
    for known in [
        "compose.image.yml",
        "compose.nologs.yml",
        "compose.passkey.yml",
        "compose.proxy.yml",
        "scan-off.yml",
    ] {
        assert!(names.iter().any(|name| name == known), "{known} is gone");
    }
    let combinations = combinations(&names);
    assert!(combinations.len() >= 64);
    for files in combinations {
        let environment = merged(&files);
        for (key, value) in &base {
            let Some(now) = environment.get(key) else {
                panic!("{files:?} drops {key}");
            };
            assert!(
                now == value || may_change(key),
                "{files:?} changes {key} to `{now}`"
            );
        }
        assert_eq!(
            environment["TINYSERVER_E2EE_KEY_FILE"], KEY_FILE,
            "{files:?}"
        );
        if files.iter().any(|file| file == "compose.passkey.yml") {
            // tinyserver reads an empty setting as unset, so this is "no provider".
            for (key, value) in &environment {
                assert!(
                    !key.starts_with("TINYSERVER_OIDC_") || value.is_empty(),
                    "{files:?} leaves {key} set with Pocket ID gone"
                );
            }
        }
        if files.iter().any(|file| file == "scan-off.yml") {
            assert_eq!(environment["TINYSERVER_SCAN_ENGINE"], "none", "{files:?}");
            assert_eq!(environment["TINYSERVER_CLAMD_SOCKET"], "", "{files:?}");
        }
        if files.iter().any(|file| file == "compose.nologs.yml") {
            assert_eq!(environment["TINYSERVER_LOG_LEVEL"], "warn", "{files:?}");
            assert_eq!(environment["TINYSERVER_LOG_RING"], "off", "{files:?}");
            assert_eq!(environment["TINYSERVER_LOG_EXPORT"], "off", "{files:?}");
        }
    }
}

/// A map an overlay replaces whole loses whatever `compose.yml` adds to it later, and two
/// overlays that each replace `depends_on` cannot be used together.
#[test]
fn no_overlay_replaces_a_whole_map_of_the_server() {
    for file in overlays() {
        let Some(overlay) = service(&file, SERVICE) else {
            continue;
        };
        for map in ["environment", "depends_on", "volumes", "tmpfs"] {
            let tag = overlay.keys.get(map).map(String::as_str).unwrap_or("");
            assert!(
                !tag.starts_with('!'),
                "{file}: `{map}: {tag}` replaces everything compose.yml gives {SERVICE}; \
                 change single entries instead"
            );
        }
        for (key, value) in &overlay.environment {
            assert!(
                !value.starts_with('!'),
                "{file}: empty {key} with \"\" instead of `{value}`"
            );
        }
    }
}

/// The commands in deploy/README.md name only files the tests above cover.
#[test]
fn the_readme_names_only_compose_files_that_are_checked() {
    let names = overlays();
    let text = std::fs::read_to_string(deploy_dir().join("README.md")).expect("deploy/README.md");
    let mut seen = 0;
    for word in text.split(|c: char| c.is_whitespace() || c == '`') {
        if !word.ends_with(".yml") || word.contains('/') {
            continue;
        }
        seen += 1;
        assert!(
            word == BASE || names.iter().any(|name| name == word),
            "deploy/README.md names {word}, which is not in deploy/"
        );
    }
    assert!(seen >= 4);
}
