//! The scenario drivers under `e2e/scenarios/`, read as text. No Docker and no database.
//!
//! A driver runs tests by name with `cargo test -p <package>`, and Cargo refuses a package that
//! is not in the workspace: the driver then fails at its first call. `container-healthcheck`
//! did that with `-p server`, where the crate in `crates/server` is `tinyserver`.

use std::path::{Path, PathBuf};

fn repo_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The name in `[package]` of every crate under `crates/`. Nothing else of a manifest is read.
fn packages() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(repo_dir().join("crates"))
        .expect("crates/ is readable")
        .map(|entry| entry.expect("an entry of crates/").path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .map(|path| package_name(&path.join("Cargo.toml")))
        .collect();
    names.sort();
    names
}

/// The one `name = "…"` under `[package]`, before the next section.
fn package_name(manifest: &Path) -> String {
    let text = std::fs::read_to_string(manifest)
        .unwrap_or_else(|error| panic!("{}: {error}", manifest.display()));
    text.lines()
        .skip_while(|line| line.trim() != "[package]")
        .skip(1)
        .take_while(|line| !line.trim().starts_with('['))
        .find_map(|line| line.trim().strip_prefix("name = "))
        .map(|name| name.trim_matches('"').to_string())
        .unwrap_or_else(|| panic!("{}: [package] has no name", manifest.display()))
}

/// `run.sh` of every scenario that has one.
fn drivers() -> Vec<PathBuf> {
    let mut runs: Vec<PathBuf> = std::fs::read_dir(repo_dir().join("e2e/scenarios"))
        .expect("e2e/scenarios/ is readable")
        .map(|entry| {
            entry
                .expect("an entry of e2e/scenarios/")
                .path()
                .join("run.sh")
        })
        .filter(|run| run.is_file())
        .collect();
    runs.sort();
    runs
}

/// Every package a line names to `cargo test`: what follows `-p` or `--package`. A name that
/// comes from a shell variable, as `$pkg` does in `share-viewers`, is not written in the file
/// and is not read.
fn packages_named(line: &str) -> Vec<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    words
        .iter()
        .enumerate()
        .filter_map(|(at, &word)| {
            if !matches!(word, "-p" | "--package") {
                return None;
            }
            let name = words.get(at + 1)?.trim_matches('"');
            (!name.starts_with('$')).then(|| name.to_string())
        })
        .collect()
}

#[test]
fn every_scenario_driver_names_a_package_of_this_workspace() {
    let packages = packages();
    let mut checked = 0;
    for run in drivers() {
        let text = std::fs::read_to_string(&run)
            .unwrap_or_else(|error| panic!("{}: {error}", run.display()));
        for (number, line) in text.lines().enumerate() {
            if !line.contains("cargo test") {
                continue;
            }
            for name in packages_named(line) {
                checked += 1;
                assert!(
                    packages.contains(&name),
                    "{}:{}: `cargo test -p {name}` names no crate of this workspace. Its crates are {}.",
                    run.display(),
                    number + 1,
                    packages.join(", ")
                );
            }
        }
    }
    assert!(
        checked >= 10,
        "only {checked} package names were read from the drivers"
    );
}
