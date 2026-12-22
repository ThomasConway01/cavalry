// Written by Thomas Conway
//! Keeps the documentation honest: links lead somewhere, commands exist, and
//! the example settings are the real ones.

use std::path::Path;
use std::process::Command;

use cavalry::config::Config;
use cavalry::logs::detect::Thresholds;

const PAGES: [&str; 7] = [
    "README.md",
    "SECURITY.md",
    "AGENTS.md",
    "llms.txt",
    "docs/how-it-works.md",
    "docs/running.md",
    "docs/security.md",
];

fn read(page: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(page)).unwrap()
}

/// The language and the text of every code block.
fn blocks(text: &str) -> Vec<(&str, &str)> {
    let fenced = text.split("```").skip(1).step_by(2);
    fenced.map(|block| block.split_once('\n').unwrap()).collect()
}

#[test]
fn links_lead_somewhere() {
    let github = "https://github.com/ThomasConway01/cavalry/blob/main/";
    for page in PAGES {
        let text = read(page);
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join(page);
        let folder = folder.parent().unwrap();
        for target in text.split("](").skip(1).map(|rest| rest.split(')').next().unwrap()) {
            let (path, heading) = target.split_once('#').unwrap_or((target, ""));
            let file = match path.strip_prefix(github) {
                Some(path) => Path::new(env!("CARGO_MANIFEST_DIR")).join(path),
                None if path.contains("://") => continue,
                // A link to a heading on the same page.
                None if path.is_empty() => Path::new(env!("CARGO_MANIFEST_DIR")).join(page),
                None => folder.join(path),
            };
            assert!(file.exists(), "{page} links to {target}");
            if !heading.is_empty() {
                let text = std::fs::read_to_string(&file).unwrap().to_lowercase();
                let mut headings = text.lines().filter(|line| line.starts_with('#'));
                let is_there = headings
                    .any(|line| line.trim_start_matches('#').trim().replace(' ', "-") == heading);
                assert!(is_there, "{page} links to {target}");
            }
        }
    }
}

/// zsh, which macOS uses, takes a pasted comment for a command.
#[test]
fn commands_can_be_pasted() {
    for page in PAGES {
        for (_, code) in blocks(&read(page)).into_iter().filter(|(language, _)| *language == "bash")
        {
            assert!(
                !code.lines().any(|line| line.starts_with('#') || line.contains(" # ")),
                "{page}: {code}"
            );
        }
    }
}

/// `--help` at the end makes the program check everything before it and stop.
#[test]
fn documented_commands_exist() {
    let mut commands: Vec<(&str, String)> = Vec::new();
    for page in PAGES {
        let text = read(page);
        let in_blocks = blocks(&text).into_iter().flat_map(|(_, code)| code.lines());
        let in_text = text.lines().flat_map(|line| line.split('`').skip(1).step_by(2));
        for line in in_blocks.chain(in_text).filter(|line| line.starts_with("cavalry ")) {
            commands.push((page, line.split(" #").next().unwrap().trim().to_owned()));
        }
    }
    assert!(commands.len() > 30, "only {} commands were found", commands.len());
    commands.sort_by(|a, b| a.1.cmp(&b.1));
    commands.dedup_by(|a, b| a.1 == b.1);
    for (page, command) in commands {
        let words = command.split_whitespace().skip(1).take_while(|word| !"|>".contains(word));
        // Words in capitals stand for something the reader fills in.
        let words = words.map(|word| if word == "FILE" { "access.log" } else { word });
        let output =
            Command::new(env!("CARGO_BIN_EXE_cavalry")).args(words).arg("--help").output().unwrap();
        let problem = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{page} mentions `{command}`: {problem}");
    }
}

#[test]
fn the_table_of_models_is_real() {
    let text = read("README.md");
    let (known, rows) = (read("models.json"), text.split_once("| Memory |").unwrap().1);
    let names = rows.lines().skip(2).take_while(|row| row.starts_with('|'));
    let names: Vec<&str> = names.flat_map(|row| row.split('`').skip(1).step_by(2)).collect();
    assert_eq!(names.len(), 10, "five tiers with two models each");
    for name in names {
        assert!(known.contains(name), "{name} is not in models.json");
    }
}

#[test]
fn the_example_settings_are_real() {
    let text = read("docs/running.md");
    let example = blocks(&text).into_iter().find(|(language, _)| *language == "toml").unwrap().1;
    let config: Config = toml::from_str(example).unwrap();
    assert_eq!(config.thresholds, Thresholds::default(), "the example shows the defaults");
    let (notifications, count) = (config.notifications, config.count_defended);
    assert_eq!((notifications, count), (true, true));
    // Every setting is in the example. A new one belongs there too.
    let source = read("src/config.rs");
    let fields = source.split_once("pub struct Config {").unwrap().1.split_once("\n}").unwrap().0;
    let names =
        fields.lines().filter_map(|line| line.trim().strip_prefix("pub ")?.split(':').next());
    for name in names {
        assert!(example.contains(name), "{name} is missing in docs/running.md");
    }
}
