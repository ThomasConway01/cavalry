// Written by Thomas Conway
//! Finds the logs worth watching, and what this machine runs.

use std::fs;
use std::path::{Path, PathBuf};

/// A log in a well known place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub service: &'static str,
    pub path: PathBuf,
}

const WELL_KNOWN: [(&str, &str); 24] = [
    ("nginx", "/var/log/nginx/access.log"),
    ("nginx", "/opt/homebrew/var/log/nginx/access.log"),
    ("nginx", "/usr/local/var/log/nginx/access.log"),
    ("nginx", "/usr/local/nginx/logs/access.log"),
    ("nginx", r"C:\nginx\logs\access.log"),
    ("nginx", r"C:\tools\nginx\logs\access.log"),
    ("apache", "/var/log/apache2/access.log"),
    ("apache", "/var/log/httpd/access_log"),
    ("apache", "/var/log/apache2/access_log"),
    ("apache", "/opt/homebrew/var/log/httpd/access_log"),
    ("apache", "/usr/local/var/log/httpd/access_log"),
    ("apache", r"C:\Apache24\logs\access.log"),
    ("apache", r"C:\xampp\apache\logs\access.log"),
    ("caddy", "/var/log/caddy/access.log"),
    ("caddy", "/opt/homebrew/var/log/caddy/access.log"),
    ("traefik", "/var/log/traefik/access.log"),
    ("haproxy", "/var/log/haproxy.log"),
    ("litespeed", "/usr/local/lsws/logs/access.log"),
    ("iis", r"C:\inetpub\logs\LogFiles\W3SVC1"),
    ("iis", r"C:\inetpub\logs\LogFiles\W3SVC2"),
    ("iis", r"C:\inetpub\logs\LogFiles\W3SVC3"),
    ("ssh", "/var/log/auth.log"),
    ("ssh", "/var/log/secure"),
    ("ssh", r"C:\ProgramData\ssh\logs"),
];

/// Logs that exist on this machine and can be read by the current user.
pub fn logs() -> Vec<Found> {
    WELL_KNOWN
        .iter()
        .map(|(service, path)| Found { service, path: PathBuf::from(path) })
        .filter(|found| is_readable(&found.path))
        .collect()
}

/// Well known logs that exist but need more rights to read.
pub fn unreadable_logs() -> Vec<Found> {
    WELL_KNOWN
        .iter()
        .map(|(service, path)| Found { service, path: PathBuf::from(path) })
        .filter(|found| found.path.exists() && !is_readable(&found.path))
        .collect()
}

fn is_readable(path: &Path) -> bool {
    super::tail::newest(path).is_ok_and(|file| fs::File::open(file).is_ok())
}

/// The software a set of logs belongs to, plus the operating system. A hint for
/// the helpers, and the basis for choosing which rules to show.
pub fn stack(logs: &[PathBuf], behind_cloudflare: bool) -> Vec<String> {
    let mut stack: Vec<String> = Vec::new();
    let mut add = |name: &str| {
        if !stack.iter().any(|s| s == name) {
            stack.push(name.to_owned());
        }
    };
    for path in logs {
        if let Some(service) = service_of(path) {
            add(service);
        }
    }
    if behind_cloudflare {
        add("cloudflare");
    }
    add(std::env::consts::OS);
    stack
}

/// Guesses the service from the path, so `/srv/logs/nginx/shop.log` works too.
pub fn service_of(path: &Path) -> Option<&'static str> {
    let known = WELL_KNOWN.iter().find(|(_, p)| Path::new(p) == path).map(|(service, _)| *service);
    let text = path.to_string_lossy().to_lowercase();
    let by_name = || {
        let names = [
            ("nginx", "nginx"),
            ("apache", "apache"),
            ("httpd", "apache"),
            ("caddy", "caddy"),
            ("traefik", "traefik"),
            ("haproxy", "haproxy"),
            ("w3svc", "iis"),
            ("auth.log", "ssh"),
            ("sshd", "ssh"),
        ];
        names.into_iter().find(|(needle, _)| text.contains(needle)).map(|(_, service)| service)
    };
    known.or_else(by_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_guessed_from_paths() {
        assert_eq!(service_of(Path::new("/var/log/nginx/access.log")), Some("nginx"));
        assert_eq!(service_of(Path::new("/srv/logs/nginx/shop.log")), Some("nginx"));
        assert_eq!(service_of(Path::new("/var/log/secure")), Some("ssh"));
        assert_eq!(service_of(Path::new("/tmp/app.log")), None);
    }

    #[test]
    fn the_stack_names_each_part_once() {
        let logs = ["/var/log/nginx/access.log", "/srv/nginx/other.log", "/var/log/auth.log"];
        let stack = stack(&logs.map(PathBuf::from), true);
        assert_eq!(stack, ["nginx", "ssh", "cloudflare", std::env::consts::OS]);
    }
}
