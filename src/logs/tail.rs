// Written by Thomas Conway
//! Follows log files as they grow, through rotation and truncation.
//!
//! Polling is used instead of file system events because it behaves the same on
//! every platform, on network shares, and inside containers.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// The most that one poll reads, so a flood cannot exhaust memory.
const MAX_READ: u64 = 32 << 20;

pub struct Tail {
    path: PathBuf,
    /// The file behind `path`. It differs when `path` is a folder.
    current: PathBuf,
    file: Option<File>,
    position: u64,
    partial: Vec<u8>,
}

impl Tail {
    /// Starts at the end of the file. A folder follows its newest `.log` file,
    /// which is how IIS names a new log every day.
    pub fn open(path: &Path) -> io::Result<Self> {
        let current = newest(path)?;
        let mut file = File::open(&current)?;
        let position = file.seek(SeekFrom::End(0))?;
        Ok(Tail { path: path.into(), current, file: Some(file), position, partial: Vec::new() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the complete lines that were added since the last call.
    pub fn read_new(&mut self) -> String {
        let mut bytes = std::mem::take(&mut self.partial);
        self.drain(&mut bytes);
        if self.was_replaced() {
            // Finish the old file first, then start the new one from the top.
            self.drain(&mut bytes);
            if let Ok(current) = newest(&self.path)
                && let Ok(file) = File::open(&current)
            {
                self.file = Some(file);
                self.current = current;
                self.position = 0;
                self.drain(&mut bytes);
            }
        }
        match memchr::memrchr(b'\n', &bytes) {
            Some(end) => {
                self.partial = bytes.split_off(end + 1);
                String::from_utf8_lossy(&bytes).into_owned()
            }
            None => {
                self.partial = bytes;
                String::new()
            }
        }
    }

    fn drain(&mut self, bytes: &mut Vec<u8>) {
        let Some(file) = &mut self.file else { return };
        let Ok(length) = file.metadata().map(|m| m.len()) else { return };
        if length < self.position {
            self.position = 0; // truncated in place, as copytruncate does
        }
        if length - self.position > MAX_READ {
            self.position = length - MAX_READ;
            bytes.clear();
        }
        if file.seek(SeekFrom::Start(self.position)).is_ok()
            && let Ok(read) = file.take(MAX_READ).read_to_end(bytes)
        {
            self.position += read as u64;
        }
    }

    fn was_replaced(&self) -> bool {
        let Ok(current) = newest(&self.path) else { return false };
        if current != self.current {
            return true;
        }
        let Some(file) = &self.file else { return true };
        !is_same_file(file, &current).unwrap_or(true)
    }
}

#[cfg(unix)]
fn is_same_file(open: &File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (open, named) = (open.metadata()?, fs::metadata(path)?);
    Ok((open.dev(), open.ino()) == (named.dev(), named.ino()))
}

/// The creation time is not enough. When a log is renamed and a new one takes its
/// name within a few seconds, Windows gives the new file the time of the old one.
#[cfg(windows)]
fn is_same_file(open: &File, path: &Path) -> io::Result<bool> {
    use same_file::Handle;
    Ok(Handle::from_file(open.try_clone()?)? == Handle::from_path(path)?)
}

/// Resolves a folder to the log file in it that was written last.
pub fn newest(path: &Path) -> io::Result<PathBuf> {
    if !path.is_dir() {
        return Ok(path.to_owned());
    }
    fs::read_dir(path)?
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("log")))
        .max_by_key(|p| (fs::metadata(p).and_then(|m| m.modified()).ok(), p.clone()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the folder contains no .log file"))
}

/// Reads the last `max` bytes of a log, starting at a line boundary.
pub fn read_end(path: &Path, max: u64) -> io::Result<String> {
    let mut file = File::open(newest(path)?)?;
    let start = file.metadata()?.len().saturating_sub(max);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    if start > 0
        && let Some(end) = memchr::memchr(b'\n', &bytes)
    {
        bytes.drain(..=end);
    }
    Ok(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

/// The most recent lines, kept in memory so an alarm comes with evidence.
pub struct Recent {
    chunks: VecDeque<String>,
    bytes: usize,
    max: usize,
}

impl Recent {
    pub fn new(max: usize) -> Self {
        Recent { chunks: VecDeque::new(), bytes: 0, max }
    }

    pub fn push(&mut self, lines: String) {
        self.bytes += lines.len();
        self.chunks.push_back(lines);
        while self.bytes > self.max && self.chunks.len() > 1 {
            self.bytes -= self.chunks.pop_front().map_or(0, |c| c.len());
        }
    }

    pub fn text(&self) -> String {
        let mut text = String::with_capacity(self.bytes);
        self.chunks.iter().for_each(|chunk| text.push_str(chunk));
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn append(path: &Path, text: &str) {
        let mut file = fs::OpenOptions::new().append(true).create(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn only_new_complete_lines_are_returned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        append(&path, "old\n");
        let mut tail = Tail::open(&path).unwrap();
        assert_eq!(tail.read_new(), "");
        append(&path, "one\ntw");
        assert_eq!(tail.read_new(), "one\n");
        append(&path, "o\n");
        assert_eq!(tail.read_new(), "two\n");
    }

    #[test]
    fn rotation_and_truncation_lose_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        append(&path, "old\n");
        let mut tail = Tail::open(&path).unwrap();

        append(&path, "last of the old file\n");
        fs::rename(&path, dir.path().join("access.log.1")).unwrap();
        append(&path, "first of the new file\n");
        assert_eq!(tail.read_new(), "last of the old file\nfirst of the new file\n");

        fs::write(&path, "").unwrap();
        assert_eq!(tail.read_new(), "");
        append(&path, "after\n");
        assert_eq!(tail.read_new(), "after\n");
    }

    #[test]
    fn a_missing_file_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        append(&path, "old\n");
        let mut tail = Tail::open(&path).unwrap();
        fs::rename(&path, dir.path().join("moved")).unwrap();
        assert_eq!(tail.read_new(), "");
        append(&path, "back\n");
        assert_eq!(tail.read_new(), "back\n");
    }

    #[test]
    fn a_folder_follows_its_newest_log() {
        let dir = tempfile::tempdir().unwrap();
        append(&dir.path().join("u_ex261222.log"), "monday\n");
        append(&dir.path().join("notes.txt"), "not a log\n");
        let mut tail = Tail::open(dir.path()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        append(&dir.path().join("u_ex261223.log"), "tuesday\n");
        assert_eq!(tail.read_new(), "tuesday\n");
    }

    #[test]
    fn the_end_of_a_large_file_starts_at_a_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.log");
        append(&path, "first line\nsecond line\nthird line\n");
        assert_eq!(read_end(&path, 1 << 20).unwrap(), "first line\nsecond line\nthird line\n");
        assert_eq!(read_end(&path, 15).unwrap(), "third line\n");
    }

    #[test]
    fn recent_lines_are_bounded() {
        let mut recent = Recent::new(20);
        for i in 0..10 {
            recent.push(format!("line {i}\n"));
        }
        assert_eq!(recent.text(), "line 8\nline 9\n");
    }
}
