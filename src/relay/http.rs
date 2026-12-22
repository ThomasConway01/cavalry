// Written by Thomas Conway
//! Just enough HTTP to share one port: WebSocket upgrades for nodes, a health
//! check for load balancers, and the project page for browsers.

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

use super::pages::Page;
use crate::safety::is_private;

const MAX_HEAD: usize = 8 << 10;

pub struct Request {
    pub method: String,
    pub path: String,
    headers: Vec<(String, String)>,
}

/// Reads a request head. Bytes after it belong to the WebSocket.
pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Request, Vec<u8>)> {
    let mut buffer = Vec::with_capacity(1024);
    loop {
        if let Some(end) = memchr::memmem::find(&buffer, b"\r\n\r\n") {
            let rest = buffer.split_off(end + 4);
            return Ok((Request::parse(&buffer)?, rest));
        }
        if buffer.len() > MAX_HEAD {
            bail!("the request head is too long");
        }
        if stream.read_buf(&mut buffer).await? == 0 {
            bail!("the connection was closed");
        }
    }
}

impl Request {
    fn parse(head: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(head).context("the request is not text")?;
        let mut lines = text.split("\r\n");
        let mut words = lines.next().unwrap_or_default().split(' ');
        let (Some(method), Some(path), Some(version)) = (words.next(), words.next(), words.next())
        else {
            bail!("the request line is malformed");
        };
        if !version.starts_with("HTTP/1.") {
            bail!("unsupported HTTP version");
        }
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_owned()))
            .collect();
        let path = path.split('?').next().unwrap_or_default().to_owned();
        Ok(Request { method: method.to_owned(), path, headers })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().rev().find(|(n, _)| n == name).map(|(_, value)| value.as_str())
    }

    /// The key of a valid WebSocket upgrade.
    pub fn websocket_key(&self) -> Option<&str> {
        let upgrade = self.header("upgrade")?.eq_ignore_ascii_case("websocket");
        let version = self.header("sec-websocket-version")? == "13";
        self.header("sec-websocket-key").filter(|_| self.method == "GET" && upgrade && version)
    }

    /// Where the request comes from. Only a proxy on a private address may name
    /// another address than its own.
    pub fn client(&self, socket: IpAddr) -> IpAddr {
        let forwarded = self.header("x-forwarded-for").filter(|_| is_private(socket));
        let last = forwarded.and_then(|list| list.rsplit(',').next()?.trim().parse().ok());
        last.unwrap_or(socket)
    }
}

pub fn accept(key: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        derive_accept_key(key.as_bytes())
    )
}

pub async fn answer<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request: &Request,
    page: &Page,
) -> Result<()> {
    let (code, reason) = page.status;
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        page.kind,
        page.body.len()
    );
    for (name, value) in page.headers {
        head += &format!("{name}: {value}\r\n");
    }
    head += "\r\n";
    if request.method != "HEAD" {
        head += &page.body;
    }
    stream.write_all(head.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(text: &str) -> Result<(Request, Vec<u8>)> {
        read(&mut text.as_bytes()).await
    }

    async fn get(text: &str) -> String {
        let mut out = Vec::new();
        let (request, _) = parse(text).await.unwrap();
        let page = Page::find(&request.method, &request.path, || None);
        answer(&mut out, &request, &page).await.unwrap();
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn upgrades_are_recognised() {
        let head = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\nrest";
        let (request, rest) = parse(head).await.unwrap();
        assert_eq!(rest, b"rest");
        let key = request.websocket_key().unwrap();
        assert!(accept(key).contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "the example from RFC 6455");
        assert!(
            parse("GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap().0.websocket_key().is_none()
        );
    }

    #[tokio::test]
    async fn browsers_get_a_page() {
        let page = get("GET /?utm=x HTTP/1.1\r\n\r\n").await;
        assert!(page.starts_with("HTTP/1.1 200 OK") && page.contains("<title>Cavalry"));
        assert!(page.contains("\r\nX-Frame-Options: DENY\r\n"));
        assert!(get("GET /install.sh HTTP/1.1\r\n\r\n").await.contains("\r\n\r\n#!/bin/sh"));
        assert!(get("GET /../../etc/passwd HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 404"));
        assert!(get("POST / HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 405"));
        assert!(get("HEAD / HTTP/1.1\r\n\r\n").await.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn garbage_and_endless_heads_are_refused() {
        assert!(parse("\x16\x03\x01").await.is_err());
        assert!(parse("GET /\r\n\r\n").await.is_err());
        assert!(parse(&"x".repeat(MAX_HEAD * 2)).await.is_err());
    }

    #[tokio::test]
    async fn only_a_local_proxy_can_name_the_client() {
        let head = "GET / HTTP/1.1\r\nX-Forwarded-For: 1.1.1.1, 203.0.113.9\r\n\r\n";
        let (request, _) = parse(head).await.unwrap();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(request.client(ip("10.0.0.2")), ip("203.0.113.9"));
        assert_eq!(request.client(ip("198.51.100.1")), ip("198.51.100.1"));
        let (plain, _) = parse("GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert_eq!(plain.client(ip("192.168.1.5")), ip("192.168.1.5"));
    }
}
