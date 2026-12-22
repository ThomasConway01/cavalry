// Written by Thomas Conway
//! A small client for the local Ollama server.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::fail::{Exit, fail};
use crate::on_demand::{self, InUse};
use crate::text::clean;

const DEFAULT_PORT: u16 = 11434;
/// How long a loaded model stays in memory between incidents.
const KEEP_ALIVE: &str = "3m";

#[derive(Clone, Debug)]
pub struct Ollama {
    base: String,
    http: Client,
    /// Whether Cavalry may start it when it does not run.
    starts: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Installed {
    pub name: String,
    pub size: u64,
}

/// One step of a download.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
}

/// How to keep a model from spending minutes on hidden reasoning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Thinking {
    /// The model has no such mode.
    #[default]
    None,
    Off,
    /// Models that cannot turn it off entirely, such as gpt-oss.
    Low,
}

pub struct Chat<'a> {
    pub model: &'a str,
    pub context: u32,
    pub thinking: Thinking,
    pub max_tokens: u32,
    /// The JSON schema the answer has to follow.
    pub format: &'a Value,
    pub messages: &'a [Message],
}

#[derive(Clone, Debug)]
pub struct Message {
    pub role: &'static str,
    pub content: String,
}

#[derive(Deserialize)]
struct Event {
    error: Option<String>,
    status: Option<String>,
    total: Option<u64>,
    completed: Option<u64>,
    message: Option<Content>,
    #[serde(default)]
    done: bool,
    done_reason: Option<String>,
}

#[derive(Deserialize)]
struct Content {
    #[serde(default)]
    content: String,
}

impl Ollama {
    /// Uses `OLLAMA_HOST` the way Ollama itself does.
    pub fn from_env() -> Result<Self> {
        let mut ollama = Self::new(std::env::var("OLLAMA_HOST").ok().as_deref())?;
        // Auto mode has all rights, and Ollama is often in a folder of the person.
        ollama.starts = ollama.is_local() && !crate::service::is_this();
        Ok(ollama)
    }

    pub fn new(host: Option<&str>) -> Result<Self> {
        let base = endpoint(host)?;
        // Ollama is local, so a system proxy would only get in the way.
        let http = Client::builder()
            .no_proxy()
            .tls_backend_preconfigured(crate::link::no_tls()?)
            .connect_timeout(Duration::from_secs(3))
            .build()?;
        Ok(Ollama { base, http, starts: false })
    }

    pub fn url(&self) -> &str {
        &self.base
    }

    fn is_local(&self) -> bool {
        ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"]
            .iter()
            .any(|local| self.base.starts_with(local))
    }

    /// True if it does not have to run, because Cavalry starts it for work.
    pub fn is_on_demand(&self) -> bool {
        self.starts && on_demand::program().is_some()
    }

    /// Makes sure that it runs, for as long as the result is kept.
    pub async fn wake(&self) -> Result<InUse> {
        let in_use = InUse::new().await;
        if let Err(error) = self.version().await {
            if !self.is_on_demand() {
                return Err(error);
            }
            on_demand::start(self).await?;
        }
        Ok(in_use)
    }

    /// Gives the memory of all models back.
    pub async fn unload(&self) {
        #[derive(Deserialize)]
        struct Loaded {
            models: Vec<Name>,
        }
        #[derive(Deserialize)]
        struct Name {
            name: String,
        }
        let limit = Duration::from_secs(5);
        let loaded = self.http.get(format!("{}/api/ps", self.base)).timeout(limit).send().await;
        let Ok(loaded) = loaded else { return };
        let Ok(loaded) = loaded.json::<Loaded>().await else { return };
        for model in loaded.models {
            let request = self.http.post(format!("{}/api/generate", self.base)).timeout(limit);
            let _ = request.json(&json!({ "model": model.name, "keep_alive": 0 })).send().await;
        }
    }

    /// The version of the running server, or an error that says how to start it.
    pub async fn version(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Version {
            version: String,
        }
        let request = self.http.get(format!("{}/api/version", self.base));
        let response = request.timeout(Duration::from_secs(5)).send().await;
        let answer = response.map_err(|_| self.not_running())?;
        let version: Version = answer.json().await.map_err(|_| self.not_running())?;
        Ok(clean(&version.version, 40))
    }

    fn not_running(&self) -> anyhow::Error {
        fail(format!("Ollama is not running at {}", self.base))
            .fix("Open the Ollama app, or run `ollama serve`")
            .fix("Install it from https://ollama.com/download")
            .fix("Or work without a model, with `--engine rules`")
            .exit(Exit::Ollama)
            .into()
    }

    pub async fn installed(&self) -> Result<Vec<Installed>> {
        #[derive(Deserialize)]
        struct Tags {
            models: Vec<Installed>,
        }
        let request = self.http.get(format!("{}/api/tags", self.base));
        let response = request.timeout(Duration::from_secs(10)).send().await;
        let tags: Tags = checked(response.map_err(|_| self.not_running())?).await?.json().await?;
        Ok(tags.models)
    }

    pub async fn find(&self, model: &str) -> Result<Option<Installed>> {
        let wanted = with_tag(model);
        Ok(self.installed().await?.into_iter().find(|m| m.name.eq_ignore_ascii_case(&wanted)))
    }

    pub async fn thinking(&self, model: &str) -> Result<Thinking> {
        #[derive(Deserialize)]
        struct Show {
            #[serde(default)]
            capabilities: Vec<String>,
            #[serde(default)]
            model_info: serde_json::Map<String, Value>,
        }
        let request = self.http.post(format!("{}/api/show", self.base));
        let request = request.timeout(Duration::from_secs(10)).json(&json!({ "model": model }));
        let show: Show = checked(request.send().await?).await?.json().await?;
        let family = show.model_info.get("general.architecture").and_then(Value::as_str);
        Ok(match show.capabilities.iter().any(|c| c == "thinking") {
            false => Thinking::None,
            true if family == Some("gptoss") || family == Some("gpt-oss") => Thinking::Low,
            true => Thinking::Off,
        })
    }

    /// Downloads a model. `progress` is called often, and can stop the download
    /// by returning an error, for example when the model turns out too large.
    pub async fn pull(
        &self,
        model: &str,
        mut progress: impl FnMut(Progress) -> Result<()>,
    ) -> Result<()> {
        let request = self.http.post(format!("{}/api/pull", self.base));
        let response = request.json(&json!({ "model": model })).send().await;
        let mut events = Events::new(checked(response.map_err(|_| self.not_running())?).await?);
        // Layers arrive one after another and the weights come first.
        let mut layers: Vec<(u64, u64)> = Vec::new();
        while let Some(event) = events.next().await? {
            if let Some(error) = event.error {
                let missing = error.contains("file does not exist") || error.contains("not found");
                let what = match missing {
                    true => format!("There is no model called {model}"),
                    false => format!("Ollama could not download {model}: {}", clean(&error, 200)),
                };
                return Err(fail(what)
                    .fix("Check the name at https://ollama.com/search")
                    .exit(Exit::Ollama)
                    .into());
            }
            if let Some(total) = event.total {
                let done = event.completed.unwrap_or_default();
                match layers.last_mut() {
                    Some(layer) if layer.1 == total => layer.0 = done,
                    _ => layers.push((done, total)),
                }
                let sum = |part: fn(&(u64, u64)) -> u64| layers.iter().map(part).sum();
                progress(Progress { done: sum(|l| l.0), total: sum(|l| l.1) })?;
            }
            if event.status.as_deref() == Some("success") {
                return Ok(());
            }
        }
        bail!("the download of {model} stopped before it was complete")
    }

    /// Runs a prompt and returns the answer. `on_token` gets the number of
    /// tokens so far. Dropping the future stops the model.
    pub async fn chat(&self, chat: Chat<'_>, mut on_token: impl FnMut(u32)) -> Result<String> {
        let messages: Vec<Value> =
            chat.messages.iter().map(|m| json!({ "role": m.role, "content": m.content })).collect();
        let mut body = json!({
            "model": chat.model,
            "messages": messages,
            "format": chat.format,
            "stream": true,
            "keep_alive": KEEP_ALIVE,
            "options": {
                "num_ctx": chat.context,
                "num_predict": chat.max_tokens,
                "temperature": 0.1,
                "repeat_penalty": 1.05,
            },
        });
        match chat.thinking {
            Thinking::None => {}
            Thinking::Off => body["think"] = false.into(),
            Thinking::Low => body["think"] = "low".into(),
        }
        let send = || self.http.post(format!("{}/api/chat", self.base)).json(&body).send();
        let mut _in_use = InUse::new().await;
        let response = match send().await {
            Err(error) if error.is_connect() && self.is_on_demand() => {
                _in_use = self.wake().await?;
                send().await
            }
            response => response,
        };
        let response = response.map_err(|_| self.not_running())?;
        let mut events = Events::new(checked(response).await?);
        let (mut answer, mut tokens) = (String::new(), 0);
        while let Some(event) = events.next().await? {
            if let Some(error) = event.error {
                bail!("Ollama stopped with an error: {}", clean(&error, 200));
            }
            if let Some(message) = event.message {
                answer.push_str(&message.content);
                tokens += 1;
                on_token(tokens);
            }
            if event.done {
                if event.done_reason.as_deref() == Some("length") {
                    bail!("the answer was cut off after {tokens} tokens");
                }
                return Ok(answer);
            }
        }
        bail!("Ollama closed the connection before the answer was complete")
    }
}

/// Turns an HTTP error into the message Ollama put in the body.
async fn checked(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body: Value = response.json().await.unwrap_or_default();
    let message = clean(body["error"].as_str().unwrap_or("no details"), 200);
    match status {
        StatusCode::NOT_FOUND => Err(anyhow!("Ollama does not have it: {message}")),
        _ => Err(anyhow!("Ollama answered {status}: {message}")),
    }
}

/// Reads newline delimited JSON from a streaming response.
struct Events {
    response: Response,
    buffer: Vec<u8>,
}

impl Events {
    const MAX_LINE: usize = 4 << 20;

    fn new(response: Response) -> Self {
        Events { response, buffer: Vec::new() }
    }

    async fn next(&mut self) -> Result<Option<Event>> {
        loop {
            if let Some(end) = memchr::memchr(b'\n', &self.buffer) {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                if line.trim_ascii().is_empty() {
                    continue;
                }
                return serde_json::from_slice(&line)
                    .context("unexpected answer from Ollama")
                    .map(Some);
            }
            if self.buffer.len() > Self::MAX_LINE {
                bail!("unexpected answer from Ollama");
            }
            match self.response.chunk().await.context("lost the connection to Ollama")? {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None if self.buffer.is_empty() => return Ok(None),
                None => self.buffer.push(b'\n'),
            }
        }
    }
}

/// Ollama treats a name without a tag as `:latest`.
fn with_tag(model: &str) -> String {
    let last = model.rsplit('/').next().unwrap_or(model);
    if last.contains(':') { model.to_owned() } else { format!("{model}:latest") }
}

/// Follows the rules of `OLLAMA_HOST`: scheme and port are optional. A server
/// that listens on every interface is reached through the local one.
fn endpoint(host: Option<&str>) -> Result<String> {
    let raw = host.map(|h| h.trim().trim_matches(['"', '\''])).unwrap_or_default();
    let (rest, port) = match raw.split_once("://") {
        Some(("http", rest)) => (rest, 80),
        Some((scheme, _)) => bail!("OLLAMA_HOST uses {scheme}, only http is supported"),
        None => (raw, DEFAULT_PORT),
    };
    let (address, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let (host, port) = match address.rsplit_once(':') {
        // An IPv6 address without a port ends in a bracket or has no brackets.
        Some((host, _)) if host.contains(':') && !host.ends_with(']') => (address, port),
        Some((host, given)) => (host, given.parse().context("OLLAMA_HOST has a malformed port")?),
        None => (address, port),
    };
    let host = match host.trim_matches(['[', ']']) {
        "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
        v6 if v6.contains(':') => format!("[{v6}]"),
        name => name.to_owned(),
    };
    let path = path.trim_end_matches('/');
    let slash = if path.is_empty() { "" } else { "/" };
    Ok(format!("http://{host}:{port}{slash}{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn hosts_are_read_like_ollama_does() {
        for (given, expected) in [
            (None, "http://127.0.0.1:11434"),
            (Some(""), "http://127.0.0.1:11434"),
            (Some("0.0.0.0"), "http://127.0.0.1:11434"),
            (Some("0.0.0.0:9999"), "http://127.0.0.1:9999"),
            (Some(":9999"), "http://127.0.0.1:9999"),
            (Some("gpu-box"), "http://gpu-box:11434"),
            (Some("http://gpu-box"), "http://gpu-box:80"),
            (Some("http://gpu-box:11434/"), "http://gpu-box:11434"),
            (Some("http://gpu-box:80/ollama/"), "http://gpu-box:80/ollama"),
            (Some("[::]:11434"), "http://127.0.0.1:11434"),
            (Some("[::1]:11434"), "http://[::1]:11434"),
        ] {
            assert_eq!(endpoint(given).unwrap(), expected, "{given:?}");
        }
        assert!(endpoint(Some("https://gpu-box")).is_err());
        assert!(endpoint(Some("host:port")).is_err());
    }

    #[test]
    fn a_missing_tag_means_latest() {
        assert_eq!(with_tag("gpt-oss"), "gpt-oss:latest");
        assert_eq!(with_tag("gemma4:e4b"), "gemma4:e4b");
        assert_eq!(with_tag("localhost:5000/team/model"), "localhost:5000/team/model:latest");
    }

    /// Answers one request with a fixed body, cut into small pieces.
    async fn serve(status: &'static str, body: &'static str) -> Ollama {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 8192];
            let _ = socket.read(&mut request).await;
            let head = format!(
                "HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            for piece in body.as_bytes().chunks(7) {
                socket.write_all(piece).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        Ollama::new(Some(&address)).unwrap()
    }

    #[tokio::test]
    async fn a_download_reports_progress_over_all_layers() {
        let ollama = serve(
            "200 OK",
            "{\"status\":\"pulling manifest\"}\n{\"status\":\"pulling a\",\"total\":100,\"completed\":40}\n{\"status\":\"pulling a\",\"total\":100,\"completed\":100}\n{\"status\":\"pulling b\",\"total\":10,\"completed\":10}\n{\"status\":\"success\"}\n",
        )
        .await;
        let mut steps = Vec::new();
        let mut on_step = |p: Progress| {
            steps.push((p.done, p.total));
            Ok(())
        };
        ollama.pull("m", &mut on_step).await.unwrap();
        assert_eq!(steps, [(40, 100), (100, 100), (110, 110)]);
    }

    #[tokio::test]
    async fn an_unknown_model_is_explained() {
        let body = "{\"status\":\"pulling manifest\"}\n{\"error\":\"pull model manifest: file does not exist\"}\n";
        let error = serve("200 OK", body).await.pull("nope", |_| Ok(())).await.unwrap_err();
        assert_eq!(error.to_string(), "There is no model called nope");
    }

    #[tokio::test]
    async fn a_download_can_be_stopped() {
        let body =
            "{\"status\":\"pulling a\",\"total\":100,\"completed\":1}\n{\"status\":\"success\"}\n";
        let result = serve("200 OK", body).await.pull("m", |_| bail!("too large")).await;
        assert_eq!(result.unwrap_err().to_string(), "too large");
    }

    #[tokio::test]
    async fn answers_are_streamed_and_errors_are_kept() {
        let chat = |messages| Chat {
            model: "m",
            context: 4096,
            thinking: Thinking::Off,
            max_tokens: 100,
            format: &Value::Null,
            messages,
        };
        let ollama = serve(
            "200 OK",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"a\\\"\"},\"done\":false}\n{\"message\":{\"role\":\"assistant\",\"content\":\":1}\"},\"done\":true,\"done_reason\":\"stop\"}\n",
        )
        .await;
        let mut tokens = 0;
        assert_eq!(ollama.chat(chat(&[]), |n| tokens = n).await.unwrap(), "{\"a\":1}");
        assert_eq!(tokens, 2);

        let missing = serve("404 Not Found", "{\"error\":\"model 'm' not found\"}").await;
        let error = missing.chat(chat(&[]), |_| ()).await.unwrap_err().to_string();
        assert!(error.contains("model 'm' not found"), "{error}");

        let cut = serve(
            "200 OK",
            "{\"message\":{\"content\":\"{\"},\"done\":true,\"done_reason\":\"length\"}\n",
        )
        .await;
        assert!(cut.chat(chat(&[]), |_| ()).await.unwrap_err().to_string().contains("cut off"));
    }

    #[tokio::test]
    async fn a_missing_server_comes_with_instructions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        drop(listener);
        let error = Ollama::new(Some(&address)).unwrap().version().await.unwrap_err();
        let failure = error.downcast_ref::<crate::fail::Failure>().expect("a readable failure");
        assert!(failure.what.contains("not running"));
        assert!(failure.fixes.iter().any(|f| f.contains("ollama serve")));
        assert_eq!(failure.exit, Exit::Ollama);
    }
}
