// Written by Thomas Conway
//! Messages from auto mode to the person, through a Telegram bot of their own.
//!
//! Telegram can read them, so they say what happened and never quote a log. They
//! are plain text, and names that strangers chose are left out.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc::{Sender, channel};
use tokio::time::{Instant, sleep};

use crate::home::write_private;
use crate::text::clean;

const API: &str = "https://api.telegram.org";
/// How long a message waits for a network that is down, for example by an attack.
const PATIENCE: Duration = Duration::from_secs(30 * 60);
/// More than this can only be old news.
const WAITING: usize = 50;

/// A bot and the chat it writes to.
#[derive(Clone, Serialize, Deserialize)]
pub struct Bot {
    token: String,
    pub name: String,
    chat: i64,
    /// For people who run a Bot API server of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api: Option<String>,
}

#[derive(Deserialize)]
struct Answer {
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    description: String,
    #[serde(default)]
    parameters: Parameters,
}

#[derive(Default, Deserialize)]
struct Parameters {
    retry_after: Option<u64>,
}

#[derive(Debug)]
enum Problem {
    /// Telegram said no. Trying again will not change that.
    Refused(String),
    Busy(Duration),
    /// Without the address, because the token is a part of it.
    Network(String),
}

impl From<Problem> for anyhow::Error {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Refused(why) => anyhow::anyhow!("Telegram says: {why}"),
            Problem::Busy(_) => anyhow::anyhow!("Telegram wants a pause"),
            Problem::Network(why) => anyhow::anyhow!("could not reach Telegram, {why}"),
        }
    }
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .tls_backend_preconfigured(crate::link::tls_config()?.as_ref().clone())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(40))
        .build()?)
}

/// The shape of a token, `123456:letters`. It becomes a part of an address.
fn is_token(text: &str) -> bool {
    text.split_once(':').is_some_and(|(id, key)| {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
            && (20..100).contains(&key.len())
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

impl Bot {
    /// Asks Telegram whose token this is.
    pub async fn find(token: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Me {
            username: String,
        }
        if !is_token(token) {
            bail!("that is not a bot token, it looks like 123456:ABC...");
        }
        let api = std::env::var("CAVALRY_TELEGRAM_API").ok();
        let mut bot = Bot { token: token.into(), name: String::new(), chat: 0, api };
        let me: Me = bot.call(&client()?, "getMe", json!({})).await?;
        bot.name = clean(&me.username, 64);
        Ok(bot)
    }

    pub fn load(path: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, serde_json::to_string_pretty(self)?.as_bytes())
    }

    /// Opens the chat with the bot. The code in it proves who opened it.
    pub fn link(&self, code: &str) -> String {
        format!("https://t.me/{}?start={code}", self.name)
    }

    /// Waits until someone opens [`Bot::link`]. Anybody can write to a bot, so
    /// every message without the code is ignored.
    pub async fn wait_for(&mut self, code: &str, limit: Duration) -> Result<()> {
        let (http, started) = (client()?, Instant::now());
        let mut offset = 0;
        while started.elapsed() < limit {
            let ask = json!({ "offset": offset, "timeout": 10, "allowed_updates": ["message"] });
            let updates: Vec<Value> = self.call(&http, "getUpdates", ask).await?;
            for update in &updates {
                offset = update["update_id"].as_i64().unwrap_or(offset) + 1;
                let message = &update["message"];
                if message["text"] == format!("/start {code}")
                    && let Some(chat) = message["chat"]["id"].as_i64()
                {
                    self.chat = chat;
                    // Tells Telegram that this one is done.
                    let done = json!({ "offset": offset, "timeout": 0 });
                    let _: Result<Value, _> = self.call(&http, "getUpdates", done).await;
                    return Ok(());
                }
            }
            sleep(Duration::from_millis(300)).await;
        }
        bail!("nobody opened the link in time")
    }

    /// Sends one message now.
    pub async fn send(&self, text: &str) -> Result<()> {
        Ok(self.message(&client()?, text).await?)
    }

    async fn message(&self, http: &Client, text: &str) -> Result<(), Problem> {
        let options = json!({ "is_disabled": true });
        let body = json!({ "chat_id": self.chat, "text": text, "link_preview_options": options });
        self.call::<Value>(http, "sendMessage", body).await.map(|_| ())
    }

    async fn call<T: DeserializeOwned>(
        &self,
        http: &Client,
        method: &str,
        body: Value,
    ) -> Result<T, Problem> {
        let network = |error: reqwest::Error| {
            let why = if error.is_timeout() { "it took too long" } else { "the network is down" };
            Problem::Network(why.into())
        };
        let url = format!("{}/bot{}/{method}", self.api.as_deref().unwrap_or(API), self.token);
        let answer = http.post(url).json(&body).send().await.map_err(network)?;
        let answer: Answer = answer.json().await.map_err(network)?;
        if let Some(seconds) = answer.parameters.retry_after {
            return Err(Problem::Busy(Duration::from_secs(seconds)));
        }
        if !answer.ok {
            return Err(Problem::Refused(clean(&answer.description, 200)));
        }
        serde_json::from_value(answer.result)
            .map_err(|_| Problem::Refused("something unexpected".into()))
    }

    /// Sends messages one after the other, without holding up anything else.
    pub fn start(self) -> Result<Messenger> {
        let http = client()?;
        let (sender, mut inbox) = channel::<String>(WAITING);
        tokio::spawn(async move {
            while let Some(text) = inbox.recv().await {
                self.deliver(&http, &text).await;
            }
        });
        Ok(Messenger(sender))
    }

    async fn deliver(&self, http: &Client, text: &str) {
        let started = Instant::now();
        let mut pause = Duration::from_secs(2);
        while started.elapsed() < PATIENCE {
            match self.message(http, text).await {
                Ok(()) | Err(Problem::Refused(_)) => return,
                Err(Problem::Busy(wait)) => sleep(wait.min(PATIENCE)).await,
                Err(Problem::Network(_)) => {
                    sleep(pause).await;
                    pause = (pause * 2).min(Duration::from_secs(60));
                }
            }
        }
    }
}

pub struct Messenger(Sender<String>);

impl Messenger {
    pub fn tell(&self, text: String) {
        let _ = self.0.try_send(text);
    }
}

/// Turns a stream of incidents into a message now and then. A busy public swarm
/// would fill the phone otherwise.
#[derive(Default)]
pub struct Digest {
    last: Option<Instant>,
    unsaid: usize,
}

impl Digest {
    const EVERY: Duration = Duration::from_secs(10 * 60);

    /// Returns how many came before this one without a message, or `None` if it
    /// is too early for the next message.
    pub fn add(&mut self, now: Instant) -> Option<usize> {
        if self.last.is_some_and(|last| now - last < Self::EVERY) {
            self.unsaid += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.unsaid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const TOKEN: &str = "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// Answers like Telegram, and keeps what it was asked.
    async fn telegram(answers: Vec<Value>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            for answer in answers {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                // The body is JSON and arrives last.
                while !request.ends_with(b"}") {
                    let mut part = [0; 4096];
                    let size = stream.read(&mut part).await.unwrap();
                    request.extend_from_slice(&part[..size]);
                }
                seen.lock().unwrap().push(String::from_utf8(request).unwrap());
                let body = answer.to_string();
                let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close";
                let text = format!("{head}\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                stream.write_all(text.as_bytes()).await.unwrap();
            }
        });
        (address, asked)
    }

    fn bot(api: String) -> Bot {
        Bot { token: TOKEN.into(), name: "my_bot".into(), chat: 7, api: Some(api) }
    }

    #[tokio::test]
    async fn only_the_person_with_the_code_gets_messages() {
        let message = |id: i64, chat: i64, text: &str| json!({ "update_id": id, "message": { "text": text, "chat": { "id": chat } } });
        let strangers =
            json!([message(1, 66, "/start"), message(2, 66, "/start guess"), {"update_id": 3}]);
        let (api, asked) = telegram(vec![
            json!({ "ok": true, "result": strangers }),
            json!({ "ok": true, "result": [message(4, 42, "/start c0de")] }),
            json!({ "ok": true, "result": [] }),
        ])
        .await;
        let mut bot = bot(api);
        bot.wait_for("c0de", Duration::from_secs(20)).await.unwrap();
        assert_eq!(bot.chat, 42);
        assert!(asked.lock().unwrap()[1].contains("\"offset\":4"), "old messages are done");
    }

    #[tokio::test]
    async fn a_message_arrives_after_a_pause_and_errors_hide_the_token() {
        let (api, asked) = telegram(vec![
            json!({ "ok": false, "description": "Too Many Requests", "parameters": { "retry_after": 0 } }),
            json!({ "ok": true, "result": {} }),
            json!({ "ok": false, "description": "Unauthorized" }),
        ])
        .await;
        let bot = bot(api);
        bot.deliver(&client().unwrap(), "web-01 is under attack").await;
        assert!(asked.lock().unwrap()[1].contains("\"text\":\"web-01 is under attack\""));
        let refused = bot.send("hello").await.unwrap_err().to_string();
        assert!(refused.contains("Unauthorized"), "{refused}");
        let offline = self::bot("http://127.0.0.1:1".into()).send("hello").await.unwrap_err();
        assert!(!format!("{offline:?}").contains(TOKEN), "{offline:?}");
    }

    #[test]
    fn tokens_have_a_shape() {
        assert!(is_token(TOKEN));
        for odd in [
            "",
            "123456",
            "x:AAAAAAAAAAAAAAAAAAAAAAAA",
            "1:short",
            "1:AAAAAAAAAAAAAAAAAAAAAAA/../x",
        ] {
            assert!(!is_token(odd), "{odd}");
        }
    }

    #[test]
    fn many_incidents_become_few_messages() {
        let (mut digest, now) = (Digest::default(), Instant::now());
        assert_eq!(digest.add(now), Some(0));
        assert_eq!((digest.add(now), digest.add(now)), (None, None));
        assert_eq!(digest.add(now + Digest::EVERY), Some(2));
    }
}
