// Written by Thomas Conway
//! The public relay. A Worker answers browsers, and one Durable Object holds all
//! connections. What to do with a message is up to [`Hub`], the same one that
//! `cavalry relay` uses.
//!
//! Cloudflare puts the object to sleep while nobody talks. Connections survive
//! that, because everything the hub has to know about them is kept with them.

use std::cell::{Cell, RefCell};
use std::net::IpAddr;

use cavalry::crypto::Keyring;
use cavalry::protocol::{ToNode, ToRelay};
use cavalry::relay::Admission;
use cavalry::relay::core::{ConnectionId, Millis};
use cavalry::relay::hub::{Hub, Session, Step};
use cavalry::relay::pages::Page;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use worker::js_sys::{Date as JsDate, Function, Reflect};
use worker::wasm_bindgen::{self, JsCast, JsValue};
use worker::worker_sys::WebSocketRequestResponsePair;
use worker::{
    Cache, Context, Date, DurableObject, Env, Error, Method, Request, Response, ResponseBuilder,
    Result, ScheduledTime, SqlStorage, State, Stub, WebSocket, WebSocketIncomingMessage,
    WebSocketPair, durable_object, event,
};

/// Connections that nobody uses are looked for this often while others talk.
const TICK_EVERY: Millis = 1_000;

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
    let relay = env.durable_object("RELAY")?.get_by_name("public")?;
    if is_upgrade(&request)? {
        return relay.fetch_with_request(request).await;
    }
    match request.path().as_str() {
        "/stats" if request.method() == Method::Get => count(&request, &relay).await,
        path => show(&Page::find(request.method().as_ref(), path, || None)),
    }
}

/// The count, from the cache of this data center if it is a few seconds old.
async fn count(request: &Request, relay: &Stub) -> Result<Response> {
    let mut url = request.url()?;
    url.set_query(None);
    let cache = Cache::default();
    if let Some(cached) = cache.get(url.as_str(), false).await? {
        return Ok(cached);
    }
    let mut fresh = relay.fetch_with_str(url.as_str()).await?;
    cache.put(url.as_str(), fresh.cloned()?).await?;
    Ok(fresh)
}

fn is_upgrade(request: &Request) -> Result<bool> {
    let upgrade = request.headers().get("Upgrade")?;
    Ok(upgrade.is_some_and(|protocol| protocol.eq_ignore_ascii_case("websocket")))
}

fn show(page: &Page) -> Result<Response> {
    let mut answer = ResponseBuilder::new().with_status(page.status.0);
    answer = answer.with_header("Content-Type", page.kind)?;
    for (name, value) in page.headers {
        answer = answer.with_header(name, value)?;
    }
    Ok(answer.fixed(page.body.as_bytes().to_vec()))
}

#[durable_object]
pub struct Relay {
    state: State,
    hub: RefCell<Hub>,
    /// The alarm that was set since the last sleep.
    alarm: Cell<Option<Millis>>,
    ticked: Cell<Millis>,
}

impl DurableObject for Relay {
    fn new(state: State, _env: Env) -> Self {
        Relay::wake(state).expect("the storage of the relay can be read")
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        self.tick();
        if !is_upgrade(&request)? {
            let count = || self.hub.borrow_mut().report(now());
            return show(&Page::find("GET", &request.path(), count));
        }
        let address = request.headers().get("CF-Connecting-IP")?;
        let Some(address) = address.and_then(|text| text.parse::<IpAddr>().ok()) else {
            return show(&Page::error((400, "Bad Request")));
        };
        let opened = self.hub.borrow_mut().open(address, now()).map_err(failed)?;
        let Some((connection, challenge)) = opened else {
            return show(&Page::error((429, "Too Many Requests")));
        };
        let sockets = WebSocketPair::new()?;
        self.state.accept_websocket_with_tags(&sockets.server, &[&connection.to_string()]);
        self.keep(connection, &sockets.server)?;
        sockets.server.send_with_str(serde_json::to_string(&challenge)?)?;
        self.schedule().await?;
        Response::from_websocket(sockets.client)
    }

    async fn websocket_message(
        &self,
        socket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        self.tick();
        let Some(connection) = self.connection(&socket) else { return Ok(()) };
        let WebSocketIncomingMessage::String(text) = message else {
            return socket.close(Some(1003), Some("only text"));
        };
        let steps = self.hub.borrow_mut().receive(connection, &text, now());
        let is_welcome = |step: &Step| match step {
            Step::Send(to, ToNode::Welcome { .. }) => *to == connection,
            _ => false,
        };
        if steps.iter().any(is_welcome) {
            self.keep(connection, &socket)?;
        }
        self.carry_out(steps);
        self.schedule().await
    }

    async fn websocket_close(
        &self,
        socket: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        self.gone(&socket).await
    }

    async fn websocket_error(&self, socket: WebSocket, _error: Error) -> Result<()> {
        self.gone(&socket).await
    }

    async fn alarm(&self) -> Result<Response> {
        self.alarm.set(None);
        self.ticked.set(0);
        self.tick();
        self.schedule().await?;
        Response::empty()
    }
}

impl Relay {
    /// Starts for the first time, or after a sleep.
    fn wake(state: State) -> Result<Self> {
        let sql = state.storage().sql();
        sql.exec("CREATE TABLE IF NOT EXISTS saved (name TEXT PRIMARY KEY, value TEXT)", None)?;
        let seed: String = match load(&sql, "key")? {
            Some(seed) => seed,
            None => {
                let seed = Keyring::new_seed().map_err(failed)?;
                save(&sql, "key", &serde_json::to_string(&seed)?)?;
                seed
            }
        };
        let keys = Keyring::from_seed(&seed, None).map_err(failed)?;
        let hub = Hub::new(keys, Admission::Open, load(&sql, "stats")?.unwrap_or_default());

        // Cloudflare answers these without waking the relay.
        let ping = serde_json::to_string(&ToRelay::Ping)?;
        let pong = serde_json::to_string(&ToNode::Pong)?;
        state.set_websocket_auto_response(&WebSocketRequestResponsePair::new(&ping, &pong)?);

        let relay =
            Relay { state, hub: RefCell::new(hub), alarm: Cell::new(None), ticked: Cell::new(0) };
        for socket in relay.state.get_websockets() {
            let kept: Option<String> = socket.deserialize_attachment()?;
            let Some(kept) = kept else { continue };
            let session: Session = serde_json::from_str(&kept)?;
            let steps = relay.hub.borrow_mut().restore(session, now());
            relay.carry_out(steps);
        }
        Ok(relay)
    }

    /// Finds connections that went away without a word. Since Cloudflare answers
    /// the pings, it is also the one to ask when the last of them came.
    fn tick(&self) {
        if now().saturating_sub(self.ticked.get()) < TICK_EVERY {
            return;
        }
        self.ticked.set(now());
        for socket in self.state.get_websockets() {
            if let (Some(connection), Some(at)) = (self.connection(&socket), self.pinged(&socket)) {
                self.hub.borrow_mut().heard(connection, at);
            }
        }
        let steps = self.hub.borrow_mut().tick(now());
        self.carry_out(steps);
    }

    fn pinged(&self, socket: &WebSocket) -> Option<Millis> {
        let state: &JsValue = self.state.as_raw();
        let name = JsValue::from("getWebSocketAutoResponseTimestamp");
        let ask: Function = Reflect::get(state, &name).ok()?.dyn_into().ok()?;
        let socket: &JsValue = socket.as_ref();
        let time: JsDate = ask.call1(state, socket).ok()?.dyn_into().ok()?;
        Some(time.get_time() as Millis)
    }

    fn connection(&self, socket: &WebSocket) -> Option<ConnectionId> {
        self.state.get_tags(socket).first()?.parse().ok()
    }

    /// Notes with the socket who is on the other side.
    fn keep(&self, connection: ConnectionId, socket: &WebSocket) -> Result<()> {
        match self.hub.borrow().session(connection) {
            Some(session) => socket.serialize_attachment(serde_json::to_string(session)?),
            None => Ok(()),
        }
    }

    async fn gone(&self, socket: &WebSocket) -> Result<()> {
        if let Some(connection) = self.connection(socket) {
            let steps = self.hub.borrow_mut().leave(connection, now());
            self.carry_out(steps);
        }
        self.schedule().await
    }

    /// A socket that fails is reported on its own, so errors are no news here.
    fn carry_out(&self, steps: Vec<Step>) {
        let sockets =
            |connection: ConnectionId| self.state.get_websockets_with_tag(&connection.to_string());
        for step in steps {
            match step {
                Step::Send(connection, message) => {
                    let Ok(text) = serde_json::to_string(&message) else { continue };
                    for socket in sockets(connection) {
                        let _ = socket.send_with_str(&text);
                    }
                }
                Step::Close(connection) => {
                    for socket in sockets(connection) {
                        let _ = socket.serialize_attachment(None::<String>);
                        let _ = socket.close(Some(1000), None::<&str>);
                    }
                }
                Step::Tell(_) => {}
                Step::Save => {
                    if let Ok(stats) = serde_json::to_string(self.hub.borrow().stats()) {
                        let _ = save(&self.state.storage().sql(), "stats", &stats);
                    }
                }
            }
        }
    }

    /// Asks to be woken when something could be late.
    async fn schedule(&self) -> Result<()> {
        let Some(next) = self.hub.borrow().next_tick() else { return Ok(()) };
        if self.alarm.get().is_some_and(|alarm| alarm <= next) {
            return Ok(());
        }
        self.alarm.set(Some(next));
        let time = JsDate::new(&JsValue::from(next as f64));
        self.state.storage().set_alarm(ScheduledTime::new(time)).await
    }
}

fn now() -> Millis {
    Date::now().as_millis()
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::RustError(error.to_string())
}

#[derive(Deserialize)]
struct Row {
    value: String,
}

fn load<T: DeserializeOwned>(sql: &SqlStorage, name: &str) -> Result<Option<T>> {
    let found = sql.exec("SELECT value FROM saved WHERE name = ?", vec![name.into()])?;
    let rows: Vec<Row> = found.to_array()?;
    Ok(rows.first().map(|row| serde_json::from_str(&row.value)).transpose()?)
}

fn save(sql: &SqlStorage, name: &str, value: &str) -> Result<()> {
    sql.exec("INSERT OR REPLACE INTO saved VALUES (?, ?)", vec![name.into(), value.into()])?;
    Ok(())
}
