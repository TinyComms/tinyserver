//! One live socket: `ready`, the replay, then events, presence, and calls until something
//! closes it.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use db::{Caller, CommunityError, SessionError};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, MissedTickBehavior};

use super::call::{Access, Moves, Reason, Refused, Session};
use super::frame::{Audience, DirectReady, Event, Incoming, Me as MeFrame, Out, RingReady};
use super::hub::{access, Hub, Joined, Slot};
use super::presence::{self, State};
use super::ring::{RING_BURST, RING_EVERY};

/// Why the server closed a socket. The code and reason are in `docs/calls.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Close {
    Idle,
    SessionEnded,
    Resync,
    Removed,
    Replaced,
    SlowDown,
    Restart,
    Unavailable,
    TextOnly,
    TooBig,
    /// The operator took the community offline.
    Suspended,
}

impl Close {
    fn frame(self) -> CloseFrame {
        let (code, reason) = match self {
            Self::Idle => (4000, "idle"),
            Self::SessionEnded => (4001, "session_ended"),
            Self::Resync => (4002, "resync"),
            Self::Removed => (4003, "removed"),
            Self::Replaced => (4008, "replaced"),
            Self::SlowDown => (4029, "slow_down"),
            Self::Restart => (1012, "restart"),
            Self::Unavailable => (1011, "unavailable"),
            Self::TextOnly => (1003, "text_only"),
            Self::TooBig => (1009, "too_big"),
            Self::Suspended => (4010, "suspended"),
        };
        CloseFrame {
            code,
            reason: reason.into(),
        }
    }
}

/// How a socket ends: with a close frame, or with the peer already gone.
enum End {
    Close(Close),
    Gone,
}

type Step = Result<(), End>;

pub(crate) struct Me {
    pub token: String,
    /// The signed-in device this socket belongs to.
    pub session: Session,
    pub user_id: String,
    pub role: String,
    /// Server-wide permissions, re-read with the session.
    pub permissions: i64,
    /// Empty for a person. A bot carries the scopes it was granted.
    pub scopes: Vec<String>,
}

impl Me {
    fn is_bot(&self) -> bool {
        self.role == "bot"
    }

    fn allows(&self, scope: &str) -> bool {
        self.scopes.iter().any(|have| have == scope)
    }

    /// A person sees the snapshot. A bot sees it only with that scope.
    fn snapshot<'a, T>(&self, items: &'a [T], scope: &str) -> &'a [T] {
        if self.is_bot() && !self.allows(scope) {
            &[]
        } else {
            items
        }
    }

    fn caller(&self) -> Caller {
        Caller {
            user_id: self.user_id.clone(),
            role: self.role.clone(),
            scopes: self.scopes.clone(),
        }
    }

    fn update(&mut self, identity: db::Identity) {
        self.role = identity.role;
        self.permissions = identity.permissions;
    }
    /// Bots receive only room and member topics covered by their explicit scopes.
    fn sees_topic(&self, topic: &str) -> bool {
        if !self.is_bot() {
            return true;
        }
        if topic.starts_with("room.") {
            return self.allows("rooms.read");
        }
        if topic.starts_with("member.") {
            return self.allows("members.read");
        }
        false
    }

    fn sees_durable(&self, event: &Event) -> bool {
        if self.is_bot() {
            return matches!(event.audience, Audience::Everyone) && self.sees_topic(&event.topic);
        }
        match event.audience {
            Audience::Users => event.users.iter().any(|id| id == &self.user_id),
            other => other.admits(self.permissions),
        }
    }

    /// Bots may receive member presence and public call occupancy, never signaling or messages.
    fn sees_ephemeral(&self, frame: &str) -> bool {
        let Some(kind) = frame_kind(frame) else {
            return !self.is_bot();
        };
        if !self.is_bot() {
            return true;
        }
        if kind.starts_with("room.") || matches!(kind, "call.joined" | "call.left" | "call.state") {
            return self.allows("rooms.read");
        }
        if kind.starts_with("member.") || kind == "presence" {
            return self.allows("members.read");
        }
        false
    }
}

/// The leading `"type"` of a frame this process serialises. Anything else is left alone.
fn frame_kind(frame: &str) -> Option<&str> {
    frame
        .strip_prefix("{\"type\":\"")
        .and_then(|rest| rest.split('"').next())
        .filter(|kind| !kind.is_empty())
}

/// Client frames that change a call. A bot cannot send them.
fn changes_call(kind: &str) -> bool {
    kind.starts_with("call.")
}

/// A request that succeeded.
enum Done {
    /// Sent as `ok`.
    Ok,
    /// Sent as `call.answer`.
    Answer(sfu::Answer),
}

/// What a request gets back: `ok` or `call.answer`, or `error` with this code.
type Answer = Result<Done, &'static str>;

pub(crate) async fn run(
    hub: Arc<Hub>,
    mut socket: WebSocket,
    slot: Slot,
    mut me: Me,
    since: Option<i64>,
    features: HashSet<String>,
) {
    let joined = hub.join(&me.user_id, me.is_bot(), features);
    let conn = joined.conn;
    tracing::info!(user_id = %me.user_id, conn, "live socket opened");
    if !me.is_bot() {
        hub.saw(&me.user_id);
    }
    let end = serve(&hub, &mut socket, &mut me, since, joined).await;
    let reason = match end {
        End::Close(Close::Removed) => Some(Reason::Removed),
        End::Close(Close::SessionEnded) => Some(Reason::SessionEnded),
        _ => None,
    };
    if let End::Close(close) = end {
        tracing::info!(user_id = %me.user_id, conn, ?close, "live socket closed");
        let frame = Message::Close(Some(close.frame()));
        let _ = tokio::time::timeout(Duration::from_secs(1), socket.send(frame)).await;
    } else {
        tracing::info!(user_id = %me.user_id, conn, "live socket gone");
    }
    hub.hang_up(&me.user_id, conn, reason);
    hub.leave(&me.user_id, conn);
    if !me.is_bot() {
        hub.saw(&me.user_id);
    }
    drop(slot);
}

async fn serve(
    hub: &Hub,
    socket: &mut WebSocket,
    me: &mut Me,
    since: Option<i64>,
    joined: Joined,
) -> End {
    let Joined {
        conn,
        mut kicked,
        mut presence,
        mut direct,
        mut proofs,
        online,
        calls,
        ring,
        direct_call,
        group_calls,
    } = joined;
    // Subscribed before the outbox is read, so nothing falls between the replay and the stream.
    let mut events = hub.events.subscribe();
    let mut stop = hub.stopping();
    let limits = hub.limits;

    let bounds = match db::outbox_bounds(&hub.pool).await {
        Ok(bounds) => bounds,
        Err(error) => {
            tracing::warn!(%error, "outbox read failed");
            return End::Close(Close::Unavailable);
        }
    };
    let mut last = match since {
        Some(since) if since < bounds.pruned_through || since > bounds.head => {
            return resync(hub, socket).await;
        }
        Some(since) => since,
        None => bounds.head,
    };
    let online_frame = me.snapshot(&online, "members.read");
    let calls_frame = me.snapshot(&calls, "rooms.read");
    let ready = Out::Ready {
        seq: last,
        me: MeFrame {
            user_id: &me.user_id,
            role: &me.role,
        },
        online: online_frame,
        calls: calls_frame,
        ring: ring.as_ref().map(|ring| RingReady {
            direct_id: &ring.direct_id,
            ring_id: &ring.ring_id,
            caller_id: &ring.caller_id,
            callee_id: &ring.callee_id,
            accepted: ring.accepted,
        }),
        direct_call: direct_call.as_ref().map(|call| DirectReady {
            direct_id: &call.direct_id,
            ring_id: &call.ring_id,
            participants: &call.participants,
        }),
        group_calls: if me.is_bot() { &[] } else { &group_calls },
    };
    if let Err(end) = send(hub, socket, ready.text()).await {
        return end;
    }
    if since.is_some() {
        let rows = match db::outbox_after(&hub.pool, last, limits.replay_max + 1).await {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error, "outbox replay failed");
                return End::Close(Close::Unavailable);
            }
        };
        if rows.len() as i64 > limits.replay_max {
            return resync(hub, socket).await;
        }
        for row in rows {
            last = row.seq;
            if let Err(end) = deliver(hub, socket, me, &Event::from_row(row)).await {
                return end;
            }
        }
    }
    if let Err(end) = regain_seat(hub, socket, me, conn).await {
        return end;
    }

    let mut seen = Instant::now();
    let mut recheck = tokio::time::interval_at(Instant::now() + limits.recheck, limits.recheck);
    recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut bucket = Bucket::new(limits.messages_per_second, limits.message_burst);
    let mut moves = Moves::new(limits.call_move_burst, limits.call_move_every);
    let mut offers = Moves::new(limits.call_move_burst, limits.call_move_every);
    let mut watches = Moves::new(limits.call_watch_burst, limits.call_watch_every);
    let mut rekeys = Moves::new(limits.e2ee_rekey_burst, limits.e2ee_rekey_every);
    let mut rings = Moves::new(RING_BURST, RING_EVERY);
    let mut presence_sets = Moves::new(limits.presence_burst, limits.presence_every);
    let mut typings = Moves::new(limits.typing_burst, limits.typing_every);
    let mut asking = Asking {
        conn,
        bucket: &mut bucket,
        moves: &mut moves,
        offers: &mut offers,
        watches: &mut watches,
        rekeys: &mut rekeys,
        rings: &mut rings,
        presence: &mut presence_sets,
        typing: &mut typings,
    };
    let mut proving = Vec::new();

    loop {
        let step = tokio::select! {
            close = &mut kicked => Err(End::Close(close.unwrap_or(Close::Replaced))),
            () = stopped(&mut stop) => Err(End::Close(Close::Restart)),
            event = events.recv() => match event {
                Ok(event) if event.seq <= last => Ok(()),
                Ok(event) => {
                    last = event.seq;
                    deliver(hub, socket, me, &event).await
                }
                Err(RecvError::Lagged(_)) => return resync(hub, socket).await,
                Err(RecvError::Closed) => Err(End::Close(Close::Restart)),
            },
            frame = presence.recv() => match frame {
                Ok(frame) => send_visible(hub, socket, me, frame.as_ref()).await,
                Err(RecvError::Lagged(_)) => return resync(hub, socket).await,
                Err(RecvError::Closed) => Err(End::Close(Close::Restart)),
            },
            Some(frame) = direct.recv() => send_visible(hub, socket, me, frame.as_ref()).await,
            Some(proof) = proofs.recv() => {
                proving.push(proof);
                send_message(hub, socket, Message::Ping(Default::default())).await
            }
            message = socket.recv() => {
                seen = Instant::now();
                // Only this: anything else may have left the client before the link went.
                if matches!(message, Some(Ok(Message::Pong(_)))) {
                    for proof in proving.drain(..) {
                        let _ = proof.send(());
                    }
                }
                receive(hub, socket, me, &mut asking, message).await
            }
            () = tokio::time::sleep_until(seen + limits.idle) => Err(End::Close(Close::Idle)),
            _ = recheck.tick() => {
                if hub.operator.current().await.mode == db::Mode::Offline {
                    Err(End::Close(Close::Suspended))
                } else {
                    if !me.is_bot() { hub.saw(&me.user_id); }
                    check(hub, me).await
                }
            }
        };
        if let Err(end) = step {
            return end;
        }
    }
}

/// Takes the seat this device holds, and sends what it missed. Done here, once the socket has
/// sent `ready` and the replay, so one that fails first takes nothing from the seat, and before
/// the socket reads a frame, so a `call.e2ee` from the client finds the seat decided.
///
/// A device can have two sockets for good reasons. If the seat's socket has not closed, it may be
/// half-open, with the client already here, or it may be a call working in another instance. Only
/// the client can tell, and any client answers a WebSocket ping, so that socket is asked. If it
/// answers it keeps the seat. If not, or it closes, the seat moves here and it gets `4008`.
async fn regain_seat(hub: &Hub, socket: &mut WebSocket, me: &mut Me, conn: u64) -> Step {
    if !hub.seated(&me.user_id, me.session) {
        return Ok(());
    }
    // A sign-out from before this socket's cursor is in no event it will read. One from after is.
    check(hub, me).await?;
    let from = match hub.challenge(&me.user_id, me.session) {
        Some((from, answered)) => {
            if matches!(
                tokio::time::timeout(hub.limits.seat_proof, answered).await,
                Ok(Ok(()))
            ) {
                hub.kept(&me.user_id, from);
                return Ok(());
            }
            Some(from)
        }
        None => None,
    };
    for frame in hub.regain(&me.user_id, me.session, conn, from) {
        send(hub, socket, frame.to_string()).await?;
    }
    hub.delivered(&me.user_id, conn);
    Ok(())
}

/// Resolves once the hub is closing, including when it already was.
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

async fn resync(hub: &Hub, socket: &mut WebSocket) -> End {
    match send(hub, socket, Out::Resync.text()).await {
        Ok(()) => End::Close(Close::Resync),
        Err(end) => end,
    }
}

/// Sends one durable event if this socket may see it, and acts on events about this person.
async fn deliver(hub: &Hub, socket: &mut WebSocket, me: &mut Me, event: &Event) -> Step {
    let mine = event.subject.as_deref() == Some(me.user_id.as_str());
    if me.sees_durable(event) {
        if let Some(frame) = &event.frame {
            send(hub, socket, frame.clone()).await?;
        }
    }
    match event.topic.as_str() {
        "member.removed" | "member.banned" if mine => Err(End::Close(Close::Removed)),
        "member.role" | "member.roles" if mine => check(hub, me).await,
        // A role this person may hold changed what they may see.
        "role.updated" | "role.deleted" => check(hub, me).await,
        "session.ended" if mine => check(hub, me).await,
        _ => Ok(()),
    }
}

/// Re-reads the session. A database error keeps the socket; the next check tries again.
/// A bot token is checked with `authenticate_bot`, and its scopes are refreshed.
async fn check(hub: &Hub, me: &mut Me) -> Step {
    if me.is_bot() {
        return match db::authenticate_bot(&hub.pool, &me.token).await {
            Ok(bot) => {
                me.scopes = bot.scopes;
                Ok(())
            }
            Err(SessionError::Unauthorized) => Err(End::Close(Close::SessionEnded)),
            Err(SessionError::Database(error)) => {
                tracing::warn!(%error, "live session check failed");
                Ok(())
            }
        };
    }
    match db::current_session(&hub.pool, &me.token).await {
        Ok(identity) => {
            me.update(identity);
            Ok(())
        }
        Err(SessionError::Unauthorized) => Err(End::Close(Close::SessionEnded)),
        Err(SessionError::Database(error)) => {
            tracing::warn!(%error, "live session check failed");
            Ok(())
        }
    }
}

/// Per-socket state for client requests.
struct Asking<'a> {
    conn: u64,
    bucket: &'a mut Bucket,
    moves: &'a mut Moves,
    /// Camera and share renegotiation must not stop a caller leaving or joining.
    offers: &'a mut Moves,
    /// `call.watch` updates. Separate and more generous than joins/offers.
    watches: &'a mut Moves,
    /// End-to-end encryption key packages and `invalid`s.
    rekeys: &'a mut Moves,
    /// Ring, accept, decline, and cancel. Separate from joins and leaves.
    rings: &'a mut Moves,
    /// `presence.set`. Its own small rate.
    presence: &'a mut Moves,
    /// `typing`. Each frame is a database round trip and a fan-out to a conversation.
    typing: &'a mut Moves,
}

async fn receive(
    hub: &Hub,
    socket: &mut WebSocket,
    me: &mut Me,
    asking: &mut Asking<'_>,
    message: Option<Result<Message, axum::Error>>,
) -> Step {
    let message = match message {
        None => return Err(End::Gone),
        Some(Ok(message)) => message,
        Some(Err(error)) => {
            if is_too_big(&error) {
                frame_refused(&me.user_id, asking.conn, "bad_frame");
                return Err(End::Close(Close::TooBig));
            }
            return Err(End::Gone);
        }
    };
    let text = match message {
        Message::Text(text) => text,
        Message::Binary(_) => return Err(End::Close(Close::TextOnly)),
        Message::Ping(_) | Message::Pong(_) => return Ok(()),
        Message::Close(_) => return Err(End::Gone),
    };
    match asking.bucket.take() {
        Take::Allowed => {}
        Take::Warn => {
            let warning = Out::Error {
                reference: None,
                code: "slow_down",
            };
            return send(hub, socket, warning.text()).await;
        }
        Take::Dropped => return Ok(()),
        Take::Exceeded => {
            frame_refused(&me.user_id, asking.conn, "slow_down");
            return Err(End::Close(Close::SlowDown));
        }
    }
    let Some(incoming) = Incoming::parse(text.as_str()) else {
        frame_refused(&me.user_id, asking.conn, "bad_frame");
        let reply = Out::Error {
            reference: None,
            code: "bad_frame",
        };
        return send(hub, socket, reply.text()).await;
    };
    if me.is_bot() && changes_call(&incoming.kind) {
        frame_refused(&me.user_id, asking.conn, "forbidden");
        let reply = Out::Error {
            reference: incoming.reference.as_ref(),
            code: "forbidden",
        };
        return send(hub, socket, reply.text()).await;
    }
    if !crate::operator::read_only_frame_allowed(&incoming.kind)
        && hub.operator.current().await.mode != db::Mode::Normal
    {
        frame_refused(&me.user_id, asking.conn, "read_only");
        let reply = Out::Error {
            reference: incoming.reference.as_ref(),
            code: "read_only",
        };
        return send(hub, socket, reply.text()).await;
    }
    let room_id = incoming.room_id.as_deref();
    let direct_id = incoming.direct_id.as_deref();
    let group_id = incoming.group_id.as_deref();
    let sdp = incoming.sdp.as_deref();
    let e2ee = incoming.e2ee_version() >= u64::from(super::e2ee::VERSION);
    let answer = match incoming.kind.as_str() {
        "ping" => return send(hub, socket, Out::Pong.text()).await,
        // Answered only when refused: the frames it causes are the answer.
        "call.e2ee" => match call_e2ee(hub, me, asking, &incoming) {
            Ok(()) => return Ok(()),
            Err(code) => Err(code),
        },
        "call.join" => {
            let joined =
                call_join(hub, me, asking, room_id, direct_id, group_id, sdp, e2ee).await?;
            // Only a successful media join starts a new offer budget. The socket's
            // join/leave budget still bounds how often this can happen.
            if matches!(joined, Ok(Done::Answer(_))) {
                *asking.offers = Moves::new(hub.limits.call_move_burst, hub.limits.call_move_every);
            }
            joined
        }
        "call.ring" => call_ring(hub, me, asking, direct_id).await?,
        "call.accept" => call_accept(hub, me, asking, direct_id).await?,
        "call.decline" => call_decline(hub, me, asking, direct_id).await?,
        "call.cancel" => call_cancel(hub, me, asking, direct_id).await?,
        "call.group.start" => {
            call_group_start(hub, me, asking, group_id, incoming.from_direct.clone()).await?
        }
        "call.group.ring" => {
            call_group_ring(
                hub,
                me,
                asking,
                group_id,
                incoming.call_id.as_deref(),
                incoming.user_ids.as_deref(),
            )
            .await?
        }
        "call.group.unring" => {
            call_group_unring(
                hub,
                me,
                asking,
                group_id,
                incoming.call_id.as_deref(),
                incoming.user_ids.as_deref(),
            )
            .await?
        }
        "call.group.decline" => {
            call_group_decline(hub, me, asking, group_id, incoming.call_id.as_deref()).await?
        }
        "call.leave" => call_leave(
            hub,
            me,
            asking,
            direct_id,
            incoming.ring_id.as_deref(),
            group_id,
            incoming.call_id.as_deref(),
        ),
        "call.kick" => call_kick(hub, me, room_id, incoming.user_id.as_deref()).await?,
        "call.moderate" => call_moderate(hub, me, &incoming).await?,
        "call.move" => call_move(hub, me, room_id, incoming.user_id.as_deref()).await?,
        "call.share_end" => call_share_end(hub, me, room_id).await?,
        "call.offer" => call_offer(hub, me, asking, sdp).await,
        "call.state" => call_state(hub, me, &incoming),
        "call.quality" => call_quality(
            hub,
            me,
            incoming.video.as_ref().and_then(serde_json::Value::as_str),
        ),
        "call.watch" => call_watch(hub, me, asking, incoming.video.as_ref()).await,
        "typing" => typing(hub, me, asking, incoming.conversation_id.as_deref()).await,
        "presence.set" => presence_set(hub, me, asking, &incoming),
        _ => Err("unknown_type"),
    };
    let reference = incoming.reference.as_ref();
    let reply = match &answer {
        Ok(Done::Ok) => Out::Ok { reference },
        Ok(Done::Answer(answer)) => Out::CallAnswer {
            reference,
            call_id: &answer.call_id,
            sdp: &answer.sdp,
        },
        Err(code) => {
            note_refusal(
                me,
                asking.conn,
                &incoming.kind,
                hub.call_of(&me.user_id).as_deref(),
                code,
            );
            Out::Error { reference, code }
        }
    };
    send(hub, socket, reply.text()).await
}

fn frame_refused(user_id: &str, conn: u64, reason: &'static str) {
    tracing::warn!(user_id, conn, reason, "frame refused");
}

fn note_refusal(me: &Me, conn: u64, kind: &str, call_id: Option<&str>, code: &'static str) {
    const CALL: &[&str] = &[
        "bad_sdp",
        "share_taken",
        "not_found",
        "slow_down",
        "media_unavailable",
    ];
    if kind.starts_with("call.") && CALL.contains(&code) {
        let call_id = call_id.unwrap_or("");
        tracing::warn!(call_id, reason = code, "call refused");
        return;
    }
    if matches!(
        code,
        "bad_frame" | "forbidden" | "unknown_type" | "slow_down"
    ) {
        frame_refused(&me.user_id, conn, code);
    }
}

/// Relays typing to the other people in the conversation. The frame is not stored. Each one
/// is a database round trip and a fan-out, so `typing` has a rate of its own: a released
/// client sends one every 8 s at most and never meets it.
async fn typing(
    hub: &Hub,
    me: &Me,
    asking: &mut Asking<'_>,
    conversation_id: Option<&str>,
) -> Answer {
    let Some(conversation_id) = conversation_id else {
        return Err("bad_frame");
    };
    if !asking.typing.take() {
        return Err("slow_down");
    }
    match db::typing_recipients(&hub.pool, &me.caller(), conversation_id).await {
        Ok(ids) => {
            let frame = serde_json::json!({
                "type": "typing",
                "conversation_id": conversation_id,
                "user_id": &me.user_id,
            });
            hub.relay(&ids, &frame.to_string());
            Ok(Done::Ok)
        }
        Err(error) => Err(typing_code(&error)),
    }
}

/// Sets the person's availability and short status text, and tells everyone as the presence
/// frame already does. The same audience as today's online and offline, and nothing about
/// delivery changes. Bots have no presence. The text is checked before anything is stored.
fn presence_set(hub: &Hub, me: &Me, asking: &mut Asking<'_>, incoming: &Incoming) -> Answer {
    if me.is_bot() {
        return Err("forbidden");
    }
    let Some(state) = incoming.state.as_deref().and_then(State::parse) else {
        return Err("bad_frame");
    };
    let text = match incoming.text.as_deref() {
        Some(raw) => presence::check_text(raw)?,
        None => None,
    };
    if !asking.presence.take() {
        return Err("slow_down");
    }
    hub.set_presence(&me.user_id, state, text)?;
    Ok(Done::Ok)
}

fn typing_code(error: &db::MessageError) -> &'static str {
    match error {
        db::MessageError::NotFound => "not_found",
        db::MessageError::Forbidden | db::MessageError::Banned | db::MessageError::Hierarchy => {
            "forbidden"
        }
        db::MessageError::Invalid => "bad_frame",
        db::MessageError::TooLarge | db::MessageError::UnsupportedMedia => "bad_frame",
        db::MessageError::Scanning | db::MessageError::Blocked => "forbidden",
        db::MessageError::Unavailable => "unavailable",
        db::MessageError::Store(error) => {
            tracing::warn!(%error, "typing check failed");
            "unavailable"
        }
        db::MessageError::Database(error) => {
            tracing::warn!(%error, "typing check failed");
            "unavailable"
        }
        // The errors of encrypted groups and posts. A typing frame is neither.
        _ => "bad_frame",
    }
}

/// Re-reads the session before a call request. An ended session closes the socket.
async fn fresh(hub: &Hub, me: &mut Me) -> Result<Answer, End> {
    match db::current_session(&hub.pool, &me.token).await {
        Ok(identity) => {
            me.update(identity);
            Ok(Ok(Done::Ok))
        }
        Err(SessionError::Unauthorized) => Err(End::Close(Close::SessionEnded)),
        Err(SessionError::Database(error)) => {
            tracing::warn!(%error, "live session check failed");
            Ok(Err("unavailable"))
        }
    }
}

async fn room_exists(hub: &Hub, me: &Me, room_id: &str) -> Answer {
    match db::room_exists(&hub.pool, &me.caller(), room_id).await {
        Ok(true) => Ok(Done::Ok),
        Ok(false) => Err("not_found"),
        Err(error) => {
            tracing::warn!(%error, "room check failed");
            Err("unavailable")
        }
    }
}

/// What the person may do in the room's call. A room they cannot see is `not_found`, no
/// connect is `forbidden`, a timeout is `timed_out`.
async fn call_access(
    hub: &Hub,
    user_id: &str,
    room_id: &str,
) -> Result<db::CallAccess, &'static str> {
    match db::call_access(&hub.pool, user_id, room_id).await {
        Ok(Some(found)) if found.timed_out => Err("timed_out"),
        Ok(Some(found)) if !db::perm::has(found.permissions, db::perm::CONNECT) => Err("forbidden"),
        Ok(Some(found)) => Ok(found),
        Ok(None) => Err("not_found"),
        Err(error) => {
            tracing::warn!(%error, "call access check failed");
            Err("unavailable")
        }
    }
}

/// A private call's media key (direct `d:` or group `g:`). Moderation of that seat is
/// `not_found` and writes no audit.
fn private_media(room_id: &str) -> bool {
    super::call::is_private_room(room_id)
}

/// The caller is a current unbanned, non-timed-out member of `group_id`. Returns the group's
/// current unbanned member ids in join order.
async fn group_open(
    hub: &Hub,
    group_id: &str,
    user_id: &str,
) -> Result<db::GroupCallMembers, &'static str> {
    match db::group_call_access(&hub.pool, group_id, user_id).await {
        Ok(Some(group)) => {
            group.check_caller()?;
            Ok(group)
        }
        Ok(None) => Err("not_found"),
        Err(error) => {
            tracing::warn!(%error, "group check failed");
            Err("unavailable")
        }
    }
}

/// Both people of `direct_id` are current members, neither is banned, and neither is timed out.
async fn direct_open(hub: &Hub, direct_id: &str, user_id: &str) -> Result<(), &'static str> {
    match db::direct_parties(&hub.pool, direct_id, user_id).await {
        Ok(Some(parties)) => parties.open_to(user_id),
        Ok(None) => Err("not_found"),
        Err(error) => {
            tracing::warn!(%error, "direct check failed");
            Err("unavailable")
        }
    }
}

/// The other person of an open direct.
async fn direct_peer(hub: &Hub, direct_id: &str, user_id: &str) -> Result<String, &'static str> {
    match db::direct_parties(&hub.pool, direct_id, user_id).await {
        Ok(Some(parties)) => {
            parties.open_to(user_id)?;
            parties
                .peer_of(user_id)
                .map(str::to_string)
                .ok_or("not_found")
        }
        Ok(None) => Err("not_found"),
        Err(error) => {
            tracing::warn!(%error, "direct check failed");
            Err("unavailable")
        }
    }
}

async fn call_ring(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    direct_id: Option<&str>,
) -> Result<Answer, End> {
    let Some(direct_id) = direct_id else {
        return Ok(Err("bad_frame"));
    };
    if !asking.rings.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    let peer = match direct_peer(hub, direct_id, &me.user_id).await {
        Ok(peer) => peer,
        Err(code) => return Ok(Err(code)),
    };
    match hub.start_ring(direct_id, &me.user_id, &peer) {
        Ok(()) => Ok(Ok(Done::Ok)),
        Err(code) => Ok(Err(code)),
    }
}

async fn call_accept(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    direct_id: Option<&str>,
) -> Result<Answer, End> {
    ring_reply(hub, me, asking, direct_id, Hub::accept_ring).await
}

async fn call_decline(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    direct_id: Option<&str>,
) -> Result<Answer, End> {
    ring_reply(hub, me, asking, direct_id, Hub::decline_ring).await
}

async fn call_cancel(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    direct_id: Option<&str>,
) -> Result<Answer, End> {
    ring_reply(hub, me, asking, direct_id, Hub::cancel_ring).await
}

async fn ring_reply(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    direct_id: Option<&str>,
    act: fn(&Hub, &str, &str) -> Result<(), &'static str>,
) -> Result<Answer, End> {
    let Some(direct_id) = direct_id else {
        return Ok(Err("bad_frame"));
    };
    if !asking.rings.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if let Err(code) = direct_open(hub, direct_id, &me.user_id).await {
        return Ok(Err(code));
    }
    match act(hub, direct_id, &me.user_id) {
        Ok(()) => Ok(Ok(Done::Ok)),
        Err(code) => Ok(Err(code)),
    }
}

async fn call_group_start(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    group_id: Option<&str>,
    from_direct: Option<super::group_call::FromDirect>,
) -> Result<Answer, End> {
    let Some(group_id) = group_id else {
        return Ok(Err("bad_frame"));
    };
    if !asking.rings.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    let group = match group_open(hub, group_id, &me.user_id).await {
        Ok(group) => group,
        Err(code) => return Ok(Err(code)),
    };
    match hub.start_group_call(
        group_id,
        &me.user_id,
        group.members,
        &group.timed_out,
        from_direct,
    ) {
        Ok(()) => Ok(Ok(Done::Ok)),
        Err(refused) => Ok(Err(refused.code())),
    }
}

async fn call_group_ring(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    group_id: Option<&str>,
    call_id: Option<&str>,
    user_ids: Option<&[String]>,
) -> Result<Answer, End> {
    let (Some(group_id), Some(call_id), Some(user_ids)) = (group_id, call_id, user_ids) else {
        return Ok(Err("bad_frame"));
    };
    if user_ids.is_empty() || user_ids.len() > 101 {
        return Ok(Err("bad_frame"));
    }
    if !asking.rings.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    let group = match group_open(hub, group_id, &me.user_id).await {
        Ok(group) => group,
        Err(code) => return Ok(Err(code)),
    };
    match hub.ring_group_call(group_id, call_id, &me.user_id, user_ids, &group.timed_out) {
        Ok(()) => Ok(Ok(Done::Ok)),
        Err(code) => Ok(Err(code)),
    }
}

async fn call_group_unring(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    group_id: Option<&str>,
    call_id: Option<&str>,
    user_ids: Option<&[String]>,
) -> Result<Answer, End> {
    let (Some(group_id), Some(call_id), Some(user_ids)) = (group_id, call_id, user_ids) else {
        return Ok(Err("bad_frame"));
    };
    if user_ids.is_empty() || user_ids.len() > 101 {
        return Ok(Err("bad_frame"));
    }
    if !asking.rings.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if let Err(code) = group_open(hub, group_id, &me.user_id).await {
        return Ok(Err(code));
    }
    match hub.unring_group_call(group_id, call_id, &me.user_id, user_ids) {
        Ok(()) => Ok(Ok(Done::Ok)),
        Err(code) => Ok(Err(code)),
    }
}

async fn call_group_decline(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    group_id: Option<&str>,
    call_id: Option<&str>,
) -> Result<Answer, End> {
    let (Some(group_id), Some(call_id)) = (group_id, call_id) else {
        return Ok(Err("bad_frame"));
    };
    if !asking.rings.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    match hub.decline_group_call(group_id, call_id, &me.user_id) {
        Ok(()) => Ok(Ok(Done::Ok)),
        Err(code) => Ok(Err(code)),
    }
}

/// A member with connect may join a room they can see, up to its limit. A direct joins the
/// accepted ring's media room instead: no room permission, no `e2ee_required`, cap 2. A group
/// joins the group's live call (`g:{call_id}`): no room permission, no `e2ee_required`, using
/// whatever capacity limit rooms use. Leaves the person's other call first. With an SFU running
/// the join must carry an offer, and the reply is the answer. Without speak a room join is
/// suppressed.
#[allow(clippy::too_many_arguments)]
async fn call_join(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    room_id: Option<&str>,
    direct_id: Option<&str>,
    group_id: Option<&str>,
    sdp: Option<&str>,
    e2ee: bool,
) -> Result<Answer, End> {
    let targets = usize::from(room_id.is_some())
        + usize::from(direct_id.is_some())
        + usize::from(group_id.is_some());
    if targets != 1 {
        return Ok(Err("bad_frame"));
    }
    if let Some(direct_id) = direct_id {
        return call_join_direct(hub, me, asking, direct_id, sdp, e2ee).await;
    }
    if let Some(group_id) = group_id {
        return call_join_group(hub, me, asking, group_id, sdp, e2ee).await;
    }
    let Some(room_id) = room_id else {
        return Ok(Err("bad_frame"));
    };
    let media = match (&hub.media, sdp) {
        (None, None) => None,
        (Some(_), None) => return Ok(Err("bad_frame")),
        (None, Some(_)) => return Ok(Err(Refused::NoMedia.code())),
        (Some(media), Some(_)) if !media.running() => return Ok(Err(Refused::NoMedia.code())),
        (Some(media), Some(sdp)) => Some((media, sdp)),
    };
    if !asking.moves.take() {
        return Ok(Err("slow_down"));
    }
    // The session check and the room check do not depend on each other, so they share one
    // round trip's wait. An ended session still wins.
    let user_id = me.user_id.clone();
    let (session, allowed) = tokio::join!(fresh(hub, me), call_access(hub, &user_id, room_id));
    if let Err(code) = session? {
        return Ok(Err(code));
    }
    let found = match allowed {
        Ok(found) => found,
        Err(code) => return Ok(Err(code)),
    };
    // A room that requires end-to-end encryption takes only apps that can do it. Without
    // media there is nothing to encrypt.
    if media.is_some() && found.e2ee_required && !e2ee {
        return Ok(Err("e2ee_required"));
    }
    if let Err(refused) = hub.call_check(&me.user_id, room_id, found.user_limit) {
        return Ok(Err(refused.code()));
    }
    let answer = match media {
        None => None,
        Some((media, sdp)) => match media.join(room_id, &me.user_id, sdp).await {
            Ok(answer) => Some(answer),
            Err(refused) => return Ok(Err(media_code(refused))),
        },
    };
    let joined = hub.call_join(
        &me.user_id,
        room_id,
        asking.conn,
        answer.as_ref(),
        found.user_limit,
        access(found.permissions),
        e2ee && answer.is_some(),
        me.session,
    );
    if let Err(refused) = joined {
        if let Some(answer) = &answer {
            hub.forget(&answer.call_id);
        }
        return Ok(Err(refused.code()));
    }
    // A delete that committed during the first check was followed before this seat existed.
    // Only a room the server reads gone ends its call. The first read asks what the caller may
    // see: an override or a role changed, a removal, or a deleted account hides a room that is
    // still there, and then the caller alone loses their seat. A read that fails proves no
    // delete, so it costs the caller their seat too.
    if let Err("not_found") = room_exists(hub, me, room_id).await {
        match db::room_present(&hub.pool, &me.user_id, room_id).await {
            Ok(false) => hub.end_room(room_id, Reason::RoomDeleted),
            Ok(true) => hub.kick_seat(room_id, &me.user_id, Reason::Removed),
            Err(error) => {
                tracing::warn!(%error, "the room read after a seat failed");
                hub.kick_seat(room_id, &me.user_id, Reason::Removed);
            }
        }
        return Ok(Err("not_found"));
    }
    Ok(Ok(answer.map_or(Done::Ok, Done::Answer)))
}

/// Joins an accepted direct. The media room is `d:{ring_id}`. A third person, or a ring that
/// is still only ringing, is `not_found`. Text encryption on the direct does not force call
/// encryption.
async fn call_join_direct(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    direct_id: &str,
    sdp: Option<&str>,
    e2ee: bool,
) -> Result<Answer, End> {
    let media = match (&hub.media, sdp) {
        (None, None) => None,
        (Some(_), None) => return Ok(Err("bad_frame")),
        (None, Some(_)) => return Ok(Err(Refused::NoMedia.code())),
        (Some(media), Some(_)) if !media.running() => return Ok(Err(Refused::NoMedia.code())),
        (Some(media), Some(sdp)) => Some((media, sdp)),
    };
    if !asking.moves.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if let Err(code) = direct_open(hub, direct_id, &me.user_id).await {
        return Ok(Err(code));
    }
    let room_id = match hub.direct_join_key(direct_id, &me.user_id) {
        Ok(room_id) => room_id,
        Err(code) => return Ok(Err(code)),
    };
    // A backstop. The ring already admits only the two parties.
    const DIRECT_LIMIT: i32 = 2;
    if let Err(refused) = hub.call_check(&me.user_id, &room_id, DIRECT_LIMIT) {
        return Ok(Err(refused.code()));
    }
    let answer = match media {
        None => None,
        Some((media, sdp)) => match media.join(&room_id, &me.user_id, sdp).await {
            Ok(answer) => Some(answer),
            Err(refused) => return Ok(Err(media_code(refused))),
        },
    };
    let joined = hub.call_join(
        &me.user_id,
        &room_id,
        asking.conn,
        answer.as_ref(),
        DIRECT_LIMIT,
        Access {
            suppressed: false,
            priority_speaker: false,
        },
        e2ee && answer.is_some(),
        me.session,
    );
    if let Err(refused) = joined {
        if let Some(answer) = &answer {
            hub.forget(&answer.call_id);
        }
        return Ok(Err(refused.code()));
    }
    Ok(Ok(answer.map_or(Done::Ok, Done::Answer)))
}

/// Joins a group conversation's live call (`g:{call_id}`). No ring is needed, so joining late is
/// the same request. Marks the joiner's own ring `answered` as soon as admission passes and before
/// SFU media setup so their other devices stop ringing immediately. Text encryption on the group
/// does not force call encryption.
async fn call_join_group(
    hub: &Hub,
    me: &mut Me,
    asking: &mut Asking<'_>,
    group_id: &str,
    sdp: Option<&str>,
    e2ee: bool,
) -> Result<Answer, End> {
    let media = match (&hub.media, sdp) {
        (None, None) => None,
        (Some(_), None) => return Ok(Err("bad_frame")),
        (None, Some(_)) => return Ok(Err(Refused::NoMedia.code())),
        (Some(media), Some(_)) if !media.running() => return Ok(Err(Refused::NoMedia.code())),
        (Some(media), Some(sdp)) => Some((media, sdp)),
    };
    if !asking.moves.take() {
        return Ok(Err("slow_down"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if let Err(code) = group_open(hub, group_id, &me.user_id).await {
        return Ok(Err(code));
    }
    let room_id = match hub.group_join_key(group_id) {
        Ok(room_id) => room_id,
        Err(code) => return Ok(Err(code)),
    };
    if let Err(refused) = hub.call_check(&me.user_id, &room_id, 0) {
        hub.cancel_group_ring(&room_id, &me.user_id);
        return Ok(Err(refused.code()));
    }
    hub.mark_group_answered(group_id, &me.user_id);
    let answer = match media {
        None => None,
        Some((media, sdp)) => match media.join(&room_id, &me.user_id, sdp).await {
            Ok(answer) => Some(answer),
            Err(refused) => {
                hub.cancel_group_ring(&room_id, &me.user_id);
                return Ok(Err(media_code(refused)));
            }
        },
    };
    let joined = hub.call_join(
        &me.user_id,
        &room_id,
        asking.conn,
        answer.as_ref(),
        0,
        Access {
            suppressed: false,
            priority_speaker: false,
        },
        e2ee && answer.is_some(),
        me.session,
    );
    if let Err(refused) = joined {
        if let Some(answer) = &answer {
            hub.forget(&answer.call_id);
        }
        return Ok(Err(refused.code()));
    }
    // Re-check membership after seating, matching `room_exists` in `call_join`, so a member
    // removed/kicked/banned while `media.join` was in flight cannot stay seated.
    if let Ok(None) = db::group_call_access(&hub.pool, group_id, &me.user_id).await {
        hub.kick_seat(&room_id, &me.user_id, Reason::Removed);
        return Ok(Err("not_found"));
    }
    Ok(Ok(answer.map_or(Done::Ok, Done::Answer)))
}

/// MLS for the caller's call: a key package, a commit, or `invalid`. Only from the socket that
/// holds their seat with media. Key packages and `invalid`s share a small rate of their own.
fn call_e2ee(
    hub: &Hub,
    me: &Me,
    asking: &mut Asking<'_>,
    incoming: &Incoming,
) -> Result<(), &'static str> {
    let Some(op) = incoming.op.as_deref() else {
        return Err("bad_frame");
    };
    if matches!(op, "key_package" | "invalid") && !asking.rekeys.take() {
        return Err("slow_down");
    }
    hub.call_e2ee(
        &me.user_id,
        asking.conn,
        op,
        incoming.epoch,
        incoming.data.as_deref(),
        incoming.welcome.as_deref(),
    )
}

fn media_code(refused: sfu::Refused) -> &'static str {
    match refused {
        sfu::Refused::BadSdp => "bad_sdp",
        sfu::Refused::BadFrame => "bad_frame",
        sfu::Refused::NotFound => "not_found",
        sfu::Refused::ShareTaken => "share_taken",
        sfu::Refused::Unavailable => Refused::NoMedia.code(),
    }
}

/// Renegotiates the caller's media. The SFU answers, and a camera or share that started or
/// stopped is shown to everyone as `call.state`. A share someone else holds is
/// `share_taken`.
async fn call_offer(hub: &Hub, me: &Me, asking: &mut Asking<'_>, sdp: Option<&str>) -> Answer {
    let Some(sdp) = sdp else {
        return Err("bad_frame");
    };
    let Some(media) = &hub.media else {
        return Err(Refused::NoMedia.code());
    };
    if !asking.offers.take() {
        return Err("slow_down");
    }
    let Some(call_id) = hub.call_of(&me.user_id) else {
        return Err("not_found");
    };
    let answer = media.offer(&call_id, sdp).await.map_err(|refused| {
        let code = media_code(refused);
        tracing::info!(call_id, code, "call offer refused");
        code
    })?;
    hub.call_media(&me.user_id, &answer);
    Ok(Done::Answer(answer))
}

/// What the caller's video slots may carry. Not being in a call with media is `not_found`.
fn call_quality(hub: &Hub, me: &Me, video: Option<&str>) -> Answer {
    let video = match video {
        Some("high") => sfu::Quality::High,
        Some("low") => sfu::Quality::Low,
        Some("off") => sfu::Quality::Off,
        _ => return Err("bad_frame"),
    };
    let (Some(media), Some(call_id)) = (&hub.media, hub.call_of(&me.user_id)) else {
        return Err("not_found");
    };
    media.quality(&call_id, video);
    Ok(Done::Ok)
}

/// Parses a `call.watch` `video` array into SFU subscriptions.
fn parse_watch(
    video: Option<&serde_json::Value>,
    max_slots: usize,
) -> Result<Vec<sfu::Subscription>, &'static str> {
    let Some(items) = video.and_then(serde_json::Value::as_array) else {
        return Err("bad_frame");
    };
    if items.len() > max_slots {
        return Err("bad_frame");
    }
    let mut subs = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err("bad_frame");
        };
        let Some(mid) = obj
            .get("mid")
            .and_then(serde_json::Value::as_str)
            .filter(|mid| !mid.is_empty())
        else {
            return Err("bad_frame");
        };
        let Some(user_id) = obj
            .get("user_id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            return Err("bad_frame");
        };
        let target = if user_id == "auto" {
            if let Some(kind) = obj.get("kind") {
                match kind.as_str() {
                    Some("camera" | "share") => {}
                    _ => return Err("bad_frame"),
                }
            }
            sfu::WatchTarget::Auto
        } else {
            let kind = match obj.get("kind").and_then(serde_json::Value::as_str) {
                Some("camera") => sfu::VideoKind::Camera,
                Some("share") => sfu::VideoKind::Share,
                _ => return Err("bad_frame"),
            };
            sfu::WatchTarget::Source {
                user_id: user_id.to_string(),
                kind,
            }
        };
        let max = match obj.get("max") {
            None => sfu::Quality::High,
            Some(value) => match value.as_str() {
                Some("high") => sfu::Quality::High,
                Some("low") => sfu::Quality::Low,
                _ => return Err("bad_frame"),
            },
        };
        subs.push(sfu::Subscription {
            mid: mid.to_string(),
            target,
            max,
        });
    }
    Ok(subs)
}

/// Replaces what each of the caller's receive video slots carries.
async fn call_watch(
    hub: &Hub,
    me: &Me,
    asking: &mut Asking<'_>,
    video: Option<&serde_json::Value>,
) -> Answer {
    let max_slots = hub
        .media
        .as_ref()
        .map_or(sfu::DEFAULT_VIDEO_SLOTS, sfu::Media::video_slots);
    let subs = parse_watch(video, max_slots)?;
    if !asking.watches.take() {
        return Err("slow_down");
    }
    let (Some(media), Some(call_id)) = (&hub.media, hub.call_of(&me.user_id)) else {
        return Err("not_found");
    };
    media.watch(&call_id, subs).await.map_err(media_code)?;
    Ok(Done::Ok)
}

/// Mute, deafen, and priority, shown to everyone. Priority counts only with
/// priority_speaker. Not being in a call is `not_found`.
fn call_state(hub: &Hub, me: &Me, incoming: &Incoming) -> Answer {
    let (Some(muted), Some(deafened)) = (incoming.muted, incoming.deafened) else {
        return Err("bad_frame");
    };
    let priority = incoming.priority.unwrap_or(false);
    if !hub.call_state(&me.user_id, muted, deafened, priority) {
        return Err("not_found");
    }
    Ok(Done::Ok)
}

/// Leaving with no call is not an error.
fn call_leave(
    hub: &Hub,
    me: &Me,
    asking: &mut Asking<'_>,
    direct_id: Option<&str>,
    ring_id: Option<&str>,
    group_id: Option<&str>,
    call_id: Option<&str>,
) -> Answer {
    if !asking.moves.take() {
        return Err("slow_down");
    }
    match (direct_id, ring_id, group_id, call_id) {
        (Some(direct_id), Some(ring_id), None, None) => {
            hub.leave_direct(direct_id, ring_id, &me.user_id)?;
        }
        (None, None, Some(group_id), Some(call_id)) => {
            hub.leave_group(group_id, call_id, &me.user_id)?;
        }
        (None, None, None, None) => hub.call_leave(&me.user_id, Reason::Left, false),
        _ => return Err("bad_frame"),
    }
    Ok(Done::Ok)
}

/// The database's answer to a moderation check, as a frame error code.
fn moderation_code(error: CommunityError, what: &str) -> &'static str {
    match error {
        CommunityError::Forbidden => "forbidden",
        CommunityError::Hierarchy => "hierarchy",
        CommunityError::NotFound => "not_found",
        CommunityError::Invalid => "bad_frame",
        error => {
            tracing::warn!(%error, what, "call moderation failed");
            "unavailable"
        }
    }
}

/// disconnect_members in the room and a rank above the person.
async fn call_kick(
    hub: &Hub,
    me: &mut Me,
    room_id: Option<&str>,
    user_id: Option<&str>,
) -> Result<Answer, End> {
    let (Some(room_id), Some(user_id)) = (room_id, user_id) else {
        return Ok(Err("bad_frame"));
    };
    if private_media(room_id)
        || hub
            .room_of(user_id)
            .is_some_and(|room| private_media(&room))
    {
        return Ok(Err("not_found"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if !hub.in_call(room_id, user_id) {
        return Ok(Err("not_found"));
    }
    if let Err(error) = db::kick_from_call(&hub.pool, &me.caller(), room_id, user_id).await {
        return Ok(Err(moderation_code(error, "kick")));
    }
    hub.call_kick(room_id, user_id);
    Ok(Ok(Done::Ok))
}

/// Server mute needs mute_members and server deafen deafen_members in the room, and a rank
/// above the person. It lasts until undone or they leave calls altogether.
async fn call_moderate(hub: &Hub, me: &mut Me, incoming: &Incoming) -> Result<Answer, End> {
    let (Some(room_id), Some(user_id)) = (incoming.room_id.as_deref(), incoming.user_id.as_deref())
    else {
        return Ok(Err("bad_frame"));
    };
    if private_media(room_id)
        || hub
            .room_of(user_id)
            .is_some_and(|room| private_media(&room))
    {
        return Ok(Err("not_found"));
    }
    let (server_muted, server_deafened) = (incoming.server_muted, incoming.server_deafened);
    if server_muted.is_none() && server_deafened.is_none() {
        return Ok(Err("bad_frame"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if !hub.in_call(room_id, user_id) {
        return Ok(Err("not_found"));
    }
    let checked = db::moderate_call(
        &hub.pool,
        &me.caller(),
        room_id,
        user_id,
        server_muted,
        server_deafened,
    )
    .await;
    if let Err(error) = checked {
        return Ok(Err(moderation_code(error, "moderate")));
    }
    if !hub.moderate(room_id, user_id, server_muted, server_deafened) {
        return Ok(Err("not_found"));
    }
    Ok(Ok(Done::Ok))
}

/// move_members in both rooms and a rank above the person. The person gets `call.moved` and
/// joins the room themselves, past its limit.
async fn call_move(
    hub: &Hub,
    me: &mut Me,
    room_id: Option<&str>,
    user_id: Option<&str>,
) -> Result<Answer, End> {
    let (Some(to_room), Some(user_id)) = (room_id, user_id) else {
        return Ok(Err("bad_frame"));
    };
    if private_media(to_room) {
        return Ok(Err("not_found"));
    }
    let Some(from_room) = hub.room_of(user_id) else {
        return Ok(Err("not_found"));
    };
    if private_media(&from_room) {
        return Ok(Err("not_found"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    if from_room == to_room {
        return Ok(Ok(Done::Ok));
    }
    let checked = db::move_in_call(&hub.pool, &me.caller(), &from_room, to_room, user_id).await;
    if let Err(error) = checked {
        return Ok(Err(moderation_code(error, "move")));
    }
    if !hub.call_move(user_id, to_room) {
        return Ok(Err("not_found"));
    }
    Ok(Ok(Done::Ok))
}

/// Ending the screen share in a room: disconnect_members there and a rank above the sharer.
async fn call_share_end(hub: &Hub, me: &mut Me, room_id: Option<&str>) -> Result<Answer, End> {
    let Some(room_id) = room_id else {
        return Ok(Err("bad_frame"));
    };
    if private_media(room_id) {
        return Ok(Err("not_found"));
    }
    if let Err(code) = fresh(hub, me).await? {
        return Ok(Err(code));
    }
    let Some(user_id) = hub.sharer(room_id) else {
        return Ok(Err("not_found"));
    };
    if let Err(error) = db::end_share(&hub.pool, &me.caller(), room_id, &user_id).await {
        return Ok(Err(moderation_code(error, "share end")));
    }
    hub.end_share(room_id, &user_id);
    Ok(Ok(Done::Ok))
}

fn is_too_big(error: &axum::Error) -> bool {
    use std::error::Error as _;
    let mut source = error.source();
    while let Some(inner) = source {
        if let Some(tungstenite) = inner.downcast_ref::<tokio_tungstenite::tungstenite::Error>() {
            return matches!(
                tungstenite,
                tokio_tungstenite::tungstenite::Error::Capacity(_)
            );
        }
        source = inner.source();
    }
    false
}

/// Forwards one ephemeral frame when this socket's scopes allow it.
async fn send_visible(hub: &Hub, socket: &mut WebSocket, me: &Me, frame: &str) -> Step {
    if me.sees_ephemeral(frame) {
        send(hub, socket, frame.to_string()).await
    } else {
        Ok(())
    }
}

/// A send that does not finish within the limit drops the socket. Nothing queues behind it
/// except the bounded broadcast backlog, and a socket that falls past that gets `resync`.
async fn send(hub: &Hub, socket: &mut WebSocket, text: String) -> Step {
    send_message(hub, socket, Message::text(text)).await
}

async fn send_message(hub: &Hub, socket: &mut WebSocket, message: Message) -> Step {
    match tokio::time::timeout(hub.limits.send_timeout, socket.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(End::Gone),
        Err(_) => {
            tracing::info!("live socket too slow; dropped");
            Err(End::Gone)
        }
    }
}

enum Take {
    Allowed,
    /// The first message over the rate. The client is told once.
    Warn,
    Dropped,
    /// A burst's worth dropped in a row.
    Exceeded,
}

/// Client messages: `rate` a second with a `burst` above that.
struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    at: Instant,
    dropped: u32,
}

impl Bucket {
    fn new(rate: u32, burst: u32) -> Self {
        Self {
            rate: f64::from(rate.max(1)),
            burst: f64::from(burst.max(1)),
            tokens: f64::from(burst.max(1)),
            at: Instant::now(),
            dropped: 0,
        }
    }

    fn take(&mut self) -> Take {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.dropped = 0;
            return Take::Allowed;
        }
        self.dropped += 1;
        if f64::from(self.dropped) >= self.burst {
            Take::Exceeded
        } else if self.dropped == 1 {
            Take::Warn
        } else {
            Take::Dropped
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Bucket, Close, Take};

    #[test]
    fn a_burst_passes_then_one_warning_then_a_close() {
        let mut bucket = Bucket::new(1, 3);
        for _ in 0..3 {
            assert!(matches!(bucket.take(), Take::Allowed));
        }
        assert!(matches!(bucket.take(), Take::Warn));
        assert!(matches!(bucket.take(), Take::Dropped));
        assert!(matches!(bucket.take(), Take::Exceeded));
    }

    #[test]
    fn close_codes_match_the_design() {
        assert_eq!(Close::SessionEnded.frame().code, 4001);
        assert_eq!(Close::Removed.frame().code, 4003);
        assert_eq!(Close::Resync.frame().code, 4002);
        assert_eq!(Close::Restart.frame().code, 1012);
    }

    fn bot(scopes: &[&str]) -> super::Me {
        super::Me {
            session: [0; 32],
            token: String::new(),
            user_id: "b".to_string(),
            role: "bot".to_string(),
            permissions: 0,
            scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
        }
    }

    #[test]
    fn a_bot_scope_gates_room_and_member_frames() {
        let rooms = bot(&["rooms.read"]);
        assert!(rooms.sees_topic("room.created"));
        assert!(!rooms.sees_topic("member.joined"));
        assert!(rooms.sees_ephemeral(r#"{"type":"call.joined","room_id":"r"}"#));
        assert!(!rooms.sees_ephemeral(r#"{"type":"presence","user_id":"u","online":true}"#));
        assert_eq!(rooms.caller().scopes, vec!["rooms.read".to_string()]);

        let members = bot(&["members.read"]);
        assert!(!members.sees_topic("room.deleted"));
        assert!(members.sees_topic("member.renamed"));
        assert!(members.sees_ephemeral(r#"{"type":"presence","user_id":"u","online":false}"#));
        assert!(members.sees_ephemeral(
            r#"{"type":"presence","user_id":"u","online":true,"state":"dnd","text":"back at 4"}"#
        ));
        assert!(!members.sees_ephemeral(r#"{"type":"call.left","room_id":"r"}"#));

        let unknown = bot(&["rooms.write"]);
        assert!(!unknown.sees_topic("room.created"));
        assert!(!unknown.sees_topic("member.removed"));
        assert!(!unknown.sees_topic("message.created"));
        assert!(!unknown.sees_topic("future.secret"));
        assert!(!unknown.sees_ephemeral(r#"{"type":"message.created"}"#));
        assert!(!unknown.sees_ephemeral(r#"{"type":"future.secret"}"#));

        let person = super::Me {
            session: [0; 32],
            token: String::new(),
            user_id: "u".to_string(),
            role: "member".to_string(),
            permissions: 0,
            scopes: Vec::new(),
        };
        assert!(person.sees_topic("room.created"));
        assert!(person.sees_ephemeral(r#"{"type":"presence","user_id":"u","online":true}"#));
        assert!(person.caller().scopes.is_empty());
        assert!(super::changes_call("call.join"));
        assert!(super::changes_call("call.offer"));
        assert!(super::changes_call("call.moderate"));
        assert!(super::changes_call("call.move"));
        assert!(super::changes_call("call.e2ee"));
        assert!(super::changes_call("call.watch"));
        assert!(!super::changes_call("ping"));
    }

    #[test]
    fn parse_watch_validates_entries_and_rejects_bad_frames() {
        use serde_json::json;

        let valid = json!([
            {"mid": "vR1", "user_id": "u1", "kind": "share", "max": "high"},
            {"mid": "vR2", "user_id": "u2", "kind": "camera", "max": "low"},
            {"mid": "vR0", "user_id": "auto"}
        ]);
        let parsed = super::parse_watch(Some(&valid), 5).expect("valid watch list");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].mid, "vR1");
        assert_eq!(
            parsed[0].target,
            sfu::WatchTarget::Source {
                user_id: "u1".to_string(),
                kind: sfu::VideoKind::Share,
            }
        );
        assert_eq!(parsed[0].max, sfu::Quality::High);
        assert_eq!(parsed[1].max, sfu::Quality::Low);
        assert_eq!(parsed[2].target, sfu::WatchTarget::Auto);
        assert_eq!(parsed[2].max, sfu::Quality::High);

        assert_eq!(super::parse_watch(Some(&valid), 2), Err("bad_frame"));
        assert_eq!(super::parse_watch(Some(&json!([])), 5), Ok(vec![]));
        assert_eq!(super::parse_watch(None, 5), Err("bad_frame"));
        assert_eq!(
            super::parse_watch(Some(&json!("high")), 5),
            Err("bad_frame")
        );
        assert_eq!(
            super::parse_watch(
                Some(&json!([{"mid": "", "user_id": "u1", "kind": "camera"}])),
                5
            ),
            Err("bad_frame")
        );
        assert_eq!(
            super::parse_watch(Some(&json!([{"mid": "v1", "user_id": "u1"}])), 5),
            Err("bad_frame")
        );
        assert_eq!(
            super::parse_watch(
                Some(&json!([{"mid": "v1", "user_id": "u1", "kind": "screen"}])),
                5
            ),
            Err("bad_frame")
        );
        assert_eq!(
            super::parse_watch(
                Some(&json!([{"mid": "v1", "user_id": "u1", "kind": "camera", "max": "off"}])),
                5
            ),
            Err("bad_frame")
        );
    }
}
