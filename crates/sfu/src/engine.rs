//! The media thread: one `mio` loop over the UDP socket, the ICE-TCP listener and its
//! streams, and a waker for commands.
//!
//! Every `Rtc` is driven the way str0m requires: one input, then `poll_output` until it
//! returns a timeout. Audio frames are copied from each publisher to everyone else in the
//! room, on the receive slot that listener keeps for them. Video goes to each listener's
//! receive video slots (slot 0 main plus tile slots via `call.watch`), switched on a keyframe.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::event::Event as Ready;
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::SockRef;
use str0m::bwe::{Bitrate, BweKind};
use str0m::change::SdpOffer;
use str0m::config::{CryptoProvider, DtlsCert};
use str0m::media::{Direction, Frequency, KeyframeRequestKind, MediaData, MediaKind, MediaTime};
use str0m::media::{Mid, Pt, Rid};
use str0m::net::{DatagramRecv, Protocol, Receive, TcpType};
use str0m::{Candidate, Event as RtcEvent, Input, Output, Rtc, RtcConfig};
use tokio::sync::mpsc as async_mpsc;
use tokio::sync::mpsc::error::TrySendError;

use crate::limit::Bucket;
use crate::room::{Announced, Slots, Speech};
use crate::sdp;
use crate::tcp::{Conn, Readout};
use crate::video::{self, Ceiling, Floor, Layer, Link, Quality, Reading, Rebase, Want};
use crate::{
    Answer, Command, Config, Event, Lost, Refused, Reply, Slot, Subscription, VideoKind, VideoSlot,
    WatchTarget,
};

const SOCKET: Token = Token(0);
const WAKE: Token = Token(1);
const LISTENER: Token = Token(2);
/// TCP streams take tokens from here up.
const FIRST_STREAM: usize = 3;
/// Datagrams read from the socket per turn, so TCP streams, commands and timeouts get a say.
const READ_BATCH: usize = 64;
/// Bytes read from one TCP stream per turn of the loop, so one cannot starve the rest.
const STREAM_READ: usize = 64 * 1024;
/// Port 0 picks a UDP port, and TCP may already hold that number, or on Windows have reserved
/// a run of ports around it. Tries before giving up.
const BIND_TRIES: usize = 256;
/// The loop wakes at least this often.
const TICK: Duration = Duration::from_millis(50);
/// What the UDP socket asks the kernel to buffer each way. Enough for a burst of keyframes to
/// everyone without a drop. Linux silently caps it at `net.core.rmem_max` and `wmem_max`.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;
/// What IP, UDP, RTP and SRTP add to a forwarded audio frame, in bytes.
const AUDIO_HEADERS: u64 = 60;
/// Larger than any datagram str0m sends or accepts.
const DATAGRAM: usize = 2000;
/// Source addresses with a packet budget. A new source past this is dropped.
const SOURCES: usize = 4096;
/// A source silent this long loses its budget entry.
const SOURCE_IDLE: Duration = Duration::from_secs(10);
const LOAD_EVERY: Duration = Duration::from_secs(5);
/// How often the counters are logged while anyone is in a call.
const REPORT_EVERY: Duration = Duration::from_secs(60);
/// Seconds of `audio_kbps` a publisher may run ahead of it, for a burst after a stall.
const AUDIO_BURST: u32 = 2;
/// A wait between a publisher's audio frames longer than this is a pause, not lateness.
const LATE_PAUSE: Duration = Duration::from_secs(3);
/// Video slots are planned again at least this often.
const PLAN_EVERY: Duration = Duration::from_millis(50);
/// How far back str0m's TWCC loss looks.
const LOSS_SPAN: Duration = Duration::from_secs(1);
/// Who is speaking and which TCP streams expired are looked at this often. They scan every
/// room and stream, and the loop turns thousands of times a second under load.
const SCAN_EVERY: Duration = Duration::from_millis(50);
/// How long a listener's video slot must stay empty or unsatisfied before logging `video slot empty`.
const EMPTY_LOG_AFTER: Duration = Duration::from_secs(3);
/// At most one `keyframe asks` info line per publisher layer every 5 s while non-zero.
const KEYFRAME_ASKS_EVERY: Duration = Duration::from_secs(5);

type PeerId = u64;
/// One layer of one publisher's camera, or their share.
type Source = (PeerId, Layer);

/// Why a listener's video slot changed what it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotWhy {
    ShareStarted,
    ShareStopped,
    Floor,
    Watch,
    LayerUp,
    LayerDown,
    PublisherLeft,
    Deafened,
    QualityOff,
    Link,
    Budget,
    NoSource,
}

impl SlotWhy {
    fn as_str(self) -> &'static str {
        match self {
            Self::ShareStarted => "share_started",
            Self::ShareStopped => "share_stopped",
            Self::Floor => "floor",
            Self::Watch => "watch",
            Self::LayerUp => "layer_up",
            Self::LayerDown => "layer_down",
            Self::PublisherLeft => "publisher_left",
            Self::Deafened => "deafened",
            Self::QualityOff => "quality_off",
            Self::Link => "link",
            Self::Budget => "budget",
            Self::NoSource => "no_source",
        }
    }
}

/// Why a listener's video slot is empty or still waiting for its wanted source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyWhy {
    Deafened,
    QualityOff,
    Link,
    Budget,
    NoSource,
    WaitingKeyframe,
}

impl EmptyWhy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Deafened => "deafened",
            Self::QualityOff => "quality_off",
            Self::Link => "link",
            Self::Budget => "budget",
            Self::NoSource => "no_source",
            Self::WaitingKeyframe => "waiting_keyframe",
        }
    }
}

/// One simulcast layer of a publisher's camera, or their share, as it arrives.
struct Inbound {
    /// A frame has arrived since the camera started, with this rid.
    arrived: bool,
    rid: Option<Rid>,
    budget: Bucket,
    /// The last frame within budget. A layer dropped over budget goes stale.
    seen: Option<Instant>,
    /// A frame was dropped over budget. Nothing more is forwarded until a keyframe fits.
    broken: bool,
    asked: Option<Instant>,
    /// Keyframe requests sent on this layer since the last `keyframe asks` log.
    asks: u64,
    /// When `keyframe asks` was last logged for this layer.
    asks_logged_at: Option<Instant>,
    /// The last keyframe that arrived, forwarded or not.
    keyframe: Option<Instant>,
}

impl Inbound {
    fn new(kbps: u32, now: Instant) -> Self {
        let rate = kbps.saturating_mul(1000) / 8;
        Self {
            arrived: false,
            rid: None,
            budget: Bucket::new(rate, rate, now),
            seen: None,
            broken: false,
            asked: None,
            asks: 0,
            asks_logged_at: None,
            keyframe: None,
        }
    }

    /// Forgets what arrived, so a restarted camera or share waits for fresh frames.
    fn restart(&mut self) {
        self.arrived = false;
        self.seen = None;
        self.broken = false;
    }

    fn fresh(&self, now: Instant) -> bool {
        self.seen
            .is_some_and(|at| now.saturating_duration_since(at) < video::STALE)
    }

    /// Whether a frame of `size` bytes goes on. Over budget the layer breaks, and a broken
    /// layer stays broken until a keyframe fits: what the writer renumbers per slot looks
    /// contiguous, so a forwarded delta after a dropped one would reference a picture the
    /// viewer never got. A keyframe over the bucket still passes once it is at most twice
    /// the burst and half the bucket has refilled, drawn as an overdraft the following
    /// frames repay: detailed content's keyframes are that big, and a layer whose every
    /// keyframe is refused never reaches a viewer.
    fn admit(&mut self, keyframe: bool, size: u32, now: Instant) -> bool {
        if keyframe {
            self.keyframe = Some(now);
        }
        if self.broken && !keyframe {
            return false;
        }
        if self.budget.take(size, now) {
            self.seen = Some(now);
            self.broken = false;
            return true;
        }
        if keyframe && self.budget.overdraw(size, now) {
            self.seen = Some(now);
            // The keyframe itself was forwarded. Leave `broken` false so deltas that arrive
            // once the overdraft has refilled (with no dropped delta in between) can continue;
            // any delta arriving while the balance is still negative will fail `take` and
            // mark the layer broken.
            self.broken = false;
            return true;
        }
        self.broken = true;
        false
    }

    /// Whether a keyframe request may go out now. Not right after a keyframe, which the asker
    /// is about to get, and less often while the layer is broken.
    fn may_ask(&self, now: Instant) -> bool {
        let every = if self.broken {
            video::KEYFRAME_BROKEN_EVERY
        } else {
            video::KEYFRAME_EVERY
        };
        let since =
            |at: Option<Instant>, gap| at.is_some_and(|at| now.saturating_duration_since(at) < gap);
        self.arrived && !since(self.asked, every) && !since(self.keyframe, video::KEYFRAME_EVERY)
    }
}

/// One of a listener's video receive m-lines. Slot 0 is the main slot; slots 1..N are tiles.
struct Screen {
    mid: Mid,
    /// What it carries now.
    showing: Option<Source>,
    /// What it last logged as `video slot`.
    logged_showing: Option<Source>,
    /// What it should carry. It switches on that source's next keyframe.
    wanted: Option<Source>,
    /// Why the slot is empty or unsatisfied.
    empty_why: EmptyWhy,
    /// When `wanted` became `None` or differed from `showing` while subscribed.
    empty_since: Option<Instant>,
    /// Whether `video slot empty` has already been logged for the current empty spell.
    empty_logged: bool,
    rebase: Rebase<Source>,
}

/// One validated entry from a viewer's `call.watch` list, indexed into `Peer::screens`.
#[derive(Debug, Clone)]
struct WatchEntry {
    slot: usize,
    target: WatchTarget,
    max: Quality,
}

struct Peer {
    call_id: String,
    room_id: String,
    user_id: String,
    rtc: Rtc,
    /// The client's microphone m-line.
    publish: Option<Mid>,
    /// The payload type audio goes to them on, for putting it first on a TCP stream.
    audio_pt: Option<Pt>,
    slots: Slots<Mid, PeerId>,
    /// Per-slot 48 kHz RTP timestamp rebasing so switching speakers mid-call stays monotonic.
    audio_rebase: HashMap<Mid, Rebase<PeerId>>,
    /// The last slot map sent for this listener.
    told: Vec<Slot>,
    connected: bool,
    joined_at: Instant,
    heard_at: Instant,
    muted: bool,
    deafened: bool,
    /// Server muted, or without speak in the room: their audio is not forwarded.
    silenced: bool,
    /// Server deafened: they are sent no audio.
    hushed: bool,
    speech: Speech,
    audio: Bucket,
    /// Their last audio frame, for how late the next one is.
    arrival: Arrival,
    /// The client's camera m-line: the first video m-line it may send on.
    camera: Option<Mid>,
    /// The camera m-line is sending, as the last offer said.
    camera_on: bool,
    /// The client's share m-line: the second video m-line it may send on.
    share: Option<Mid>,
    /// The share m-line is sending, as the last offer said.
    share_on: bool,
    /// This participant holds the room's share. It ends when the m-line stops or an owner or
    /// admin ends it, and an ended share waits for the m-line to stop and start again.
    sharing: bool,
    /// The camera's layers, `h` then `l`, then the share.
    layers: [Inbound; 3],
    /// Receive video slots, in offer order. Slot 0 is main; slots 1..N are tiles.
    screens: Vec<Screen>,
    /// Explicit subscriptions from `call.watch`, ordered slot 0 first then tiles in subscribed
    /// order. `None` until the client sends `call.watch`: slot 0 runs `auto`, tiles stay empty.
    watch: Option<Vec<WatchEntry>>,
    /// The bitrate the estimator was last told to probe for, in kb/s. 0 while there is no video
    /// to show and none held back: no probes, and `drain` sends no padding.
    probing: Option<u64>,
    /// What this listener's link has room for, in kb/s beside audio.
    link: Link,
    quality: Quality,
    /// The latest bandwidth estimates for what the SFU sends this listener, in kb/s: str0m's
    /// TWCC estimator, and the last REMB the client sent.
    twcc: Option<u64>,
    remb: Option<u64>,
    /// Audio sent to this listener since it was last measured, with headers, in bytes.
    audio_sent: u64,
    /// That audio as a rate, in kb/s, measured every second. It comes off the estimate.
    audio_kbps: u64,
    /// The same for video, with headers: what the link was asked to carry.
    video_sent: u64,
    video_kbps: u64,
    /// The share of what was sent to this listener that TWCC says was lost in the last second.
    loss: Option<f32>,
    /// The latest round trip, and the lowest yet: the difference is a queue on the path.
    rtt: Option<Duration>,
    rtt_least: Option<Duration>,
    /// Padding held back since one last went out. See `drain`.
    unpadded: u8,
    /// When padding last started again. TWCC counts what was held back before it as lost.
    padded_at: Option<Instant>,
    /// The link showed it is full in the last second.
    full: bool,
    /// It did in the second before that too.
    congested: bool,
    told_video: Option<VideoSlot>,
    told_videos: Vec<VideoSlot>,
    timeout: Instant,
    lost: Option<Lost>,
}

impl Peer {
    /// Their audio is forwarded: not muted by themselves or by moderation.
    fn audible(&self) -> bool {
        !self.muted && !self.silenced
    }

    /// Nothing is estimated for this listener: see `Peer::probing`.
    fn idle(&self) -> bool {
        !self.screens.is_empty() && self.probing == Some(0)
    }

    fn camera_live(&self) -> bool {
        self.connected && self.camera_on
    }

    fn share_live(&self) -> bool {
        self.connected && self.sharing
    }

    /// Whether this publisher still sends `layer`.
    fn sends(&self, layer: Layer) -> bool {
        match layer {
            Layer::Share => self.share_live(),
            Layer::High | Layer::Low => self.camera_live(),
        }
    }
}

/// When a publisher's last audio frame reached the server, and its RTP timestamp.
#[derive(Debug, Default)]
struct Arrival(Option<(Instant, u32)>);

impl Arrival {
    /// How much longer this frame took to follow the one before it than its RTP timestamp
    /// says it was recorded after it, at 48 kHz. A talker's own pause moves both, so it does
    /// not count. Zero for the first frame, a frame that came early, a timestamp that stepped
    /// back, and a pause over `LATE_PAUSE`.
    fn late(&mut self, at: Instant, rtp: u32) -> Duration {
        let Some((before, last)) = self.0.replace((at, rtp)) else {
            return Duration::ZERO;
        };
        let waited = at.saturating_duration_since(before);
        // Wrapping: a timestamp past `u32::MAX` still steps forward, and a step back is huge.
        let step = Duration::from_micros(u64::from(rtp.wrapping_sub(last)) * 1000 / 48);
        if waited > LATE_PAUSE || step > LATE_PAUSE {
            return Duration::ZERO;
        }
        waited.saturating_sub(step)
    }
}

struct Room {
    /// In join order.
    members: Vec<PeerId>,
    announced: Announced,
    floor: Floor<PeerId>,
    /// Who holds the room's one share.
    sharer: Option<PeerId>,
    /// Which sharer `share_viewers` was last reported for.
    share_viewers_for: Option<PeerId>,
    /// Last reported viewer `user_id`s for the active share, in room join order.
    share_viewers: Vec<String>,
}

impl Default for Room {
    fn default() -> Self {
        Self {
            members: Vec::new(),
            announced: Announced::default(),
            floor: Floor::new(),
            sharer: None,
            share_viewers_for: None,
            share_viewers: Vec::new(),
        }
    }
}

/// One accepted TCP stream.
struct Stream {
    conn: Conn,
    opened: Instant,
    /// The last whole frame.
    heard: Instant,
    /// The participant whose STUN it carried first. Unverified until then.
    owner: Option<PeerId>,
    /// Registered for writable too, because its backlog did not drain.
    writing: bool,
    closed: bool,
}

/// The ICE-TCP streams, by token and by the client's address.
struct Tcp {
    registry: Registry,
    streams: HashMap<Token, Stream>,
    by_peer: HashMap<SocketAddr, Token>,
    next: usize,
    /// Streams that stopped at their read budget with bytes still waiting.
    unread: Vec<Token>,
}

impl Tcp {
    /// Frames `packet` onto the stream from `to`, ahead of waiting video if `urgent`. Dropped
    /// if there is none or it is backed up, and then false.
    fn send(&mut self, to: SocketAddr, packet: &[u8], urgent: bool) -> bool {
        let Some(token) = self.by_peer.get(&to).copied() else {
            return false;
        };
        let queued = self
            .streams
            .get_mut(&token)
            .is_some_and(|stream| stream.conn.queue(packet, urgent));
        if queued {
            self.flush(token);
        }
        queued
    }

    /// Writes the backlog, and watches for writable only while some is left.
    fn flush(&mut self, token: Token) {
        let Some(stream) = self.streams.get_mut(&token) else {
            return;
        };
        let done = match stream.conn.flush() {
            Ok(done) => done,
            Err(_) => {
                stream.closed = true;
                return;
            }
        };
        if done == !stream.writing {
            return;
        }
        let interest = if done {
            Interest::READABLE
        } else {
            Interest::READABLE | Interest::WRITABLE
        };
        match self
            .registry
            .reregister(&mut stream.conn.socket, token, interest)
        {
            Ok(()) => stream.writing = !done,
            Err(_) => stream.closed = true,
        }
    }

    fn close(&mut self, token: Token) -> Option<Stream> {
        let mut stream = self.streams.remove(&token)?;
        let _ = self.registry.deregister(&mut stream.conn.socket);
        if self.by_peer.get(&stream.conn.peer) == Some(&token) {
            self.by_peer.remove(&stream.conn.peer);
        }
        Some(stream)
    }
}

/// Events on their way to the API. The media thread must not wait for it, so what the queue
/// cannot take now stays here in order, and `tick` tries again. Joins and leaves are few, because
/// the API limits them. Slot maps follow the floor and every layer switch, so only each call's
/// latest waits: nothing about a call comes after its `Left`, and the rest keep their order.
struct Outbox {
    sender: async_mpsc::Sender<Event>,
    waiting: VecDeque<Event>,
}

impl Outbox {
    fn new(sender: async_mpsc::Sender<Event>) -> Self {
        Self {
            sender,
            waiting: VecDeque::new(),
        }
    }

    /// An event the API must see.
    fn tell(&mut self, event: Event) {
        match self.waiting_slots(&event) {
            Some(waiting) => *waiting = event,
            None => self.waiting.push_back(event),
        }
        self.flush();
    }

    /// The slot map or share-viewer list already waiting for the same call as `event`.
    fn waiting_slots(&mut self, event: &Event) -> Option<&mut Event> {
        match event {
            Event::Slots { call_id, .. } => self.waiting.iter_mut().find(
                |waiting| matches!(waiting, Event::Slots { call_id: other, .. } if other == call_id),
            ),
            Event::ShareViewers {
                room_id,
                sharer_call_id,
                ..
            } => self.waiting.iter_mut().find(|waiting| {
                matches!(
                    waiting,
                    Event::ShareViewers {
                        room_id: r,
                        sharer_call_id: c,
                        ..
                    } if r == room_id && c == sharer_call_id
                )
            }),
            _ => None,
        }
    }

    /// An event that may be dropped when the queue is full.
    fn hint(&self, event: Event) {
        let _ = self.sender.try_send(event);
    }

    /// Hands the API what it has room for.
    fn flush(&mut self) {
        while let Some(event) = self.waiting.pop_front() {
            match self.sender.try_send(event) {
                Ok(()) => {}
                Err(TrySendError::Full(event)) => {
                    self.waiting.push_front(event);
                    return;
                }
                Err(TrySendError::Closed(_)) => {
                    self.waiting.clear();
                    return;
                }
            }
        }
    }
}

/// Where a drained `Rtc` puts what it produced.
struct Sink<'a> {
    socket: &'a UdpSocket,
    tcp: &'a mut Tcp,
    events: &'a mut Outbox,
    egress: &'a mut u64,
    forward: &'a mut VecDeque<(PeerId, MediaData)>,
    /// Listeners who asked for a keyframe on one of their video slots.
    asks: &'a mut Vec<(PeerId, Mid)>,
    /// Participants with new receive m-lines.
    fresh: &'a mut Vec<PeerId>,
    counts: &'a mut Counts,
    video_slots: usize,
}

pub(crate) struct Engine {
    config: Config,
    poll: Poll,
    socket: UdpSocket,
    /// The last read stopped at `READ_BATCH` with datagrams perhaps still waiting.
    socket_unread: bool,
    listener: TcpListener,
    tcp: Tcp,
    public: SocketAddr,
    lan: Option<SocketAddr>,
    inbox: Receiver<Command>,
    events: Outbox,
    alive: Arc<AtomicBool>,
    crypto: Arc<CryptoProvider>,
    cert: DtlsCert,
    peers: HashMap<PeerId, Peer>,
    by_call: HashMap<String, PeerId>,
    by_addr: HashMap<(Protocol, SocketAddr), PeerId>,
    sources: HashMap<SocketAddr, Bucket>,
    rooms: HashMap<String, Room>,
    forward: VecDeque<(PeerId, MediaData)>,
    asks: Vec<(PeerId, Mid)>,
    /// Participants whose `Rtc` reported new receive m-lines since the slots were last filled.
    fresh: Vec<PeerId>,
    /// Something changed that moves video slots; plan them at the next tick.
    replan: bool,
    planned_at: Instant,
    next_id: u64,
    ids: RandomState,
    egress: u64,
    counts: Counts,
    load_longest_turn: Duration,
    load_at: Instant,
    reported_at: Instant,
    swept_at: Instant,
    /// The last look at who is speaking and which streams expired.
    scanned_at: Instant,
}

/// What the media thread dropped or asked for since the last time it reported. Totals only:
/// nothing here names a person or a call.
#[derive(Debug, Default)]
struct Counts {
    /// The longest turn of the loop, from waking to going back to wait.
    longest_turn: Duration,
    /// The longest time from one wake of the loop to the next. The wait is `TICK` at most, so
    /// well over that means the thread, or the whole machine, was not running.
    longest_gap: Duration,
    /// The latest an audio frame reached the server, of every publisher: see `Arrival::late`.
    audio_late: Duration,
    /// Audio frames over a publisher's budget.
    audio_dropped: u64,
    /// Video frames over a layer's budget, or waiting for a keyframe after one.
    video_dropped: u64,
    /// Keyframe requests sent to publishers.
    keyframe_asks: u64,
    /// Packets the socket or a TCP stream had no room for.
    send_dropped: u64,
    /// Packets one source address sent over its per-second budget, audio included.
    source_dropped: u64,
    /// Packets handed to a TCP stream, sent or not. Above zero, someone's media is on ICE-TCP.
    tcp_sent: u64,
}

impl Counts {
    /// The loop woke at `now`, and the time before that at `last`.
    fn wake(&mut self, last: Instant, now: Instant) {
        let gap = now.saturating_duration_since(last);
        self.longest_gap = self.longest_gap.max(gap);
    }
}

/// Marks the thread stopped however it ends, a panic included.
struct Running(Arc<AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Engine {
    pub fn bind(
        config: Config,
        inbox: Receiver<Command>,
        events: async_mpsc::Sender<Event>,
        alive: Arc<AtomicBool>,
    ) -> io::Result<(Self, Waker)> {
        let (mut socket, mut listener, port) = bind(config.bind)?;
        let poll = Poll::new()?;
        poll.registry()
            .register(&mut socket, SOCKET, Interest::READABLE)?;
        poll.registry()
            .register(&mut listener, LISTENER, Interest::READABLE)?;
        let tcp = Tcp {
            registry: poll.registry().try_clone()?,
            streams: HashMap::new(),
            by_peer: HashMap::new(),
            next: FIRST_STREAM,
            unread: Vec::new(),
        };
        let waker = Waker::new(poll.registry(), WAKE)?;
        let crypto = Arc::new(str0m::crypto::from_feature_flags());
        let cert = crypto
            .dtls_provider
            .generate_certificate()
            .ok_or_else(|| io::Error::other("no DTLS certificate"))?;
        let now = Instant::now();
        let engine = Self {
            public: SocketAddr::new(config.public_ip, port),
            lan: config.lan_ip.map(|ip| SocketAddr::new(ip, port)),
            config,
            poll,
            socket,
            socket_unread: false,
            listener,
            tcp,
            inbox,
            events: Outbox::new(events),
            alive,
            crypto,
            cert,
            peers: HashMap::new(),
            by_call: HashMap::new(),
            by_addr: HashMap::new(),
            sources: HashMap::new(),
            rooms: HashMap::new(),
            forward: VecDeque::new(),
            asks: Vec::new(),
            fresh: Vec::new(),
            replan: false,
            planned_at: now,
            next_id: 0,
            ids: RandomState::new(),
            egress: 0,
            counts: Counts::default(),
            load_longest_turn: Duration::ZERO,
            load_at: now,
            reported_at: now,
            swept_at: now,
            scanned_at: now,
        };
        Ok((engine, waker))
    }

    pub fn advertised(&self) -> SocketAddr {
        self.public
    }

    pub fn run(mut self) {
        let _running = Running(self.alive.clone());
        tracing::info!(addr = %self.public, lan = ?self.lan, "media listening on UDP and TCP");
        let mut events = Events::with_capacity(256);
        let mut buf = vec![0; DATAGRAM];
        let mut woke_at = Instant::now();
        loop {
            let wait = if self.tcp.unread.is_empty() && !self.socket_unread {
                self.deadline()
                    .saturating_duration_since(Instant::now())
                    .min(TICK)
            } else {
                Duration::ZERO
            };
            if let Err(error) = self.poll.poll(&mut events, Some(wait)) {
                if error.kind() != ErrorKind::Interrupted {
                    tracing::error!(%error, "media poll failed");
                    return;
                }
            }
            let woke = Instant::now();
            self.counts.wake(woke_at, woke);
            woke_at = woke;
            if !self.commands() {
                tracing::info!("media stopped");
                return;
            }
            let ready: Vec<(Token, bool, bool)> = events.iter().map(readiness).collect();
            let mut unread = std::mem::take(&mut self.tcp.unread);
            let mut socket_ready = std::mem::take(&mut self.socket_unread);
            for (token, readable, writable) in ready {
                match token {
                    SOCKET => socket_ready = true,
                    WAKE => {}
                    LISTENER => self.accept(Instant::now(), &mut unread),
                    token => {
                        if writable {
                            self.tcp.flush(token);
                        }
                        if readable && !unread.contains(&token) {
                            unread.push(token);
                        }
                    }
                }
            }
            if socket_ready {
                self.socket_unread = self.read(&mut buf);
            }
            for token in unread {
                self.read_stream(token, Instant::now());
            }
            self.tick(Instant::now());
            let turn = woke.elapsed();
            self.counts.longest_turn = self.counts.longest_turn.max(turn);
            self.load_longest_turn = self.load_longest_turn.max(turn);
        }
    }

    /// Takes every waiting TCP connection, or closes it at once when it is over a cap.
    fn accept(&mut self, now: Instant, unread: &mut Vec<Token>) {
        loop {
            match self.listener.accept() {
                Ok((socket, peer)) => {
                    if let Some(token) = self.admit(socket, peer, now) {
                        // Bytes may have come before it was registered.
                        unread.push(token);
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => {
                    tracing::warn!(%error, "media accept failed");
                    return;
                }
            }
        }
    }

    fn admit(&mut self, mut socket: TcpStream, peer: SocketAddr, now: Instant) -> Option<Token> {
        let streams = &self.tcp.streams;
        let from_source = streams
            .values()
            .filter(|stream| stream.conn.peer.ip() == peer.ip())
            .count();
        let unverified = streams
            .values()
            .filter(|stream| stream.owner.is_none())
            .count();
        if streams.len() >= self.config.tcp_streams
            || from_source >= self.config.tcp_per_source
            || unverified >= self.config.tcp_unverified
        {
            let reason = if streams.len() >= self.config.tcp_streams
                || unverified >= self.config.tcp_unverified
            {
                "budget"
            } else {
                "source_cap"
            };
            if crate::peer_ips_enabled() {
                tracing::debug!(%peer, reason, "media dropped");
            } else {
                tracing::debug!(reason, "media dropped");
            }
            return None;
        }
        let _ = socket.set_nodelay(true);
        let token = Token(self.tcp.next);
        self.tcp.next += 1;
        if let Err(error) = self
            .tcp
            .registry
            .register(&mut socket, token, Interest::READABLE)
        {
            tracing::warn!(%error, "media TCP register failed");
            return None;
        }
        self.tcp.by_peer.insert(peer, token);
        self.tcp.streams.insert(
            token,
            Stream {
                conn: Conn::new(socket, peer),
                opened: now,
                heard: now,
                owner: None,
                writing: false,
                closed: false,
            },
        );
        Some(token)
    }

    /// Reads one stream's frames up to its budget. An unverified stream must start with
    /// STUN; anything else closes it.
    fn read_stream(&mut self, token: Token, now: Instant) {
        let Some(stream) = self.tcp.streams.get_mut(&token) else {
            return;
        };
        let mut frames = Vec::new();
        let end = stream.conn.read(STREAM_READ, |frame| {
            frames.push(frame.to_vec());
            true
        });
        let peer = stream.conn.peer;
        if !frames.is_empty() {
            stream.heard = now;
        }
        for frame in frames {
            let owner = self.tcp.streams.get(&token).and_then(|stream| stream.owner);
            if owner.is_none() && !is_stun(&frame) {
                self.close_stream(token);
                return;
            }
            let taken = self.receive(&frame, Protocol::Tcp, peer, now);
            if let (None, Some(id)) = (owner, taken) {
                if let Some(stream) = self.tcp.streams.get_mut(&token) {
                    stream.owner = Some(id);
                }
            }
        }
        match end {
            Readout::Drained => {}
            Readout::More => self.tcp.unread.push(token),
            Readout::Closed => self.close_stream(token),
        }
    }

    fn close_stream(&mut self, token: Token) {
        if let Some(stream) = self.tcp.close(token) {
            self.by_addr.remove(&(Protocol::Tcp, stream.conn.peer));
            if crate::peer_ips_enabled() {
                tracing::debug!(peer = %stream.conn.peer, "media TCP stream closed");
            } else {
                tracing::debug!("media TCP stream closed");
            }
        }
    }

    /// The earliest `Rtc` timeout.
    fn deadline(&self) -> Instant {
        let later = Instant::now() + TICK;
        self.peers
            .values()
            .map(|peer| peer.timeout)
            .min()
            .map_or(later, |soonest| soonest.min(later))
    }

    /// Runs every queued command. False on `Shutdown` or once every handle is gone.
    fn commands(&mut self) -> bool {
        loop {
            let command = match self.inbox.try_recv() {
                Ok(command) => command,
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => return false,
            };
            let now = Instant::now();
            match command {
                Command::Join {
                    room_id,
                    user_id,
                    offer,
                    reply,
                } => self.join(room_id, user_id, &offer, reply, now),
                Command::Offer {
                    call_id,
                    offer,
                    reply,
                } => self.renegotiate(&call_id, &offer, reply),
                Command::State {
                    call_id,
                    muted,
                    deafened,
                } => {
                    if let Some(peer) = self.peer_mut(&call_id) {
                        peer.muted = muted;
                        peer.deafened = deafened;
                        if muted {
                            peer.speech.hush();
                        }
                    }
                    self.replan = true;
                }
                Command::Moderate {
                    call_id,
                    silenced,
                    hushed,
                } => {
                    if let Some(peer) = self.peer_mut(&call_id) {
                        peer.silenced = silenced;
                        peer.hushed = hushed;
                        if silenced {
                            peer.speech.hush();
                        }
                    }
                    self.replan = true;
                }
                Command::Quality { call_id, video } => {
                    if let Some(peer) = self.peer_mut(&call_id) {
                        peer.quality = video;
                    }
                    self.replan = true;
                }
                Command::Watch {
                    call_id,
                    video,
                    reply,
                } => self.watch(&call_id, video, reply, now),
                Command::EndShare { call_id } => {
                    if let Some(id) = self.by_call.get(&call_id).copied() {
                        self.stop_share(id);
                    }
                }
                Command::Leave { call_id } => {
                    if let Some(id) = self.by_call.get(&call_id).copied() {
                        self.remove(id, None);
                    }
                }
                Command::Shutdown => return false,
            }
        }
    }

    fn join(&mut self, room_id: String, user_id: String, offer: &str, reply: Reply, now: Instant) {
        let starts_share = sdp::share_sending(offer);
        let Ok(offer) = SdpOffer::from_sdp_string(offer) else {
            let _ = reply.send(Err(Refused::BadSdp));
            return;
        };
        let sharer = self.sharer(&room_id);
        if starts_share && sharer.is_some_and(|sharer| sharer.user_id != user_id) {
            tracing::info!(
                call_id = "none",
                room_id = %room_id,
                reason = "share_taken",
                "share refused"
            );
            let _ = reply.send(Err(Refused::ShareTaken));
            return;
        }
        let replaced: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.user_id == user_id)
            .map(|(id, _)| *id)
            .collect();
        for id in replaced {
            self.remove(id, None);
        }
        let mut rtc = rtc_config(&self.crypto, &self.cert, self.config.bwe_start_kbps).build(now);
        for candidate in candidates(self.public, self.lan) {
            match candidate {
                Ok(candidate) => {
                    rtc.add_local_candidate(candidate);
                }
                Err(_error) => {
                    tracing::warn!(direction = "offer", reason = "ice", "media failed");
                    let _ = reply.send(Err(Refused::Unavailable));
                    return;
                }
            }
        }
        let answer = match rtc.sdp_api().accept_offer(offer) {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(
                    direction = "offer",
                    reason = crate::rtc_reason(&error),
                    "media failed"
                );
                let _ = reply.send(Err(Refused::BadSdp));
                return;
            }
        };
        self.next_id += 1;
        let id = self.next_id;
        let call_id = self.call_id();
        let peer = Peer {
            call_id: call_id.clone(),
            room_id: room_id.clone(),
            user_id,
            rtc,
            publish: None,
            audio_pt: None,
            slots: Slots::new(),
            audio_rebase: HashMap::new(),
            told: Vec::new(),
            connected: false,
            joined_at: now,
            heard_at: now,
            muted: false,
            deafened: false,
            silenced: false,
            hushed: false,
            speech: Speech::new(),
            audio: audio_budget(self.config.audio_kbps, now),
            arrival: Arrival::default(),
            camera: None,
            camera_on: false,
            share: None,
            share_on: false,
            sharing: false,
            layers: [
                Inbound::new(self.config.camera_high_kbps, now),
                Inbound::new(self.config.camera_low_kbps, now),
                Inbound::new(self.config.share_kbps, now),
            ],
            screens: Vec::new(),
            watch: None,
            probing: None,
            link: Link::default(),
            quality: Quality::High,
            twcc: None,
            remb: None,
            audio_sent: 0,
            audio_kbps: 0,
            video_sent: 0,
            video_kbps: 0,
            loss: None,
            rtt: None,
            rtt_least: None,
            unpadded: 0,
            padded_at: None,
            full: false,
            congested: false,
            told_video: None,
            told_videos: Vec::new(),
            timeout: now,
            lost: None,
        };
        self.peers.insert(id, peer);
        self.by_call.insert(call_id.clone(), id);
        self.rooms.entry(room_id).or_default().members.push(id);
        self.drain(id);
        let camera = self.camera_changed(id);
        let share = self.share_changed(id);
        self.seat(id);
        self.settle();
        tracing::info!(%call_id, camera, share, "media joined");
        let _ = reply.send(Ok(Answer {
            call_id,
            sdp: answer.to_sdp_string(),
            camera,
            share,
        }));
    }

    fn renegotiate(&mut self, call_id: &str, offer: &str, reply: Reply) {
        let Some(id) = self.by_call.get(call_id).copied() else {
            let _ = reply.send(Err(Refused::NotFound));
            return;
        };
        let starts_share = sdp::share_sending(offer);
        let Ok(offer) = SdpOffer::from_sdp_string(offer) else {
            let _ = reply.send(Err(Refused::BadSdp));
            return;
        };
        let Some(peer) = self.peers.get(&id) else {
            let _ = reply.send(Err(Refused::NotFound));
            return;
        };
        let taken = self
            .rooms
            .get(&peer.room_id)
            .and_then(|room| room.sharer)
            .is_some_and(|sharer| sharer != id);
        if starts_share && !peer.share_on && taken {
            tracing::info!(
                call_id,
                room_id = %peer.room_id,
                reason = "share_taken",
                "share refused"
            );
            let _ = reply.send(Err(Refused::ShareTaken));
            return;
        }
        let Some(peer) = self.peers.get_mut(&id) else {
            let _ = reply.send(Err(Refused::NotFound));
            return;
        };
        let answer = match peer.rtc.sdp_api().accept_offer(offer) {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(
                    call_id,
                    direction = "offer",
                    reason = crate::rtc_reason(&error),
                    "media failed"
                );
                let _ = reply.send(Err(Refused::BadSdp));
                return;
            }
        };
        self.drain(id);
        let camera = self.camera_changed(id);
        let share = self.share_changed(id);
        self.settle();
        let _ = reply.send(Ok(Answer {
            call_id: call_id.to_string(),
            sdp: answer.to_sdp_string(),
            camera,
            share,
        }));
    }

    /// Validates and replaces `call_id`'s video subscriptions. Slot 0 is always planned first,
    /// followed by tile slots in the order subscribed.
    fn watch(
        &mut self,
        call_id: &str,
        subs: Vec<Subscription>,
        reply: tokio::sync::oneshot::Sender<Result<(), Refused>>,
        _now: Instant,
    ) {
        let Some(id) = self.by_call.get(call_id).copied() else {
            let _ = reply.send(Err(Refused::NotFound));
            return;
        };
        let Some(peer) = self.peers.get(&id) else {
            let _ = reply.send(Err(Refused::NotFound));
            return;
        };
        let room_users: Vec<&str> = self
            .rooms
            .get(&peer.room_id)
            .map(|room| {
                room.members
                    .iter()
                    .filter_map(|member| self.peers.get(member).map(|p| p.user_id.as_str()))
                    .collect()
            })
            .unwrap_or_default();

        if subs.len() > peer.screens.len() {
            let _ = reply.send(Err(Refused::BadFrame));
            return;
        }
        let mut seen_slots = Vec::with_capacity(subs.len());
        let mut keep_showing = vec![false; peer.screens.len()];
        let mut seen_sources: Vec<(&str, VideoKind)> = Vec::with_capacity(subs.len());
        let mut main_entry: Option<WatchEntry> = None;
        let mut tile_entries: Vec<WatchEntry> = Vec::with_capacity(subs.len());

        for sub in &subs {
            if sub.max == Quality::Off {
                let _ = reply.send(Err(Refused::BadFrame));
                return;
            }
            let Some(slot) = peer
                .screens
                .iter()
                .position(|screen| screen.mid.to_string() == sub.mid)
            else {
                let _ = reply.send(Err(Refused::BadFrame));
                return;
            };
            if seen_slots.contains(&slot) {
                let _ = reply.send(Err(Refused::BadFrame));
                return;
            }
            seen_slots.push(slot);
            match &sub.target {
                WatchTarget::Auto => {
                    if slot != 0 {
                        let _ = reply.send(Err(Refused::BadFrame));
                        return;
                    }
                    keep_showing[slot] = true;
                }
                WatchTarget::Source { user_id, kind } => {
                    if user_id == &peer.user_id || !room_users.contains(&user_id.as_str()) {
                        let _ = reply.send(Err(Refused::BadFrame));
                        return;
                    }
                    let key = (user_id.as_str(), *kind);
                    if seen_sources.contains(&key) {
                        let _ = reply.send(Err(Refused::BadFrame));
                        return;
                    }
                    seen_sources.push(key);
                    keep_showing[slot] =
                        peer.screens[slot]
                            .showing
                            .is_some_and(|(publisher, layer)| {
                                layer.kind() == *kind
                                    && self
                                        .peers
                                        .get(&publisher)
                                        .is_some_and(|p| p.user_id == *user_id)
                            });
                }
            }
            let entry = WatchEntry {
                slot,
                target: sub.target.clone(),
                max: sub.max,
            };
            if slot == 0 {
                main_entry = Some(entry);
            } else {
                tile_entries.push(entry);
            }
        }

        let mut ordered =
            Vec::with_capacity(tile_entries.len() + usize::from(main_entry.is_some()));
        if let Some(main) = main_entry {
            ordered.push(main);
        }
        ordered.extend(tile_entries);

        // Only change slots after validating the whole request. A packet can arrive
        // before the next plan. Revoke old targets now, even if the replacement never
        // produces a keyframe. Automatic speaker and camera layer switches stay seamless.
        let mut changed = false;
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.watch = Some(ordered);
            for (screen, keep) in peer.screens.iter_mut().zip(keep_showing) {
                screen.wanted = None;
                if !keep {
                    changed |= screen.showing.take().is_some();
                }
            }
        }
        if changed {
            self.tell_slots(id);
        }
        self.replan = true;
        let _ = reply.send(Ok(()));
    }

    /// Reads whether `id`'s camera m-line sends, after an offer. A camera that stops forgets
    /// its layers, so a restart waits for fresh frames.
    fn camera_changed(&mut self, id: PeerId) -> bool {
        let Some(peer) = self.peers.get_mut(&id) else {
            return false;
        };
        let on = peer
            .camera
            .and_then(|mid| peer.rtc.media(mid))
            .is_some_and(|media| media.direction().is_receiving());
        if on != peer.camera_on {
            peer.camera_on = on;
            tracing::info!(
                call_id = %peer.call_id,
                room_id = %peer.room_id,
                source = "camera",
                on,
                "video publish"
            );
            for layer in &mut peer.layers[..2] {
                layer.restart();
            }
            self.replan = true;
        }
        on
    }

    /// Reads whether `id`'s share m-line sends, after an offer, and whether they hold the
    /// room's share. A share starts when the m-line starts sending and nobody else holds it;
    /// the offer was refused before this if someone did. It stops when the m-line stops.
    fn share_changed(&mut self, id: PeerId) -> bool {
        let Some(peer) = self.peers.get_mut(&id) else {
            return false;
        };
        let on = peer
            .share
            .and_then(|mid| peer.rtc.media(mid))
            .is_some_and(|media| media.direction().is_receiving());
        let started = on && !peer.share_on;
        peer.share_on = on;
        if !on {
            self.stop_share(id);
            return false;
        }
        if started {
            let free = self
                .rooms
                .get(&peer.room_id)
                .is_some_and(|room| room.sharer.is_none_or(|sharer| sharer == id));
            if free {
                peer.sharing = true;
                tracing::info!(
                    call_id = %peer.call_id,
                    room_id = %peer.room_id,
                    source = "share",
                    on = true,
                    "video publish"
                );
                peer.layers[Layer::Share.index()].restart();
                let room_id = peer.room_id.clone();
                if let Some(room) = self.rooms.get_mut(&room_id) {
                    room.sharer = Some(id);
                }
                self.replan = true;
            }
        }
        self.peers.get(&id).is_some_and(|peer| peer.sharing)
    }

    /// Ends `id`'s share, if they hold one. Listeners go back to a camera on its keyframe.
    fn stop_share(&mut self, id: PeerId) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if !peer.sharing {
            return;
        }
        peer.sharing = false;
        tracing::info!(
            call_id = %peer.call_id,
            room_id = %peer.room_id,
            source = "share",
            on = false,
            "video publish"
        );
        if let Some(room) = self.rooms.get_mut(&peer.room_id) {
            if room.sharer == Some(id) {
                room.sharer = None;
            }
        }
        self.replan = true;
    }

    /// The participant holding `room_id`'s share.
    fn sharer(&self, room_id: &str) -> Option<&Peer> {
        let sharer = self.rooms.get(room_id)?.sharer?;
        self.peers.get(&sharer)
    }

    /// Reconciles audio slots for every member in `room_id`. In small calls (<= slot count)
    /// everyone gets a slot for everyone else; in large calls each listener gets the loudest
    /// current speakers, with hold time so slots do not flap.
    fn seat(&mut self, id: PeerId) {
        let Some(room_id) = self.peers.get(&id).map(|peer| peer.room_id.clone()) else {
            return;
        };
        self.reconcile_room(&room_id, Instant::now());
    }

    fn reconcile_room(&mut self, room_id: &str, now: Instant) {
        let members = self.members(room_id);
        let roster: Vec<(PeerId, bool, f32)> = members
            .iter()
            .filter_map(|id| {
                self.peers.get(id).map(|peer| {
                    let speaking = peer.audible() && peer.speech.speaking(now);
                    (*id, speaking, peer.speech.level())
                })
            })
            .collect();
        for member in members {
            let changed = self
                .peers
                .get_mut(&member)
                .is_some_and(|peer| peer.slots.reconcile(member, &roster, now));
            if changed {
                self.tell_slots(member);
            }
        }
    }

    /// Takes `id` out of its room and frees its slots. `lost` is told to the API; a leave
    /// the API asked for is not.
    fn remove(&mut self, id: PeerId, lost: Option<Lost>) {
        let Some(mut peer) = self.peers.remove(&id) else {
            return;
        };
        peer.rtc.disconnect();
        self.by_call.remove(&peer.call_id);
        self.by_addr.retain(|_, owner| *owner != id);
        let owned: Vec<Token> = self
            .tcp
            .streams
            .iter()
            .filter(|(_, stream)| stream.owner == Some(id))
            .map(|(token, _)| *token)
            .collect();
        for token in owned {
            self.close_stream(token);
        }
        self.forward.retain(|(origin, _)| *origin != id);
        self.asks.retain(|(asker, _)| *asker != id);
        self.replan = true;
        if let Some(lost) = lost {
            tracing::info!(call_id = %peer.call_id, ?lost, "media lost");
            self.events.tell(Event::Left {
                call_id: peer.call_id.clone(),
                lost,
            });
        }
        let members = match self.rooms.get_mut(&peer.room_id) {
            Some(room) => {
                room.members.retain(|member| *member != id);
                room.floor.forget(&id);
                if room.sharer == Some(id) {
                    room.sharer = None;
                }
                room.members.clone()
            }
            None => Vec::new(),
        };
        if members.is_empty() {
            self.rooms.remove(&peer.room_id);
        }
        for member in members {
            let freed = self
                .peers
                .get_mut(&member)
                .is_some_and(|other| other.slots.release(&id));
            if freed {
                self.reseat(member);
                self.tell_slots(member);
            }
        }
    }

    /// Fills `id`'s free slots with members who have none, as after someone left a full room.
    fn reseat(&mut self, id: PeerId) {
        let Some(room_id) = self.peers.get(&id).map(|peer| peer.room_id.clone()) else {
            return;
        };
        for other in self.members(&room_id) {
            if other == id {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.slots.assign(other);
            }
        }
    }

    fn members(&self, room_id: &str) -> Vec<PeerId> {
        self.rooms
            .get(room_id)
            .map(|room| room.members.clone())
            .unwrap_or_default()
    }

    /// Sends `id`'s slot map if it changed, and logs any per-slot video transitions.
    fn tell_slots(&mut self, id: PeerId) {
        let Some(peer) = self.peers.get(&id) else {
            return;
        };
        let explicit = peer.watch.is_some();
        let slot_logs: Vec<_> = peer
            .screens
            .iter()
            .enumerate()
            .filter_map(|(idx, screen)| {
                if screen.showing == screen.logged_showing {
                    return None;
                }
                let old = screen.logged_showing;
                let new = screen.showing;
                let why = match (old, new) {
                    (_, Some((_, Layer::Share))) => SlotWhy::ShareStarted,
                    (Some((old_p, Layer::Low)), Some((new_p, Layer::High))) if old_p == new_p => {
                        SlotWhy::LayerUp
                    }
                    (Some((old_p, Layer::High)), Some((new_p, Layer::Low))) if old_p == new_p => {
                        SlotWhy::LayerDown
                    }
                    (Some((old_p, Layer::Share)), _) => {
                        if !self.peers.contains_key(&old_p) {
                            SlotWhy::PublisherLeft
                        } else if self.peers.get(&old_p).is_some_and(|p| !p.share_live()) {
                            SlotWhy::ShareStopped
                        } else {
                            match screen.empty_why {
                                EmptyWhy::Deafened => SlotWhy::Deafened,
                                EmptyWhy::QualityOff => SlotWhy::QualityOff,
                                EmptyWhy::Link => SlotWhy::Link,
                                EmptyWhy::Budget => SlotWhy::Budget,
                                _ if explicit => SlotWhy::Watch,
                                _ => SlotWhy::Floor,
                            }
                        }
                    }
                    (_, Some((_, Layer::High | Layer::Low))) => {
                        let pinned = peer.watch.as_ref().is_some_and(|entries| {
                            entries.iter().any(|entry| {
                                entry.slot == idx
                                    && matches!(entry.target, WatchTarget::Source { .. })
                            })
                        });
                        if pinned {
                            SlotWhy::Watch
                        } else {
                            SlotWhy::Floor
                        }
                    }
                    (Some((old_p, _)), None) => {
                        if !self.peers.contains_key(&old_p) {
                            SlotWhy::PublisherLeft
                        } else {
                            match screen.empty_why {
                                EmptyWhy::Deafened => SlotWhy::Deafened,
                                EmptyWhy::QualityOff => SlotWhy::QualityOff,
                                EmptyWhy::Link => SlotWhy::Link,
                                EmptyWhy::Budget => SlotWhy::Budget,
                                _ => SlotWhy::NoSource,
                            }
                        }
                    }
                    (None, None) => SlotWhy::NoSource,
                };
                let (from, layer) = match new {
                    Some((publisher, layer)) => (
                        self.peers
                            .get(&publisher)
                            .map_or("none", |p| p.call_id.as_str())
                            .to_string(),
                        layer.as_str(),
                    ),
                    None => ("none".to_string(), "none"),
                };
                Some((idx, peer.call_id.clone(), screen.mid, from, layer, why, new))
            })
            .collect();
        for (idx, call_id, mid, from, layer, why, new_showing) in slot_logs {
            tracing::info!(
                %call_id,
                %mid,
                %from,
                layer,
                why = why.as_str(),
                "video slot"
            );
            if let Some(screen) = self
                .peers
                .get_mut(&id)
                .and_then(|peer| peer.screens.get_mut(idx))
            {
                screen.logged_showing = new_showing;
            }
        }
        let Some(peer) = self.peers.get(&id) else {
            return;
        };
        let audio: Vec<Slot> = peer
            .slots
            .held()
            .filter_map(|(mid, other)| {
                self.peers.get(other).map(|other| Slot {
                    mid: mid.to_string(),
                    user_id: other.user_id.clone(),
                })
            })
            .collect();
        let slot_of = |screen: &Screen| {
            let (publisher, layer) = screen.showing?;
            self.peers.get(&publisher).map(|publisher| VideoSlot {
                mid: screen.mid.to_string(),
                user_id: publisher.user_id.clone(),
                kind: layer.kind(),
                layer,
            })
        };
        let video = peer.screens.first().and_then(slot_of);
        let videos: Vec<VideoSlot> = peer.screens.iter().filter_map(slot_of).collect();
        if audio == peer.told && video == peer.told_video && videos == peer.told_videos {
            return;
        }
        let call_id = peer.call_id.clone();
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.told.clone_from(&audio);
            peer.told_video.clone_from(&video);
            peer.told_videos.clone_from(&videos);
        }
        self.events.tell(Event::Slots {
            call_id,
            audio,
            video,
            videos,
        });
    }

    fn peer_mut(&mut self, call_id: &str) -> Option<&mut Peer> {
        let id = self.by_call.get(call_id)?;
        self.peers.get_mut(id)
    }

    fn call_id(&mut self) -> String {
        loop {
            let mut hasher = self.ids.build_hasher();
            hasher.write_u64(self.next_id);
            let call_id = format!("c-{:016x}", hasher.finish());
            if !self.by_call.contains_key(&call_id) {
                return call_id;
            }
            self.next_id += 1;
        }
    }

    /// Reads the datagrams waiting on the socket, up to `READ_BATCH`. True if it stopped there
    /// with more perhaps waiting: readiness is edge-triggered, so only reading to `WouldBlock`
    /// earns another event, and `run` must come back without one.
    fn read(&mut self, buf: &mut [u8]) -> bool {
        for _ in 0..READ_BATCH {
            match self.socket.recv_from(buf) {
                Ok((n, source)) => {
                    let now = Instant::now();
                    if let Some(packet) = buf.get(..n) {
                        self.receive(packet, Protocol::Udp, source, now);
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                // An ICMP error from an earlier send, which Windows reports as a reset. Not this
                // read's problem, and stopping here would lose the socket's readiness.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                    ) =>
                {
                    tracing::debug!(reason = "icmp", "media dropped");
                }
                Err(error) => {
                    tracing::warn!(%error, "media read failed");
                    return false;
                }
            }
        }
        true
    }

    /// One datagram, or one frame from a TCP stream. Over its source's budget, or for
    /// nobody, it is dropped. An address no participant uses yet gets through only as STUN
    /// carrying a participant's ICE username. Returns the participant that took it.
    fn receive(
        &mut self,
        packet: &[u8],
        proto: Protocol,
        source: SocketAddr,
        now: Instant,
    ) -> Option<PeerId> {
        if !self.sources.contains_key(&source) && self.sources.len() >= SOURCES {
            tracing::debug!(reason = "source_cap", "media dropped");
            return None;
        }
        let (rate, burst) = (self.config.packets_per_second, self.config.packet_burst);
        let budget = self
            .sources
            .entry(source)
            .or_insert_with(|| Bucket::new(rate, burst, now));
        if !budget.take(1, now) {
            self.counts.source_dropped += 1;
            return None;
        }
        let known = self.by_addr.get(&(proto, source)).copied();
        if known.is_none() && !is_stun(packet) {
            return None;
        }
        let contents = DatagramRecv::try_from(packet).ok()?;
        // The socket binds every interface, so the destination is always the public
        // candidate. A LAN candidate's traffic is answered the same way.
        let input = Input::Receive(
            now,
            Receive {
                proto,
                source,
                destination: self.public,
                contents,
            },
        );
        let known = known.filter(|id| self.peers.get(id).is_some_and(|p| p.rtc.accepts(&input)));
        let id = known.or_else(|| {
            self.peers
                .iter()
                .find(|(_, peer)| peer.rtc.accepts(&input))
                .map(|(id, _)| *id)
        })?;
        self.by_addr.insert((proto, source), id);
        let peer = self.peers.get_mut(&id)?;
        peer.heard_at = now;
        if let Err(error) = peer.rtc.handle_input(input) {
            tracing::warn!(call_id = %peer.call_id, direction = "input", reason = crate::rtc_reason(&error), "media failed");
            peer.rtc.disconnect();
        }
        self.drain(id);
        self.forward_all(now);
        self.settle();
        Some(id)
    }

    /// Fills the slots of everyone in `fresh`.
    fn settle(&mut self) {
        if self.fresh.is_empty() {
            return;
        }
        let mut fresh = std::mem::take(&mut self.fresh);
        fresh.dedup();
        for id in fresh {
            self.reseat(id);
            self.tell_slots(id);
        }
    }

    /// Timeouts, deadlines, speaking, load, and the dead.
    fn tick(&mut self, now: Instant) {
        self.events.flush();
        let due: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.timeout <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            if let Some(peer) = self.peers.get_mut(&id) {
                if let Err(error) = peer.rtc.handle_input(Input::Timeout(now)) {
                    tracing::warn!(call_id = %peer.call_id, direction = "input", reason = crate::rtc_reason(&error), "media failed");
                    peer.rtc.disconnect();
                }
            }
            self.drain(id);
        }
        self.forward_all(now);
        self.settle();

        for peer in self.peers.values_mut() {
            if peer.lost.is_some() {
                continue;
            }
            if !peer.connected
                && now.saturating_duration_since(peer.joined_at) >= self.config.connect_timeout
            {
                peer.lost = Some(Lost::Timeout);
            } else if peer.connected
                && now.saturating_duration_since(peer.heard_at) >= self.config.consent_timeout
            {
                peer.lost = Some(Lost::Gone);
            }
        }
        let dead: Vec<(PeerId, Lost)> = self
            .peers
            .iter()
            .filter_map(|(id, peer)| peer.lost.map(|lost| (*id, lost)))
            .collect();
        for (id, lost) in dead {
            self.remove(id, Some(lost));
        }

        let sweep = now.saturating_duration_since(self.scanned_at) >= SCAN_EVERY;
        if sweep {
            self.scanned_at = now;
            self.speaking(now);
        }
        if self.replan || now.saturating_duration_since(self.planned_at) >= PLAN_EVERY {
            self.plan(now);
        }
        for peer in self.peers.values_mut() {
            if peer.connected {
                for screen in &mut peer.screens {
                    if !screen.empty_logged
                        && screen.empty_since.is_some_and(|since| {
                            now.saturating_duration_since(since) >= EMPTY_LOG_AFTER
                        })
                    {
                        screen.empty_logged = true;
                        tracing::info!(
                            call_id = %peer.call_id,
                            mid = %screen.mid,
                            why = screen.empty_why.as_str(),
                            "video slot empty"
                        );
                    }
                }
            }
            for layer in [Layer::High, Layer::Low, Layer::Share] {
                let inbound = &mut peer.layers[layer.index()];
                if inbound.asks > 0
                    && inbound
                        .asks_logged_at
                        .is_none_or(|at| now.saturating_duration_since(at) >= KEYFRAME_ASKS_EVERY)
                {
                    let count = std::mem::take(&mut inbound.asks);
                    inbound.asks_logged_at = Some(now);
                    tracing::info!(
                        call_id = %peer.call_id,
                        layer = layer.as_str(),
                        count,
                        "keyframe asks"
                    );
                }
            }
        }
        if sweep {
            self.expire_streams(now);
        }
        let since = now.saturating_duration_since(self.swept_at);
        if since >= Duration::from_secs(1) {
            self.swept_at = now;
            for peer in self.peers.values_mut() {
                let sent = std::mem::take(&mut peer.audio_sent);
                peer.audio_kbps = sent.saturating_mul(8) / since.as_millis().max(1) as u64;
                let sent = std::mem::take(&mut peer.video_sent);
                peer.video_kbps = sent.saturating_mul(8) / since.as_millis().max(1) as u64;
                let queue = peer
                    .rtt
                    .zip(peer.rtt_least)
                    .map(|(rtt, least)| rtt.saturating_sub(least));
                let full = video::congested(
                    peer.audio_kbps,
                    peer.video_kbps,
                    peer.twcc,
                    peer.loss,
                    queue,
                );
                peer.congested = full && peer.full;
                peer.full = full;
                if !peer.screens.is_empty() {
                    let showing: Vec<_> = peer
                        .screens
                        .iter()
                        .map(|screen| screen.showing.map(|(_, layer)| layer))
                        .collect();
                    let wanted: Vec<_> = peer
                        .screens
                        .iter()
                        .map(|screen| screen.wanted.map(|(_, layer)| layer))
                        .collect();
                    tracing::debug!(
                        call_id = %peer.call_id,
                        twcc = ?peer.twcc,
                        remb = ?peer.remb,
                        audio_kbps = peer.audio_kbps,
                        video_kbps = peer.video_kbps,
                        loss = ?peer.loss,
                        queue_ms = ?queue.map(|queue| queue.as_millis()),
                        congested = peer.congested,
                        probing = ?peer.probing,
                        ?showing,
                        ?wanted,
                        room = ?peer.link.room(),
                        "link"
                    );
                }
            }
            self.sources
                .retain(|_, bucket| now.saturating_duration_since(bucket.used()) < SOURCE_IDLE);
        }
        if now.saturating_duration_since(self.reported_at) >= REPORT_EVERY {
            self.reported_at = now;
            self.report();
        }
        let since = now.saturating_duration_since(self.load_at);
        if since >= LOAD_EVERY {
            let egress_kbps = self.egress.saturating_mul(8) / since.as_millis().max(1) as u64;
            let longest_turn_ms = std::mem::take(&mut self.load_longest_turn).as_millis() as u64;
            self.egress = 0;
            self.load_at = now;
            self.events.hint(Event::Load {
                egress_kbps,
                participants: self.peers.len(),
                longest_turn_ms,
            });
        }
    }

    /// Logs the counters while anyone is in a call, and starts them over.
    fn report(&mut self) {
        let counts = std::mem::take(&mut self.counts);
        if self.peers.is_empty() {
            return;
        }
        tracing::info!(
            peers = self.peers.len(),
            audio_dropped = counts.audio_dropped,
            send_dropped = counts.send_dropped,
            video_dropped = counts.video_dropped,
            source_dropped = counts.source_dropped,
            keyframe_asks = counts.keyframe_asks,
            longest_turn_ms = counts.longest_turn.as_millis() as u64,
            longest_gap_ms = counts.longest_gap.as_millis() as u64,
            audio_late_ms = counts.audio_late.as_millis() as u64,
            tcp_sent = counts.tcp_sent,
            "media counters"
        );
    }

    /// Closes TCP streams that failed, never verified in time, or went quiet.
    fn expire_streams(&mut self, now: Instant) {
        let (handshake, idle) = (self.config.tcp_handshake, self.config.tcp_idle);
        let expired: Vec<Token> = self
            .tcp
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream.closed
                    || (stream.owner.is_none()
                        && now.saturating_duration_since(stream.opened) >= handshake)
                    || now.saturating_duration_since(stream.heard) >= idle
            })
            .map(|(token, _)| *token)
            .collect();
        for token in expired {
            self.close_stream(token);
        }
    }

    fn speaking(&mut self, now: Instant) {
        let mut large_rooms = Vec::new();
        for (room_id, room) in &mut self.rooms {
            let loud: Vec<(PeerId, f32)> = room
                .members
                .iter()
                .filter_map(|id| self.peers.get(id).map(|peer| (*id, peer)))
                .filter(|(_, peer)| peer.audible() && peer.speech.speaking(now))
                .map(|(id, peer)| (id, peer.speech.level()))
                .collect();
            if room.floor.hear(&loud, now) {
                self.replan = true;
            }
            let user_ids: Vec<String> = room
                .members
                .iter()
                .filter_map(|id| self.peers.get(id))
                .filter(|peer| peer.audible() && peer.speech.speaking(now))
                .map(|peer| peer.user_id.clone())
                .collect();
            if let Some(user_ids) = room.announced.due(user_ids, now) {
                self.events.hint(Event::Speaking {
                    room_id: room_id.clone(),
                    user_ids,
                });
            }
            let count = room.members.len();
            if count > 1
                && room.members.iter().any(|id| {
                    self.peers
                        .get(id)
                        .is_some_and(|peer| peer.slots.capacity() + 1 < count)
                })
            {
                large_rooms.push(room_id.clone());
            }
        }
        for room_id in large_rooms {
            self.reconcile_room(&room_id, now);
        }
    }

    /// Polls one `Rtc` until it returns its next timeout.
    fn drain(&mut self, id: PeerId) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let mut sink = Sink {
            socket: &self.socket,
            tcp: &mut self.tcp,
            events: &mut self.events,
            egress: &mut self.egress,
            forward: &mut self.forward,
            asks: &mut self.asks,
            fresh: &mut self.fresh,
            counts: &mut self.counts,
            video_slots: self.config.video_slots,
        };
        drain(id, peer, &mut sink);
    }

    /// Copies each queued audio frame to every listener in its room, and each camera or share
    /// frame to the listeners whose video slot carries it. Then passes on keyframe requests.
    fn forward_all(&mut self, now: Instant) {
        while let Some((origin, data)) = self.forward.pop_front() {
            let Some(publisher) = self.peers.get_mut(&origin) else {
                continue;
            };
            if publisher.camera == Some(data.mid) {
                let layer = Layer::of_rid(data.rid.as_deref());
                self.forward_video(origin, &data, layer, now);
                continue;
            }
            if publisher.share == Some(data.mid) {
                if publisher.sharing {
                    self.forward_video(origin, &data, Layer::Share, now);
                }
                continue;
            }
            if !publisher.audible() {
                continue;
            }
            publisher.speech.hear(data.ext_vals.audio_level, now);
            let size = u32::try_from(data.data.len()).unwrap_or(u32::MAX);
            if !publisher.audio.take(size, now) {
                self.counts.audio_dropped += 1;
                continue;
            }
            // The low 32 bits are the RTP timestamp, whether or not str0m extended it.
            let late = publisher
                .arrival
                .late(data.network_time, data.time.numer() as u32);
            self.counts.audio_late = self.counts.audio_late.max(late);
            let Some(room) = self.rooms.get(&publisher.room_id) else {
                continue;
            };
            for &listener in &room.members {
                if listener == origin {
                    continue;
                }
                let Some(peer) = self.peers.get_mut(&listener) else {
                    continue;
                };
                if peer.deafened || peer.hushed || !peer.connected {
                    continue;
                }
                let Some(mid) = peer.slots.mid_of(&origin).copied() else {
                    continue;
                };
                let time = data.time.rebase(Frequency::FORTY_EIGHT_KHZ).numer();
                let out = peer
                    .audio_rebase
                    .entry(mid)
                    .or_default()
                    .map_hz(origin, time, 48_000, now);
                let at = MediaTime::new(out, Frequency::FORTY_EIGHT_KHZ);
                let Some(writer) = peer.rtc.writer(mid) else {
                    continue;
                };
                let Some(pt) = writer.match_params(data.params) else {
                    continue;
                };
                let written = writer.write(pt, data.network_time, at, data.data.clone());
                peer.audio_pt = Some(pt);
                peer.audio_sent += u64::from(size) + AUDIO_HEADERS;
                if let Err(error) = written {
                    tracing::warn!(call_id = %peer.call_id, direction = "audio", reason = crate::rtc_reason(&error), "media failed");
                    peer.rtc.disconnect();
                }
                let mut sink = Sink {
                    socket: &self.socket,
                    tcp: &mut self.tcp,
                    events: &mut self.events,
                    egress: &mut self.egress,
                    forward: &mut self.forward,
                    asks: &mut self.asks,
                    fresh: &mut self.fresh,
                    counts: &mut self.counts,
                    video_slots: self.config.video_slots,
                };
                release(listener, peer, &mut sink, now);
            }
        }
        for (asker, mid) in std::mem::take(&mut self.asks) {
            let showing = self
                .peers
                .get(&asker)
                .and_then(|peer| peer.screens.iter().find(|screen| screen.mid == mid))
                .and_then(|screen| screen.showing);
            if let Some((publisher, layer)) = showing {
                self.ask_keyframe(publisher, layer, now);
            }
        }
    }

    /// One camera or share frame on `layer`. Over its layer's budget it is dropped, and the
    /// layer stays dropped until a keyframe fits. Each listener slot showing this layer gets it;
    /// a slot waiting for this layer switches to it on a keyframe.
    fn forward_video(&mut self, origin: PeerId, data: &MediaData, layer: Layer, now: Instant) {
        let keyframe = data.is_keyframe();
        let size = u32::try_from(data.data.len()).unwrap_or(u32::MAX);
        let Some(publisher) = self.peers.get_mut(&origin) else {
            return;
        };
        let inbound = &mut publisher.layers[layer.index()];
        inbound.arrived = true;
        inbound.rid = data.rid;
        let was_broken = inbound.broken;
        let pass = inbound.admit(keyframe, size, now);
        if inbound.broken != was_broken {
            if inbound.broken {
                tracing::info!(
                    call_id = %publisher.call_id,
                    layer = layer.as_str(),
                    "video layer broken"
                );
            } else {
                tracing::info!(
                    call_id = %publisher.call_id,
                    layer = layer.as_str(),
                    "video layer back"
                );
            }
        }
        if !pass {
            self.counts.video_dropped += 1;
            if !was_broken {
                tracing::debug!(call_id = %publisher.call_id, reason = "budget", "media dropped");
            }
        }
        if !pass || !data.contiguous {
            self.ask_keyframe(origin, layer, now);
        }
        if !pass {
            return;
        }
        let Some(room) = self
            .peers
            .get(&origin)
            .and_then(|publisher| self.rooms.get(&publisher.room_id))
        else {
            return;
        };
        let source = (origin, layer);
        let time = data.time.rebase(Frequency::NINETY_KHZ).numer();
        let mut switched_listeners = Vec::new();
        for &listener in &room.members {
            if listener == origin {
                continue;
            }
            let Some(peer) = self.peers.get_mut(&listener) else {
                continue;
            };
            if peer.deafened || !peer.connected {
                continue;
            }
            let mut wrote_any = false;
            let mut switched_any = false;
            for idx in 0..peer.screens.len() {
                let switched = peer.screens[idx].showing != Some(source);
                if switched && !(keyframe && peer.screens[idx].wanted == Some(source)) {
                    continue;
                }
                let mid = peer.screens[idx].mid;
                let Some(pt) = peer
                    .rtc
                    .writer(mid)
                    .and_then(|writer| writer.match_params(data.params))
                else {
                    continue;
                };
                let out = peer.screens[idx].rebase.map(source, time, now);
                let Some(writer) = peer.rtc.writer(mid) else {
                    continue;
                };
                // Only a frame that went out moves the slot: a failed writer must not turn the
                // slot to a source no `call.slots` names.
                peer.screens[idx].showing = Some(source);
                if peer.screens[idx].showing == peer.screens[idx].wanted {
                    peer.screens[idx].empty_since = None;
                    peer.screens[idx].empty_logged = false;
                }
                let at = MediaTime::new(out, Frequency::NINETY_KHZ);
                peer.video_sent += u64::from(size) + AUDIO_HEADERS;
                if let Err(error) = writer.write(pt, data.network_time, at, data.data.clone()) {
                    tracing::warn!(call_id = %peer.call_id, direction = "video", reason = crate::rtc_reason(&error), "media failed");
                    peer.rtc.disconnect();
                    wrote_any = true;
                    break;
                }
                wrote_any = true;
                switched_any |= switched;
            }
            if wrote_any {
                let mut sink = Sink {
                    socket: &self.socket,
                    tcp: &mut self.tcp,
                    events: &mut self.events,
                    egress: &mut self.egress,
                    forward: &mut self.forward,
                    asks: &mut self.asks,
                    fresh: &mut self.fresh,
                    counts: &mut self.counts,
                    video_slots: self.config.video_slots,
                };
                release(listener, peer, &mut sink, now);
            }
            if switched_any {
                switched_listeners.push(listener);
            }
        }
        for listener in switched_listeners {
            self.tell_slots(listener);
        }
    }

    /// Asks a publisher for a keyframe on one layer, as often as `Inbound::may_ask` lets it. A
    /// layer that has not sent a frame has no rid to ask on yet.
    fn ask_keyframe(&mut self, publisher: PeerId, layer: Layer, now: Instant) {
        let Some(peer) = self.peers.get_mut(&publisher) else {
            return;
        };
        let mid = match layer {
            Layer::Share => peer.share,
            Layer::High | Layer::Low => peer.camera,
        };
        let Some(mid) = mid else {
            return;
        };
        let inbound = &mut peer.layers[layer.index()];
        if !inbound.may_ask(now) {
            return;
        }
        inbound.asked = Some(now);
        inbound.asks += 1;
        self.counts.keyframe_asks += 1;
        let rid = inbound.rid;
        if let Some(mut writer) = peer.rtc.writer(mid) {
            if let Err(error) = writer.request_keyframe(rid, KeyframeRequestKind::Pli) {
                tracing::debug!(call_id = %peer.call_id, direction = "video", reason = crate::rtc_reason(&error), "media failed");
            }
        }
        self.drain(publisher);
    }

    /// Chooses what every listener's video slots should carry. Without `call.watch`, slot 0 uses
    /// today's automatic rule (the room's share, else the newest floor holder with a live camera,
    /// else the first other camera in join order) and any additional slots stay empty. With
    /// `call.watch`, each listed mid follows its subscription in priority order (slot 0 first,
    /// then tiles in subscribed order) under the listener's link allocation and server ceiling.
    fn plan(&mut self, now: Instant) {
        self.replan = false;
        self.planned_at = now;
        let (
            mut audio_streams,
            mut share_streams,
            mut high_streams,
            mut main_low_streams,
            mut tile_streams,
        ) = (0u64, 0u64, 0u64, 0u64, 0u64);
        for room in self.rooms.values() {
            let sharer = room
                .sharer
                .filter(|id| self.peers.get(id).is_some_and(Peer::share_live));
            let cameras: Vec<PeerId> = room
                .members
                .iter()
                .copied()
                .filter(|id| self.peers.get(id).is_some_and(Peer::camera_live))
                .collect();
            for &id in &room.members {
                let Some(peer) = self.peers.get(&id) else {
                    continue;
                };
                if !peer.connected || peer.deafened {
                    continue;
                }
                audio_streams += peer.slots.held().count() as u64;
                if peer.screens.is_empty() || peer.quality == Quality::Off {
                    continue;
                }
                match &peer.watch {
                    None => {
                        if sharer.is_some_and(|sharer| sharer != id) {
                            share_streams += 1;
                        } else if cameras.iter().any(|camera| *camera != id) {
                            if peer.quality == Quality::High {
                                high_streams += 1;
                            } else {
                                main_low_streams += 1;
                            }
                        }
                    }
                    Some(entries) => {
                        for entry in entries {
                            match &entry.target {
                                WatchTarget::Auto => {
                                    if sharer.is_some_and(|sharer| sharer != id) {
                                        share_streams += 1;
                                    } else if cameras.iter().any(|camera| *camera != id) {
                                        if entry.max.min(peer.quality) == Quality::High {
                                            high_streams += 1;
                                        } else {
                                            main_low_streams += 1;
                                        }
                                    }
                                }
                                WatchTarget::Source { user_id, kind } => {
                                    let live_pub = room.members.iter().copied().find(|&other| {
                                        other != id
                                            && self.peers.get(&other).is_some_and(|p| {
                                                p.user_id == *user_id
                                                    && match kind {
                                                        VideoKind::Share => p.share_live(),
                                                        VideoKind::Camera => p.camera_live(),
                                                    }
                                            })
                                    });
                                    if live_pub.is_none() {
                                        continue;
                                    }
                                    match kind {
                                        VideoKind::Share => share_streams += 1,
                                        VideoKind::Camera => {
                                            if entry.slot == 0 {
                                                let max = entry.max.min(peer.quality);
                                                if max == Quality::High {
                                                    high_streams += 1;
                                                } else if max == Quality::Low {
                                                    main_low_streams += 1;
                                                }
                                            } else if peer.quality != Quality::Off {
                                                tile_streams += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let ceiling = video::ceiling(
            self.config.egress_kbps,
            audio_streams,
            share_streams,
            high_streams,
            main_low_streams,
            tile_streams,
        );
        let ids: Vec<PeerId> = self.peers.keys().copied().collect();
        for id in ids {
            self.plan_screen(id, ceiling, now);
        }
        self.sync_share_viewers();
    }

    /// Reports changes in who is actively watching each room's screen share to that share's owner.
    fn sync_share_viewers(&mut self) {
        let mut updates: Vec<Event> = Vec::new();
        for (room_id, room) in &mut self.rooms {
            let active_sharer = room
                .sharer
                .filter(|id| self.peers.get(id).is_some_and(Peer::share_live));
            if room.share_viewers_for != active_sharer {
                if let Some(prev) = room.share_viewers_for {
                    if !room.share_viewers.is_empty() {
                        if let Some(peer) = self.peers.get(&prev) {
                            updates.push(Event::ShareViewers {
                                room_id: room_id.clone(),
                                sharer_call_id: peer.call_id.clone(),
                                user_ids: Vec::new(),
                            });
                        }
                    }
                }
                room.share_viewers.clear();
                room.share_viewers_for = active_sharer;
            }
            let Some(sharer_id) = active_sharer else {
                continue;
            };
            let mut viewers: Vec<String> = Vec::new();
            for &member_id in &room.members {
                if member_id == sharer_id {
                    continue;
                }
                let Some(peer) = self.peers.get(&member_id) else {
                    continue;
                };
                if !peer.connected || peer.deafened {
                    continue;
                }
                let watching = peer.screens.iter().any(|screen| {
                    screen.wanted == Some((sharer_id, Layer::Share))
                        || screen.showing == Some((sharer_id, Layer::Share))
                });
                if watching && !viewers.contains(&peer.user_id) {
                    viewers.push(peer.user_id.clone());
                }
            }
            if viewers != room.share_viewers {
                room.share_viewers = viewers.clone();
                if let Some(sharer) = self.peers.get(&sharer_id) {
                    updates.push(Event::ShareViewers {
                        room_id: room_id.clone(),
                        sharer_call_id: sharer.call_id.clone(),
                        user_ids: viewers,
                    });
                }
            }
        }
        for event in updates {
            self.events.tell(event);
        }
    }

    fn plan_screen(&mut self, id: PeerId, ceiling: Ceiling, now: Instant) {
        let hold = self.config.layer_hold;
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if peer.screens.is_empty() {
            return;
        }
        let audio = peer.audio_kbps;
        let reading = Reading {
            told: peer.remb.map(|remb| remb.saturating_sub(audio)),
            estimate: peer.twcc.map(|twcc| twcc.saturating_sub(audio)),
            congested: peer.congested,
        };
        let room_kbps = peer.link.update(reading, hold, now);

        let Some(peer) = self.peers.get(&id) else {
            return;
        };
        let slot_count = peer.screens.len();
        let connected = peer.connected;
        let deafened = peer.deafened;
        let quality = peer.quality;
        let watching = connected && !deafened;

        let sends = |(other, layer): &Source| {
            *other != id && self.peers.get(other).is_some_and(|p| p.sends(*layer))
        };
        let camera_live = |other: &PeerId| sends(&(*other, Layer::High));

        // Build the ordered list of subscriptions for this peer (slot 0 first, then tiles).
        let entries: Vec<WatchEntry> = match &peer.watch {
            None => vec![WatchEntry {
                slot: 0,
                target: WatchTarget::Auto,
                max: Quality::High,
            }],
            Some(list) => list.clone(),
        };

        let mut subscribed = vec![false; slot_count];
        let mut slot_wanted: Vec<Option<Source>> = vec![None; slot_count];
        let mut slot_empty_why: Vec<EmptyWhy> = vec![EmptyWhy::NoSource; slot_count];
        let mut probe_share_unfit = false;

        struct Candidate {
            slot: usize,
            publisher: PeerId,
            want: Want,
            held: Option<Layer>,
        }
        let mut candidates: Vec<Candidate> = Vec::with_capacity(entries.len());
        let mut seen_resolved: Vec<(PeerId, VideoKind)> = Vec::with_capacity(entries.len());

        let room = self.rooms.get(&peer.room_id).filter(|_| watching);
        for entry in &entries {
            if entry.slot >= slot_count {
                continue;
            }
            subscribed[entry.slot] = true;
            if !watching {
                slot_empty_why[entry.slot] = if deafened {
                    EmptyWhy::Deafened
                } else {
                    EmptyWhy::NoSource
                };
                continue;
            }
            if quality == Quality::Off {
                slot_empty_why[entry.slot] = EmptyWhy::QualityOff;
                continue;
            }
            let Some(room) = room else {
                continue;
            };
            let held = peer.screens[entry.slot].showing.map(|(_, layer)| layer);
            match &entry.target {
                WatchTarget::Auto => {
                    let share = room
                        .sharer
                        .map(|sharer| (sharer, Layer::Share))
                        .filter(sends);
                    let share_need = if held == Some(Layer::Share) {
                        video::SHARE_DOWN_KBPS
                    } else {
                        video::SHARE_UP_KBPS
                    };
                    let share_fits = room_kbps.is_none_or(|kbps| kbps >= share_need);
                    if let Some((sharer, _)) = share {
                        if !ceiling.share {
                            slot_empty_why[entry.slot] = EmptyWhy::Budget;
                            continue;
                        }
                        if share_fits {
                            seen_resolved.push((sharer, VideoKind::Share));
                            candidates.push(Candidate {
                                slot: entry.slot,
                                publisher: sharer,
                                want: Want {
                                    kind: VideoKind::Share,
                                    max: Quality::High,
                                },
                                held,
                            });
                            continue;
                        }
                        // Share is live and budget-allowed, but the link is too small for it:
                        // keep probing for the share and fall back to a camera if one is live.
                        probe_share_unfit = true;
                    }
                    let camera_pub = room
                        .floor
                        .recent()
                        .iter()
                        .chain(&room.members)
                        .find(|other| camera_live(other))
                        .copied();
                    match camera_pub {
                        Some(publisher) => {
                            let max = entry.max.min(quality).min(ceiling.camera);
                            if max == Quality::Off {
                                slot_empty_why[entry.slot] = EmptyWhy::Budget;
                            } else {
                                seen_resolved.push((publisher, VideoKind::Camera));
                                candidates.push(Candidate {
                                    slot: entry.slot,
                                    publisher,
                                    want: Want {
                                        kind: VideoKind::Camera,
                                        max,
                                    },
                                    held,
                                });
                            }
                        }
                        None => {
                            slot_empty_why[entry.slot] = if share.is_some() {
                                EmptyWhy::Link
                            } else {
                                EmptyWhy::NoSource
                            };
                        }
                    }
                }
                WatchTarget::Source { user_id, kind } => {
                    let publisher = room.members.iter().copied().find(|&other| {
                        other != id
                            && self.peers.get(&other).is_some_and(|p| {
                                p.user_id == *user_id
                                    && match kind {
                                        VideoKind::Share => p.share_live(),
                                        VideoKind::Camera => p.camera_live(),
                                    }
                            })
                    });
                    let Some(publisher) = publisher else {
                        slot_empty_why[entry.slot] = EmptyWhy::NoSource;
                        continue;
                    };
                    if seen_resolved.contains(&(publisher, *kind)) {
                        slot_empty_why[entry.slot] = EmptyWhy::NoSource;
                        continue;
                    }
                    match kind {
                        VideoKind::Share => {
                            if !ceiling.share {
                                slot_empty_why[entry.slot] = EmptyWhy::Budget;
                            } else {
                                seen_resolved.push((publisher, VideoKind::Share));
                                candidates.push(Candidate {
                                    slot: entry.slot,
                                    publisher,
                                    want: Want {
                                        kind: VideoKind::Share,
                                        max: Quality::High,
                                    },
                                    held,
                                });
                            }
                        }
                        VideoKind::Camera => {
                            let max = if entry.slot == 0 {
                                entry.max.min(quality).min(ceiling.camera)
                            } else if ceiling.tiles {
                                Quality::Low.min(quality)
                            } else {
                                Quality::Off
                            };
                            if max == Quality::Off {
                                slot_empty_why[entry.slot] = EmptyWhy::Budget;
                            } else {
                                seen_resolved.push((publisher, VideoKind::Camera));
                                candidates.push(Candidate {
                                    slot: entry.slot,
                                    publisher,
                                    want: Want {
                                        kind: VideoKind::Camera,
                                        max,
                                    },
                                    held,
                                });
                            }
                        }
                    }
                }
            }
        }

        let wants: Vec<Want> = candidates.iter().map(|c| c.want).collect();
        let helds: Vec<Option<Layer>> = candidates.iter().map(|c| c.held).collect();
        let allocated = match room_kbps {
            Some(kbps) => video::allocate(kbps, &wants, &helds),
            None => video::allocate_unproven(&wants),
        };
        let room_allows_high = room_kbps.is_none_or(|kbps| kbps >= video::UP_KBPS);

        // Probing asks for what would be shown if the link allowed it, or it could never climb.
        let mut probe: u64 = if probe_share_unfit {
            video::SHARE_KBPS
        } else {
            0
        };
        let single_candidate = candidates.len() == 1 && !probe_share_unfit;

        for (candidate, layer) in candidates.iter().zip(allocated.iter().copied()) {
            let slot_probe = match candidate.want.kind {
                VideoKind::Share => video::SHARE_KBPS,
                VideoKind::Camera => {
                    if candidate.want.max == Quality::High {
                        video::PROBE_KBPS
                    } else if layer.is_none() {
                        if single_candidate {
                            video::resume_probe_kbps(peer.audio_kbps)
                        } else {
                            video::RESUME_KBPS + 250
                        }
                    } else {
                        video::LOW_KBPS
                    }
                }
            };
            probe = probe.saturating_add(slot_probe);

            match layer {
                Some(layer) => {
                    let chosen = if candidate.want.kind == VideoKind::Camera {
                        if let Some(pub_peer) = self.peers.get(&candidate.publisher) {
                            let fresh = |l: Layer| pub_peer.layers[l.index()].fresh(now);
                            let other = layer.other();
                            let fallback = !fresh(layer)
                                && fresh(other)
                                && (other == Layer::Low
                                    || (candidate.want.max == Quality::High && room_allows_high));
                            if fallback {
                                other
                            } else {
                                layer
                            }
                        } else {
                            layer
                        }
                    } else {
                        layer
                    };
                    slot_wanted[candidate.slot] = Some((candidate.publisher, chosen));
                    slot_empty_why[candidate.slot] = EmptyWhy::WaitingKeyframe;
                }
                None => {
                    slot_wanted[candidate.slot] = None;
                    slot_empty_why[candidate.slot] = EmptyWhy::Link;
                }
            }
        }
        if !single_candidate && probe > 0 {
            let quantized_audio = peer.audio_kbps.div_ceil(50).saturating_mul(50);
            probe = probe.saturating_add(quantized_audio);
        }
        probe = probe.min(video::MAX_PROBE_KBPS);

        let slot_showing: Vec<Option<Source>> = peer
            .screens
            .iter()
            .enumerate()
            .map(|(idx, screen)| {
                screen
                    .showing
                    .filter(|source| slot_wanted[idx].is_some() && sends(source))
            })
            .collect();

        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let mut changed = false;
        let mut to_ask: Vec<Source> = Vec::new();
        for (idx, screen) in peer.screens.iter_mut().enumerate() {
            let wanted = slot_wanted[idx];
            let showing = slot_showing[idx];
            if screen.showing != showing {
                changed = true;
            }
            screen.wanted = wanted;
            screen.showing = showing;
            screen.empty_why = slot_empty_why[idx];
            if connected {
                if !subscribed[idx] || (wanted.is_some() && showing == wanted) {
                    screen.empty_since = None;
                    screen.empty_logged = false;
                } else {
                    screen.empty_since.get_or_insert(now);
                }
            }
            if let Some(source) = wanted.filter(|wanted| Some(*wanted) != showing) {
                to_ask.push(source);
            }
        }
        if peer.probing != Some(probe) {
            let idle = peer.probing == Some(0);
            peer.probing = Some(probe);
            if idle || probe == 0 {
                peer.twcc = None;
                peer.loss = None;
            }
            // The padding held back read as loss, so the estimate starts again as on a join.
            // str0m still averages its last 3 s in, so it reads low at first, never high.
            if let Some(start) = self.config.bwe_start_kbps.filter(|_| idle) {
                peer.rtc.bwe().reset(Bitrate::kbps(u64::from(start)));
                peer.padded_at = Some(now);
            }
            peer.rtc.bwe().set_desired_bitrate(Bitrate::kbps(probe));
            self.drain(id);
        }
        if changed {
            self.tell_slots(id);
        }
        for (publisher, layer) in to_ask {
            self.ask_keyframe(publisher, layer, now);
        }
    }
}

/// Sends what a `write` queued. str0m turns a write into packets only on a timeout, so a
/// drain alone sends nothing, and the frame would wait for `tick` behind every other read.
fn release(id: PeerId, peer: &mut Peer, sink: &mut Sink<'_>, now: Instant) {
    if let Err(error) = peer.rtc.handle_input(Input::Timeout(now)) {
        tracing::warn!(call_id = %peer.call_id, direction = "input", reason = crate::rtc_reason(&error), "media failed");
        peer.rtc.disconnect();
    }
    drain(id, peer, sink);
}

fn drain(id: PeerId, peer: &mut Peer, sink: &mut Sink<'_>) {
    loop {
        if !peer.rtc.is_alive() {
            peer.lost.get_or_insert(Lost::Gone);
            return;
        }
        let output = match peer.rtc.poll_output() {
            Ok(output) => output,
            Err(error) => {
                tracing::warn!(call_id = %peer.call_id, direction = "output", reason = crate::rtc_reason(&error), "media failed");
                peer.rtc.disconnect();
                peer.lost.get_or_insert(Lost::Gone);
                return;
            }
        };
        match output {
            Output::Timeout(at) => {
                peer.timeout = at;
                return;
            }
            Output::Transmit(transmit) => {
                // str0m pads at 50 kb/s whenever it sends anything and has no switch for it.
                // One in 256 still goes, so the receiver never loses count of the RTX stream's
                // sequence numbers, which SRTP needs when video starts.
                if peer.idle() && is_padding(&transmit.contents) {
                    peer.unpadded = peer.unpadded.wrapping_add(1);
                    if peer.unpadded != 0 {
                        continue;
                    }
                }
                *sink.egress += transmit.contents.len() as u64;
                if transmit.proto == Protocol::Tcp {
                    sink.counts.tcp_sent += 1;
                    let urgent = peer.audio_pt.is_some()
                        && payload_type(&transmit.contents) == peer.audio_pt;
                    let sent = sink
                        .tcp
                        .send(transmit.destination, &transmit.contents, urgent);
                    sink.counts.send_dropped += u64::from(!sent);
                } else if let Err(error) = sink
                    .socket
                    .send_to(&transmit.contents, transmit.destination)
                {
                    if error.kind() == ErrorKind::WouldBlock {
                        sink.counts.send_dropped += 1;
                    } else {
                        tracing::warn!(call_id = %peer.call_id, direction = "output", reason = "io", "media failed");
                    }
                }
            }
            Output::Event(event) => match event {
                RtcEvent::Connected => {
                    peer.connected = true;
                    tracing::info!(call_id = %peer.call_id, "media connected");
                    sink.events.tell(Event::Connected {
                        call_id: peer.call_id.clone(),
                    });
                }
                RtcEvent::MediaAdded(added) if added.kind == MediaKind::Audio => {
                    match added.direction {
                        Direction::RecvOnly | Direction::SendRecv if peer.publish.is_none() => {
                            peer.publish = Some(added.mid);
                        }
                        Direction::SendOnly => {
                            peer.slots.add_mid(added.mid);
                            sink.fresh.push(id);
                        }
                        _ => {}
                    }
                }
                RtcEvent::MediaAdded(added) if added.kind == MediaKind::Video => {
                    match added.direction {
                        Direction::SendOnly
                            if peer.screens.len() < sink.video_slots
                                && !peer.screens.iter().any(|screen| screen.mid == added.mid) =>
                        {
                            peer.screens.push(Screen {
                                mid: added.mid,
                                showing: None,
                                logged_showing: None,
                                wanted: None,
                                empty_why: EmptyWhy::NoSource,
                                empty_since: None,
                                empty_logged: false,
                                rebase: Rebase::default(),
                            });
                        }
                        Direction::RecvOnly | Direction::SendRecv | Direction::Inactive
                            if peer.camera.is_none() =>
                        {
                            peer.camera = Some(added.mid);
                        }
                        Direction::RecvOnly | Direction::SendRecv | Direction::Inactive
                            if peer.share.is_none() =>
                        {
                            peer.share = Some(added.mid);
                        }
                        _ => {}
                    }
                }
                RtcEvent::MediaData(data)
                    if [peer.publish, peer.camera, peer.share].contains(&Some(data.mid)) =>
                {
                    sink.forward.push_back((id, data));
                }
                RtcEvent::KeyframeRequest(request)
                    if peer.screens.iter().any(|screen| screen.mid == request.mid) =>
                {
                    sink.asks.push((id, request.mid));
                }
                RtcEvent::PeerStats(stats) => {
                    let padded = !peer.idle()
                        && peer.padded_at.is_none_or(|at| {
                            stats.timestamp.saturating_duration_since(at) >= LOSS_SPAN
                        });
                    peer.loss = stats.egress_loss_fraction.filter(|_| padded);
                    peer.rtt = stats.rtt;
                    peer.rtt_least = peer.rtt_least.min(stats.rtt).or(stats.rtt);
                }
                RtcEvent::EgressBitrateEstimate(BweKind::Twcc { estimate, .. }) if !peer.idle() => {
                    peer.twcc = Some(kbps(estimate));
                }
                RtcEvent::EgressBitrateEstimate(BweKind::Remb { estimate, mid })
                    if peer.screens.iter().any(|screen| screen.mid == mid) =>
                {
                    peer.remb = Some(kbps(estimate));
                }
                RtcEvent::Closed => {
                    peer.lost.get_or_insert(Lost::Gone);
                }
                _ => {}
            },
        }
    }
}

/// Binds UDP, then TCP on the same port number. With port 0, TCP may find that number
/// taken, so it tries another.
fn bind(addr: SocketAddr) -> io::Result<(UdpSocket, TcpListener, u16)> {
    let mut tries = 0;
    loop {
        tries += 1;
        let udp = std::net::UdpSocket::bind(addr)?;
        let port = udp.local_addr()?.port();
        match std::net::TcpListener::bind(SocketAddr::new(addr.ip(), port)) {
            Ok(tcp) => {
                request_buffers(&udp);
                udp.set_nonblocking(true)?;
                tcp.set_nonblocking(true)?;
                return Ok((UdpSocket::from_std(udp), TcpListener::from_std(tcp), port));
            }
            Err(error)
                if addr.port() == 0
                    && matches!(
                        error.kind(),
                        ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                    )
                    && tries < BIND_TRIES => {}
            Err(error) => return Err(error),
        }
    }
}

/// Asks for `SOCKET_BUFFER` each way and logs what it got, which is an operator's only sign
/// of a low cap. Linux reports double what it keeps for payload.
fn request_buffers(udp: &std::net::UdpSocket) {
    let socket = SockRef::from(udp);
    if let Err(error) = socket.set_recv_buffer_size(SOCKET_BUFFER) {
        tracing::warn!(%error, "media receive buffer not set");
    }
    if let Err(error) = socket.set_send_buffer_size(SOCKET_BUFFER) {
        tracing::warn!(%error, "media send buffer not set");
    }
    let receive = socket.recv_buffer_size().unwrap_or_default();
    let send = socket.send_buffer_size().unwrap_or_default();
    tracing::info!(receive, send, "media socket buffers");
}

/// What one publisher's audio may spend.
fn audio_budget(kbps: u32, now: Instant) -> Bucket {
    let rate = kbps.saturating_mul(1000) / 8;
    Bucket::new(rate, rate.saturating_mul(AUDIO_BURST), now)
}

/// A missing audio packet is released at once. str0m's default holds it until 15 later
/// packets arrive or a second passes, and every listener has gone silent by then. Video is
/// left to its own, larger, hold.
pub(crate) fn release_audio_promptly(config: RtcConfig) -> RtcConfig {
    config
        .set_reordering_size_audio(0)
        .set_reordering_timeout_audio(Some(Duration::from_millis(40)))
}

/// ICE-lite, the process's DTLS certificate, Opus, and H.264 constrained baseline in
/// packetization mode 1 with RTX. TWCC bandwidth estimation starts at `bwe_kbps`, for
/// choosing layers; `None` leaves it off.
pub(crate) fn rtc_config(
    crypto: &Arc<CryptoProvider>,
    cert: &DtlsCert,
    bwe_kbps: Option<u32>,
) -> RtcConfig {
    let mut config = release_audio_promptly(
        RtcConfig::new()
            .set_ice_lite(true)
            .set_crypto_provider(crypto.clone())
            .set_dtls_cert(cert.clone())
            .clear_codecs()
            .enable_opus(true, false)
            .enable_bwe(bwe_kbps.map(|kbps| Bitrate::kbps(u64::from(kbps))))
            .set_stats_interval(Some(Duration::from_secs(1))),
    );
    config
        .codec_config()
        .add_h264(H264_PT.into(), Some(H264_RTX_PT.into()), true, H264_PROFILE);
    config
}

/// H.264 constrained baseline, level 5.1: enough for 2560×1440 at 60 fps, a desktop share at
/// its best. The level is negotiable (RFC 6184 §8.2.2): a client that still offers level 3.1
/// matches this payload all the same, as `client.rs`'s stand-in does.
pub(crate) const H264_PROFILE: u32 = 0x42e033;
const H264_PT: u8 = 108;
const H264_RTX_PT: u8 = 109;

fn kbps(bitrate: Bitrate) -> u64 {
    bitrate.as_u64() / 1000
}

/// A UDP host candidate and a passive TCP one on the public address, and the same pair on
/// the LAN address when there is one.
pub(crate) fn candidates(
    public: SocketAddr,
    lan: Option<SocketAddr>,
) -> Vec<Result<Candidate, str0m::error::IceError>> {
    [Some(public), lan]
        .into_iter()
        .flatten()
        .flat_map(|addr| {
            [
                Candidate::host(addr, "udp"),
                Candidate::builder()
                    .tcp()
                    .host(addr)
                    .tcptype(TcpType::Passive)
                    .build(),
            ]
        })
        .collect()
}

/// The payload type of an RTP packet that carries media, from the header SRTP leaves in the
/// clear. RTCP reads as a number below the dynamic range, so it never matches a media type. RFC
/// 7983 says which is RTP. str0m's probe padding comes on the first m-line it may send on, the
/// audio one's type included, with no real payload behind it: its padding bit tells it apart,
/// which str0m sets on no media packet.
fn payload_type(packet: &[u8]) -> Option<Pt> {
    match packet {
        [first @ 128..=191, marker_and_type, ..] if first & 0x20 == 0 => {
            Some((marker_and_type & 0x7f).into())
        }
        _ => None,
    }
}

/// RTP with nothing in it but padding. str0m sets the padding bit on no media packet. RFC 5761
/// says which second bytes are RTCP, whose padding bit is the same one.
fn is_padding(packet: &[u8]) -> bool {
    matches!(packet, [first @ 128..=191, second, ..]
        if first & 0x20 != 0 && !(192..=223).contains(second))
}

/// RFC 7983: a first byte of 0 to 3 is STUN.
fn is_stun(packet: &[u8]) -> bool {
    packet.first().is_some_and(|byte| *byte < 4)
}

fn readiness(event: &Ready) -> (Token, bool, bool) {
    (
        event.token(),
        event.is_readable() || event.is_read_closed() || event.is_error(),
        event.is_writable(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A room's highest bitrate in 20 ms frames, and the tag, nonce and marker of a seal.
    const SEALED_FRAME: u32 = 128_000 / 8 / 50 + 16;

    fn defaults() -> Config {
        let any = Ipv4Addr::LOCALHOST;
        Config::new(SocketAddr::from((any, 0)), any.into())
    }

    #[test]
    fn thirty_seconds_at_the_highest_room_bitrate_all_pass_the_audio_budget() {
        let start = Instant::now();
        let mut budget = audio_budget(defaults().audio_kbps, start);
        for frame in 0..1500 {
            let at = start + Duration::from_millis(frame * 20);
            assert!(budget.take(SEALED_FRAME, at), "frame {frame} dropped");
        }
    }

    #[test]
    fn voice_bitrate_overshoot_passes_the_audio_budget_and_a_flood_does_not() {
        let start = Instant::now();
        let mut budget = audio_budget(defaults().audio_kbps, start);
        // Half again over the bitrate through a loud passage of 10 s.
        for frame in 0..500 {
            let at = start + Duration::from_millis(frame * 20);
            assert!(budget.take(SEALED_FRAME * 3 / 2, at), "frame {frame}");
        }
        // Then four times the room's top rate, which no client sends.
        let mut dropped = 0;
        for frame in 500..2000 {
            let at = start + Duration::from_millis(frame * 20);
            dropped += u32::from(!budget.take(SEALED_FRAME * 4, at));
        }
        assert!(dropped > 500, "only {dropped} of 1500 dropped");
    }

    const AT_30_FPS: Duration = Duration::from_millis(33);

    /// A layer of 3,000 bytes a second, broken by a frame over its budget.
    fn broken_layer(now: Instant) -> Inbound {
        let mut layer = Inbound::new(24, now);
        layer.arrived = true;
        assert!(!layer.admit(false, 4000, now));
        assert!(layer.broken);
        layer
    }

    #[test]
    fn a_broken_layer_saves_up_for_its_keyframe() {
        let start = Instant::now();
        let mut layer = broken_layer(start);
        // Deltas that would each spend what came in since the last, if they were charged.
        let mut at = start;
        for _ in 0..60 {
            at += AT_30_FPS;
            assert!(
                !layer.admit(false, 200, at),
                "a delta passed a broken layer"
            );
        }
        assert!(layer.admit(true, 2900, at), "the keyframe did not fit");
        assert!(!layer.broken);
        assert!(layer.fresh(at));
    }

    #[test]
    fn an_oversized_keyframe_passes_once_and_deltas_break_until_the_next_keyframe() {
        let start = Instant::now();
        let mut layer = broken_layer(start);
        // The keyframe is over the bucket but within twice it, and the bucket is more than
        // half full from the refill: it passes as an overdraft, drawing the balance below
        // zero.
        let at = start + AT_30_FPS;
        assert!(layer.admit(true, 4000, at), "the keyframe did not pass");
        assert!(layer.fresh(at));
        // The deltas over the spent bucket break the layer, exactly as an over-budget frame
        // on its own would: what the writer renumbers looks contiguous, so the deltas after
        // a dropped one have to wait for a keyframe, not sneak in on the refill.
        let at = at + AT_30_FPS;
        assert!(!layer.admit(false, 200, at));
        assert!(layer.broken);
        assert!(!layer.admit(false, 200, at + AT_30_FPS));
        // Even a delta the refill could cover is held until the keyframe.
        let later = at + Duration::from_secs(1);
        assert!(!layer.admit(false, 100, later));
        assert!(layer.broken);
        assert!(layer.admit(true, 2900, later));
        assert!(layer.fresh(later));
        // And the deltas stay held past the second keyframe too.
        assert!(!layer.admit(false, 100, later + AT_30_FPS));
    }

    #[test]
    fn an_oversized_keyframe_followed_by_a_refilled_delta_stays_unbroken() {
        let start = Instant::now();
        let mut layer = Inbound::new(24, start);
        layer.arrived = true;
        // Keyframe slightly over the 3,000-byte burst passes via overdraw (balance = -300).
        assert!(layer.admit(true, 3300, start));
        assert!(!layer.broken);
        // On a low-motion share (e.g. 200 ms until the next delta), the bucket refills
        // (+600 -> +300) before any delta is dropped, so the delta must pass cleanly.
        let next = start + Duration::from_millis(200);
        assert!(layer.admit(false, 200, next));
        assert!(!layer.broken);
    }

    #[test]
    fn a_keyframe_over_twice_the_bucket_still_breaks_the_layer() {
        let start = Instant::now();
        let mut layer = broken_layer(start);
        assert!(!layer.admit(true, 8000, start + AT_30_FPS));
        assert!(layer.broken);
        assert!(!layer.fresh(start + AT_30_FPS));
    }

    #[test]
    fn an_oversized_keyframe_waits_for_half_a_bucket_before_it_passes() {
        let start = Instant::now();
        let mut layer = Inbound::new(24, start);
        layer.arrived = true;
        // The bucket starts full: the first oversized keyframe passes and overdrafts it.
        assert!(layer.admit(true, 6000, start), "exactly the ceiling passes");
        // The deltas behind it are held until the next keyframe fits.
        assert!(!layer.admit(false, 100, start + AT_30_FPS));
        assert!(layer.broken);
        // A keyframe before half the burst has refilled is refused and breaks the layer.
        assert!(!layer.admit(true, 6000, start + Duration::from_millis(100)));
        assert!(layer.broken);
        // The overdraft left the balance at −3,000 bytes; half the burst (1,500 bytes) over
        // that at 3,000 bytes a second is 1.5 seconds.
        assert!(
            layer.admit(true, 6000, start + Duration::from_millis(1500)),
            "the keyframe passed again on half a bucket"
        );
        // And the deltas stay held past the second keyframe too.
        assert!(!layer.admit(false, 100, start + Duration::from_millis(1500) + AT_30_FPS));
    }

    #[test]
    fn keyframe_requests_back_off_while_broken_and_wait_after_a_keyframe() {
        let start = Instant::now();
        let mut layer = broken_layer(start);
        assert!(layer.may_ask(start));
        layer.asked = Some(start);
        assert!(!layer.may_ask(start + video::KEYFRAME_EVERY));
        assert!(layer.may_ask(start + video::KEYFRAME_BROKEN_EVERY));

        let mut healthy = Inbound::new(2400, start);
        assert!(!healthy.may_ask(start), "no frame has arrived");
        assert!(healthy.admit(true, 100, start));
        healthy.arrived = true;
        assert!(!healthy.may_ask(start), "a keyframe just came");
        assert!(healthy.may_ask(start + video::KEYFRAME_EVERY));
    }

    #[test]
    fn the_longest_gap_between_wakes_is_kept() {
        let start = Instant::now();
        let mut counts = Counts::default();
        let mut last = start;
        for ms in [10, 60, 240, 250] {
            let woke = start + Duration::from_millis(ms);
            counts.wake(last, woke);
            last = woke;
        }
        assert_eq!(counts.longest_gap, Duration::from_millis(180));
        // A clock that reads earlier than the wake before it is no gap.
        counts.wake(last, start);
        assert_eq!(counts.longest_gap, Duration::from_millis(180));
    }

    #[test]
    fn audio_on_time_is_not_late_and_a_stall_is() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut arrival = Arrival::default();
        assert_eq!(arrival.late(at(0), 0), Duration::ZERO, "the first frame");
        assert_eq!(arrival.late(at(20), 960), Duration::ZERO);
        // 20 ms of audio that took 170 ms to come, and the two held with it right behind.
        assert_eq!(arrival.late(at(190), 1920), Duration::from_millis(150));
        assert_eq!(arrival.late(at(190), 2880), Duration::ZERO, "early");
        assert_eq!(arrival.late(at(191), 3840), Duration::ZERO, "early");
        // A lost frame: 40 ms of timestamp in 45 ms.
        assert_eq!(arrival.late(at(236), 5760), Duration::from_millis(5));
    }

    #[test]
    fn a_talkers_pause_is_not_lateness() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut arrival = Arrival::default();
        arrival.late(at(0), 0);
        // A second of silence the timestamp moved through, and 30 ms more.
        assert_eq!(arrival.late(at(1030), 48_000), Duration::from_millis(30));
        // A pause over `LATE_PAUSE`, whether or not the timestamp moved with it.
        assert_eq!(arrival.late(at(5030), 48_960), Duration::ZERO);
        assert_eq!(arrival.late(at(9030), 48_960 + 192_000), Duration::ZERO);
        // A timestamp that stepped back, and then the frame after it measured from there.
        assert_eq!(arrival.late(at(9050), 960), Duration::ZERO);
        assert_eq!(arrival.late(at(9100), 1920), Duration::from_millis(30));
    }

    #[test]
    fn lateness_is_measured_across_a_timestamp_wrap() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut arrival = Arrival::default();
        arrival.late(at(0), u32::MAX - 479);
        // 20 ms of timestamp, over the wrap, in 145 ms.
        assert_eq!(arrival.late(at(145), 480), Duration::from_millis(125));
        assert_eq!(arrival.late(at(165), 1440), Duration::ZERO);
    }

    #[test]
    fn a_report_starts_every_counter_over() {
        let start = Instant::now();
        let mut counts = Counts::default();
        counts.wake(start, start + Duration::from_millis(300));
        counts.audio_late = Duration::from_millis(150);
        counts.tcp_sent = 7;
        let reported = std::mem::take(&mut counts);
        assert_eq!(reported.longest_gap, Duration::from_millis(300));
        assert_eq!(reported.audio_late, Duration::from_millis(150));
        assert_eq!(reported.tcp_sent, 7);
        assert_eq!(counts.longest_gap, Duration::ZERO);
        assert_eq!(counts.audio_late, Duration::ZERO);
        assert_eq!(counts.tcp_sent, 0);
    }

    #[test]
    fn the_payload_type_is_read_from_rtp_only() {
        let opus: Pt = 111.into();
        assert_eq!(payload_type(&[0x80, 111, 0, 1]), Some(opus));
        // The marker bit is not part of it.
        assert_eq!(payload_type(&[0x80, 0x80 | 111, 0, 1]), Some(opus));
        // A sender report, DTLS, and STUN.
        assert_ne!(payload_type(&[0x80, 200, 0, 6]), Some(opus));
        assert_eq!(payload_type(&[22, 254, 253]), None);
        assert_eq!(payload_type(&[0, 1, 0, 0]), None);
        assert_eq!(payload_type(&[0x80]), None);
        // str0m's probe padding, its padding bit set, on the audio m-line's payload type.
        assert_eq!(payload_type(&[0xa0, 111, 0, 1]), None);
        assert_eq!(payload_type(&[0xb0, 0x80 | 111, 0, 1]), None);
    }

    #[test]
    fn only_rtp_with_its_padding_bit_set_is_padding() {
        assert!(is_padding(&[0xa0, H264_RTX_PT, 0, 1]));
        assert!(is_padding(&[0xb0, 0x80 | 111, 0, 1]));
        // Video, then a sender report with padding, DTLS, and STUN.
        assert!(!is_padding(&[0x80, H264_PT, 0, 1]));
        assert!(!is_padding(&[0xa0, 200, 0, 6]));
        assert!(!is_padding(&[22, 254, 253]));
        assert!(!is_padding(&[0, 1, 0, 0]));
        assert!(!is_padding(&[0xa0]));
    }

    fn left(call_id: &str) -> Event {
        Event::Left {
            call_id: call_id.to_string(),
            lost: Lost::Gone,
        }
    }

    #[test]
    fn events_over_a_full_queue_wait_their_turn_and_nothing_blocks() {
        let (sender, mut receiver) = async_mpsc::channel(1);
        let mut outbox = Outbox::new(sender);
        // `blocking_send` would stop the media thread here until the API read.
        for call_id in ["a", "b", "c"] {
            outbox.tell(left(call_id));
        }
        outbox.hint(left("dropped"));
        assert_eq!(receiver.try_recv().ok(), Some(left("a")));
        outbox.flush();
        assert_eq!(receiver.try_recv().ok(), Some(left("b")));
        outbox.tell(left("d"));
        assert_eq!(receiver.try_recv().ok(), Some(left("c")));
        outbox.flush();
        assert_eq!(receiver.try_recv().ok(), Some(left("d")));
        assert!(receiver.try_recv().is_err());
        assert!(outbox.waiting.is_empty());
    }

    fn slots(call_id: &str, mid: &str) -> Event {
        Event::Slots {
            call_id: call_id.to_string(),
            audio: vec![Slot {
                mid: mid.to_string(),
                user_id: "u".to_string(),
            }],
            video: None,
            videos: Vec::new(),
        }
    }

    #[test]
    fn slot_maps_over_a_full_queue_keep_only_the_latest_for_each_call() {
        let (sender, mut receiver) = async_mpsc::channel(1);
        let mut outbox = Outbox::new(sender);
        outbox.tell(slots("a", "0"));
        for at in 1..1000 {
            outbox.tell(slots("a", &at.to_string()));
            outbox.tell(slots("b", &at.to_string()));
        }
        assert_eq!(outbox.waiting.len(), 2);
        outbox.tell(left("c"));
        outbox.tell(left("a"));
        outbox.tell(slots("b", "last"));
        let mut heard = Vec::new();
        while let Ok(event) = receiver.try_recv() {
            heard.push(event);
            outbox.flush();
        }
        assert_eq!(
            heard,
            vec![
                slots("a", "0"),
                slots("a", "999"),
                slots("b", "last"),
                left("c"),
                left("a")
            ]
        );
    }

    #[test]
    fn events_for_a_gone_api_are_let_go() {
        let (sender, receiver) = async_mpsc::channel(1);
        let mut outbox = Outbox::new(sender);
        drop(receiver);
        outbox.tell(left("a"));
        assert!(outbox.waiting.is_empty());
    }

    #[test]
    fn a_missing_audio_packet_is_not_held_for_fifteen_later_ones() {
        let config = release_audio_promptly(RtcConfig::new());
        assert_eq!(config.reordering_size_audio(), 0);
        assert_eq!(
            config.reordering_timeout_audio(),
            Some(Duration::from_millis(40))
        );
    }
}

/// The media thread's steps driven by hand, to see what each one does on its own.
#[cfg(all(test, feature = "headless"))]
mod turn_tests {
    use std::net::{Ipv4Addr, UdpSocket as StdUdpSocket};
    use std::sync::mpsc;

    use super::*;
    use crate::client::{Client, Running};

    const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const PATIENCE: Duration = Duration::from_secs(3);

    struct Rig {
        engine: Engine,
        buf: Vec<u8>,
        _commands: mpsc::SyncSender<Command>,
        _events: async_mpsc::Receiver<Event>,
    }

    impl Rig {
        fn new() -> Self {
            let bind = SocketAddr::from((LOOPBACK, 0));
            let mut config = Config::new(bind, LOOPBACK.into());
            config.bwe_start_kbps = None;
            let (commands, inbox) = mpsc::sync_channel(8);
            let (events, outbox) = async_mpsc::channel(1024);
            let alive = Arc::new(AtomicBool::new(true));
            let (engine, _waker) = Engine::bind(config, inbox, events, alive).expect("bind");
            Self {
                engine,
                buf: vec![0; DATAGRAM],
                _commands: commands,
                _events: outbox,
            }
        }

        /// Joins a client and runs whole turns until it and everyone else are connected.
        fn join(&mut self, user_id: &str, marker: u8) -> Running {
            let mut client = Client::new(SocketAddr::from((LOOPBACK, 0)), 3).expect("client");
            let offer = client.offer().to_string();
            let (reply, answer) = tokio::sync::oneshot::channel();
            let now = Instant::now();
            self.engine
                .join("r".to_string(), user_id.to_string(), &offer, reply, now);
            let answer = answer.blocking_recv().expect("reply").expect("answer");
            client.accept(&answer.sdp).expect("accept");
            let running = client.start(marker).expect("start");
            let deadline = Instant::now() + PATIENCE;
            while !self.engine.peers.values().all(|peer| peer.connected) {
                assert!(Instant::now() < deadline, "never connected");
                self.engine.read(&mut self.buf);
                self.engine.tick(Instant::now());
                std::thread::sleep(Duration::from_millis(1));
            }
            running
        }
    }

    #[test]
    fn a_forwarded_frame_leaves_before_the_turn_ends() {
        let mut rig = Rig::new();
        let speaker = rig.join("a", b'A');
        let listener = rig.join("b", b'B');
        // Packets from a listener would also move its `Rtc` along, so this one sends none.
        listener.stop();
        speaker.send_payload(Some(vec![0x55; 1000]));
        speaker.sending(true);
        let before = rig.engine.egress;
        let deadline = Instant::now() + PATIENCE;
        // Only the socket is read, with no `tick`, which is all that used to send these. RTCP
        // and STUN for the speaker are far smaller than this many frames.
        while rig.engine.egress - before < 30_000 {
            assert!(Instant::now() < deadline, "nothing left for the listener");
            rig.engine.read(&mut rig.buf);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn the_socket_asks_for_more_buffer_than_the_default() {
        let rig = Rig::new();
        let socket = SockRef::from(&rig.engine.socket);
        // Windows gives what was asked. Linux caps it, at about 200 KiB on a stock kernel.
        let least = if cfg!(windows) {
            SOCKET_BUFFER
        } else {
            128 * 1024
        };
        assert!(socket.recv_buffer_size().expect("read back") >= least);
        assert!(socket.send_buffer_size().expect("read back") >= least);
    }

    #[test]
    fn a_read_stops_at_its_cap_and_says_more_is_waiting() {
        let mut rig = Rig::new();
        let sender = StdUdpSocket::bind((LOOPBACK, 0)).expect("bind");
        for _ in 0..READ_BATCH + 10 {
            sender
                .send_to(&[0x80; 32], rig.engine.public)
                .expect("send");
        }
        // Loopback delivers before `send_to` returns, on every platform these tests run on.
        assert!(rig.engine.read(&mut rig.buf), "more should be waiting");
        assert!(!rig.engine.read(&mut rig.buf), "the rest was under the cap");
    }
}
