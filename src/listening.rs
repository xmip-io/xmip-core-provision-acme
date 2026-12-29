//! A listener answered until it is stopped: the http-01 answer here, and the
//! ACME server and the publication `internal-ca` runs. Its connections are
//! taken by the estate's one accept (`net::accepting`) and answered side by
//! side, each on a thread of its own, at most [`LIMITS`] at once, each
//! within one deadline in all from the moment it is taken
//! (`tls::bounded::deadline`): its handshake where it shakes hands
//! (`tls::bounded::handshaken_by`), its request and its
//! answer over its socket bounded to the same deadline
//! (`tls::bounded::Bounded`, `Exchange`). A connection past the count is
//! closed as it is accepted, and a failed accept is asked again after a
//! pause.
//!
//! Until 2026-12-06 each listener answered one connection at a time, each
//! read given ten seconds of its own, so one client sending a byte inside
//! each wait held the cluster authority's ACME service, its issuing,
//! renewal and revocation, for as long as it liked (the code review of
//! 2026-12-06).

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use net::accepting::{Counts, Door, Limits, Shuts};
use net::reads::{Cuts, Reads};
use provision::{ProvisionError, Result};
use tls::bounded::{Bounded, deadline};
use xcore::lock::Locked;

/// How long the wake-up connection a stop makes may take.
const WAKE: Duration = Duration::from_secs(1);

/// What bounds a listener: 64 connections answered at once, a premises'
/// nodes renewing together and a third party's client beside them, each
/// within ten seconds in all, its handshake, request and answer. The
/// handshakes are bounded by the connections, since every connection is
/// in its handshake or its one exchange.
pub const LIMITS: Limits = Limits {
    connections: 64,
    handshakes: 64,
    handshake_within: Duration::from_secs(10),
};

/// One connection taken: its socket, the moment it is to be done by, and
/// its reads, which its listener ends as it stops.
#[derive(Debug)]
pub struct Connection {
    /// The socket.
    pub tcp: TcpStream,
    /// When the connection is to be done by, its handshake, request and
    /// answer in all.
    pub until: Instant,
    /// Its reads: what ends a wait on the peer before the deadline, the
    /// listener stopping.
    pub reads: Reads,
}

impl Connection {
    /// Its socket bounded to its deadline: what a connection that speaks
    /// no TLS reads its request and writes its answer through.
    #[must_use]
    pub fn bounded(&self) -> Bounded<'_> {
        Bounded::until(&self.tcp, self.until, &self.reads)
    }
}

/// The threads answering connections, so a stop can wait for each.
type Served = Arc<Mutex<Vec<JoinHandle<()>>>>;

/// A listener being answered, until stopped ([`Listening::stop`]) or
/// dropped.
#[derive(Debug)]
pub struct Listening {
    name: String,
    shuts: Shuts,
    stop: Arc<AtomicBool>,
    cuts: Arc<Cuts>,
    thread: Option<net::accepting::Accepting<()>>,
    served: Served,
}

impl Listening {
    /// Listen on `listen` and hand every connection to `answer`, each on a
    /// thread of its own, within [`LIMITS`]; the accepting thread called
    /// `name`.
    ///
    /// # Errors
    ///
    /// Where `listen` cannot be bound — a port another program holds, or
    /// one below 1024 an unprivileged account may not take — naming it.
    pub fn start(
        listen: &str,
        name: &str,
        answer: impl Fn(Connection) + Send + Sync + 'static,
    ) -> Result<Self> {
        let listener = TcpListener::bind(listen).map_err(|failure| {
            ProvisionError::new(format!("{name} cannot listen on {listen}: {failure}"))
        })?;
        Self::on(listener, name, answer)
    }

    /// As [`Listening::start`], on a listener already bound — where what
    /// answers needs to know the port before the first connection.
    ///
    /// # Errors
    ///
    /// Where the thread cannot be started.
    pub fn on(
        listener: TcpListener,
        name: &str,
        answer: impl Fn(Connection) + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::bounded(listener, name, LIMITS, answer)
    }

    /// As [`Listening::on`], within `limits`.
    ///
    /// # Errors
    ///
    /// Where the thread cannot be started.
    pub fn bounded(
        listener: TcpListener,
        name: &str,
        limits: Limits,
        answer: impl Fn(Connection) + Send + Sync + 'static,
    ) -> Result<Self> {
        let (door, shuts) = Door::of(listener)
            .map_err(|failure| ProvisionError::new(format!("the bound address: {failure}")))?;
        let stop = Arc::new(AtomicBool::new(false));
        let (cuts, served) = (Arc::<Cuts>::default(), Served::default());
        let accepting = Accepting {
            answer: Arc::new(answer),
            counts: Counts::new(limits),
            stop: Arc::clone(&stop),
            cuts: Arc::clone(&cuts),
            served: Arc::clone(&served),
            name: format!("{name}, a connection"),
        };
        let thread = net::accepting::started(name, move || {
            net::accepting::each(
                // bounded: a listener waits as long as it runs; a stop wakes it
                || door.accept(),
                || accepting.stop.load(Ordering::Acquire),
                |(tcp, _)| accepting.take(tcp),
            );
        })
        .map_err(|failure| ProvisionError::new(format!("starting {name}: {failure}")))?;
        Ok(Self {
            name: name.to_string(),
            shuts,
            stop,
            cuts,
            thread: Some(thread),
            served,
        })
    }

    /// The address it listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.shuts.address()
    }

    /// Stop: the flag set, every connection waiting on its peer ended, the
    /// listener's door shut (`net::accepting::Shuts`) and its thread
    /// joined, and every connection joined, one answering its request once
    /// the answer is written.
    ///
    /// # Errors
    ///
    /// Where the accepting thread or a thread answering a connection
    /// panicked: what it said went where every panic's words go, and this
    /// says whose.
    pub fn stop(mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        self.cuts.end();
        let accepting = self.thread.take().map_or(Ok(()), |thread| {
            net::accepting::woken(thread, WAKE, || self.shuts.shut(WAKE))
        });
        let served = std::mem::take(&mut *self.served.locked());
        let panicked = served
            .into_iter()
            .map(JoinHandle::join)
            .filter(std::thread::Result::is_err)
            .count();
        match (accepting, panicked) {
            (Ok(()), 0) => Ok(()),
            (Ok(()), _) => Err(ProvisionError::new(format!(
                "{panicked} of {}'s connections panicked",
                self.name
            ))),
            (Err(_), _) => Err(ProvisionError::new(format!(
                "{}'s accepting thread panicked, and {panicked} of its connections",
                self.name
            ))),
        }
    }
}

/// What the accepting thread holds: what answers, what it takes at once,
/// whether it stops, what ends its connections, and the threads answering.
struct Accepting {
    answer: Arc<dyn Fn(Connection) + Send + Sync>,
    counts: Counts,
    stop: Arc<AtomicBool>,
    cuts: Arc<Cuts>,
    served: Served,
    name: String,
}

impl Accepting {
    /// `tcp`, just accepted, answered on a thread of its own within the
    /// count and its deadline; closed as it is dropped past the count.
    fn take(&self, tcp: TcpStream) {
        let Ok(counted) = self.counts.take_connection() else {
            return;
        };
        if tcp.set_nodelay(true).is_err() {
            return;
        }
        let Ok(reads) = Reads::of(&tcp) else {
            return;
        };
        self.cuts.take(&reads);
        let connection = Connection {
            tcp,
            until: deadline(self.counts.limits().handshake_within),
            reads,
        };
        let answer = Arc::clone(&self.answer);
        let Ok(thread) = std::thread::Builder::new()
            .name(self.name.clone())
            .spawn(move || {
                answer(connection);
                drop(counted);
            })
        else {
            return;
        };
        let mut served = self.served.locked();
        served.retain(|thread| !thread.is_finished());
        served.push(thread);
    }
}

impl Drop for Listening {
    /// A listener dropped unstopped is told to stop and waited for by no
    /// one (rule 7: a drop neither blocks nor fails): the flag set, every
    /// connection's reads ended and its door shut once.
    /// What joins them is [`Listening::stop`].
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.cuts.end();
        if self.thread.is_some() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a door not shut leaves the accept to end at the next connection; a drop has no one to tell"
            )]
            let _ = self.shuts.shut(WAKE);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use net::fixture::holding::{Dribbling, closed, silent};
    use net::http::{Request, Response, exchange, read_request_or_refuse, write_response};

    use super::*;

    /// How long a test waits on a peer the listener holds to see it held.
    const SHORT: Duration = Duration::from_millis(300);

    /// What bounds the test, never Xmip.
    const BOUND: Duration = Duration::from_secs(5);

    /// A listener answering every request `200` over plain HTTP, at most
    /// `connections` at once, each within `within`.
    fn answering(connections: usize, within: Duration) -> Listening {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port should bind");
        let limits = Limits {
            connections,
            handshakes: connections,
            handshake_within: within,
        };
        Listening::bounded(listener, "a test listener", limits, |connection| {
            let mut bounded = connection.bounded();
            let mut reading = BufReader::new(&mut bounded);
            if let Ok(Some(_)) = read_request_or_refuse(&mut reading) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "an answer that fails is what the asking side sees"
                )]
                let _ = write_response(reading.get_mut(), &Response::new(200));
            }
        })
        .expect("the listening should start")
    }

    /// The status `listening` answers a request with.
    fn asked(listening: &Listening) -> u16 {
        let tcp =
            net::connect(listening.address(), Some(BOUND)).expect("the connection should open");
        tcp.set_read_timeout(Some(BOUND))
            .expect("the read timeout should set");
        exchange(
            tcp,
            &Request::new("GET", "/").header(codec::header::HOST, "x"),
        )
        .expect("an answer should come")
        .status
    }

    #[test]
    fn a_request_is_answered_beside_a_peer_that_says_nothing() {
        let listening = answering(4, Duration::from_secs(60));
        let quiet = silent(listening.address(), SHORT);
        // Until 2026-12-06 it waited behind the silent one, ten seconds a
        // read.
        let began = Instant::now();
        assert_eq!(asked(&listening), 200);
        assert!(began.elapsed() < BOUND, "{:?}", began.elapsed());
        drop(quiet);
    }

    #[test]
    fn a_connection_past_the_count_is_closed_as_it_is_accepted() {
        let listening = answering(2, BOUND);
        let mut first = silent(listening.address(), SHORT);
        let mut second = silent(listening.address(), SHORT);
        let mut third = silent(listening.address(), BOUND);
        assert!(closed(&mut third), "the third connection is closed");
        assert!(!closed(&mut first), "the first taken is held");
        assert!(!closed(&mut second), "the second taken is held");
    }

    #[test]
    fn a_request_dribbled_a_byte_at_a_time_is_cut_at_the_deadline_in_all() {
        let within = Duration::from_millis(400);
        let listening = answering(4, within);
        let began = Instant::now();
        // 517 bytes a byte each 20 ms, more than ten seconds in all: each
        // read gets a byte long before its own wait could end.
        let mut slow = Dribbling::to(listening.address(), BOUND);
        assert!(closed(&mut slow.tcp), "cut");
        assert!(
            began.elapsed() < BOUND,
            "cut at its deadline in all, not read by read: {:?}",
            began.elapsed()
        );
    }

    #[test]
    fn a_stop_ends_every_connection_in_progress_without_waiting_out_its_deadline() {
        let listening = answering(4, Duration::from_secs(60));
        let quiet = silent(listening.address(), SHORT);
        // Taken in order: once this is answered, the silent one is served.
        assert_eq!(asked(&listening), 200);
        let began = Instant::now();
        listening.stop().expect("the listening should stop");
        // The silent peer's own patience is five seconds, the deadline 60.
        assert!(began.elapsed() < BOUND, "{:?}", began.elapsed());
        drop(quiet);
    }
}
