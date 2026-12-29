//! The http-01 challenge (RFC 8555 section 8.3): the key authorization
//! served at `/.well-known/acme-challenge/<token>` while the authority
//! looks for it.
//!
//! The authority asks on the name's port 80 — Let's Encrypt on port 80 and
//! no other: *The HTTP-01 challenge can only be done on port 80*
//! (letsencrypt.org/docs/challenge-types). The node listens on any port its
//! configuration names; one that listens elsewhere is reached from public
//! port 80 through forwarding (the owner, 2026-10-13: *On any port*). It
//! listens only while an order is answered, and stops when it is done. Its
//! connections are answered side by side, each within its deadline in all
//! (`Listening`).

use std::io::BufReader;
use std::net::SocketAddr;

use net::http::{Response, read_request_or_refuse, write_response};
use provision::Result;

use crate::{Connection, Listening};

/// Where a challenge's answer is served.
pub const PREFIX: &str = "/.well-known/acme-challenge/";

/// Answers being served, until stopped ([`Answering::stop`]) or dropped.
#[derive(Debug)]
pub struct Answering {
    listening: Listening,
}

impl Answering {
    /// Serve `answers`, each a token and its key authorization, on
    /// `listen`.
    ///
    /// # Errors
    ///
    /// Where `listen` cannot be bound, naming it.
    pub fn start(listen: &str, answers: Vec<(String, String)>) -> Result<Self> {
        let listening = Listening::start(listen, "the http-01 answer", move |connection| {
            answer(&connection, &answers);
        })?;
        Ok(Self { listening })
    }

    /// The address it listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.listening.address()
    }

    /// Stop serving, every connection in progress ended and joined
    /// ([`Listening::stop`]).
    ///
    /// # Errors
    ///
    /// Where a thread serving the answers panicked.
    pub fn stop(self) -> Result<()> {
        self.listening.stop()
    }
}

/// One request answered: the key authorization for a token served, 404
/// for anything else, and 400 for a request HTTP refuses.
fn answer(connection: &Connection, answers: &[(String, String)]) {
    let mut bounded = connection.bounded();
    let mut connection = BufReader::new(&mut bounded);
    let Ok(Some(request)) = read_request_or_refuse(&mut connection) else {
        return;
    };
    let found = request
        .path
        .strip_prefix(PREFIX)
        .and_then(|token| answers.iter().find(|(known, _)| known == token));
    let response = match found {
        Some((_, authorization)) if request.method == "GET" => Response::new(200)
            .header(codec::header::CONTENT_TYPE, codec::mime::OCTET_STREAM)
            .body(authorization.as_bytes()),
        _ => Response::new(404),
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "an answer that fails is the authority's to see: it asks again or refuses"
    )]
    let _ = write_response(connection.get_mut(), &response);
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::http::{Request, exchange, read_response};
    use std::io::Write;
    use std::time::Duration;

    /// How long the test waits on the answer, never Xmip.
    const ASKING: Duration = Duration::from_secs(5);

    #[test]
    fn a_token_is_answered_with_its_authorization_and_nothing_else_is() {
        let answers = vec![("t1".to_string(), "t1.print".to_string())];
        let serving =
            Answering::start("127.0.0.1:0", answers).expect("the answering should listen");
        let ask = |path: &str| {
            let tcp =
                net::connect(serving.address(), Some(ASKING)).expect("the connection should open");
            exchange(
                tcp,
                &Request::new("GET", path).header(codec::header::HOST, "x"),
            )
            .expect("an answer should come")
        };
        let found = ask("/.well-known/acme-challenge/t1");
        assert_eq!(
            (found.status, found.body.as_slice()),
            (200, &b"t1.print"[..])
        );
        assert_eq!(ask("/.well-known/acme-challenge/t2").status, 404);
        // A field name that is no token, written as a peer that checks
        // nothing writes it: Xmip's own writer refuses to (open problem 287).
        let mut tcp =
            net::connect(serving.address(), Some(ASKING)).expect("the connection should open");
        tcp.write_all(b"GET / HTTP/1.1\r\nHost : x\r\n\r\n")
            .expect("the request should write");
        let refused = read_response(&mut BufReader::new(tcp)).expect("an answer should come");
        assert_eq!(refused.status, 400);
        serving.stop().expect("the answering should stop");
        let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a port should bind");
        let taken = held
            .local_addr()
            .expect("the address should read")
            .to_string();
        let refused =
            Answering::start(&taken, Vec::new()).expect_err("a taken port should be refused");
        assert!(refused.message.contains(&taken), "{refused}");
    }
}
