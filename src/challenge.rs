//! How a node proves it controls a name (RFC 8555 section 8): http-01,
//! answered on an address the node listens on, or dns-01, written through
//! a DNS provider's writer.

use std::sync::Arc;

use crate::dns01::DnsWriter;

/// How a node proves it controls a name.
#[derive(Clone)]
pub enum Challenge {
    /// http-01, answered on `listen`, any port; the authority asks on
    /// port 80, reached through forwarding where `listen` is elsewhere.
    Http01 {
        /// The address the answer listens on.
        listen: String,
    },
    /// dns-01, written through a DNS provider's writer. No port.
    Dns01(Arc<dyn DnsWriter>),
}

impl Challenge {
    /// The challenge's type, as an authorization lists it.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Http01 { .. } => "http-01",
            Self::Dns01(_) => "dns-01",
        }
    }
}

/// The challenge's type, and where http-01 listens: a DNS writer has no
/// words of its own.
impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http01 { listen } => f.debug_struct("Http01").field("listen", listen).finish(),
            Self::Dns01(_) => f.debug_tuple("Dns01").finish_non_exhaustive(),
        }
    }
}
