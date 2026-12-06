# xmip-core-provision-acme

ACME (Automatic Certificate Management Environment, RFC 8555): a node obtains and renews its certificate from any ACME
directory its configuration names. A technology of
[xmip-core-provision](https://github.com/xmip-io/xmip-core-provision).

Let's Encrypt's directory is one value a node may name, never a default (the
owner, 2026-10-13: *As an option*). The cluster's own authority
(`internal-ca`) answers ACME too, and so does any authority an end user runs.

## What it does

The directory read, a nonce, an account opened by a P-256 key signing a JWS
(JSON Web Signature) with ES256 and kept in the purpose's place across renewals — a private file
(`xmip-core-secret`'s `private_file`), made once and never written over —
an order placed,
each name proven, the order finalized with a CSR (certificate signing
request) and the chain fetched — over
Xmip's own HTTP and TLS (`xmip-core-library-net`, `xmip-core-library-tls`).
The directory's certificate is checked against the anchors a node names, or
the operating system's trust store. A certificate that does not serve the
purpose asked — one without client authentication, asked for `node` — is
refused in words: Let's Encrypt has issued server authentication alone since
2026-07-08.

- **http-01** — the answer listens on any port the node names
  (`challenge_listen`, `0.0.0.0:80` unless said); the authority asks on port
  80, so a node listening elsewhere is reached through forwarding (the
  owner, 2026-10-13: *On any port*). It listens only while an order is
  answered.
- **dns-01** — a TXT record at `_acme-challenge.<domain>`, written through a
  `DnsWriter` a DNS provider's module implements; no port. Xmip ships none
  for a vendor.
- **tls-alpn-01** — not built.

- **Renewal information and revocation**: where a directory offers them,
  `Client::renewal_window` asks the window it suggests a certificate is
  renewed in (RFC 9773) and `Client::revoke` revokes one (RFC 8555 section
  7.6). The provisioner still renews at two thirds of the life it read,
  where the cluster authority's window opens.
- **A node's certificate** names the cluster authority's anchor as
  `anchors`: a `[provision.node]` trusting the operating system's store is
  refused (the owner, 2026-10-22).

`Acme` is the `provision::Source`; `SETTINGS` its declaration. `signed` — a
request's JWS as RFC 8555 section 6.2 has it, signed and read —
`key_authorization`, the `http01` answer and `Listening` are the carrier
`internal-ca` serves ACME from (ADR-0044 clause 1). `Listening` takes its
connections by the estate's one accept (`net::accepting`) and answers them
side by side, at most 64 at once (`LIMITS`), each within ten seconds in all
from the moment it is taken — its handshake, request and answer, bounded by
`tls::bounded` — and a stop ends every connection in progress at once.
Until 2026-12-06 it answered one connection at a time, each read given its
own wait, so a client sending a byte inside each wait held the cluster
authority's issuing, renewal and revocation for as long as it liked.

The JWS itself, flattened, and the account key's JWK (JSON Web Key), its
thumbprint (RFC 7638) and its ES256 check are the estate's one JOSE (JSON
Object Signing and Encryption), `xmip-core-library-jose`; the account's key
pair signs through the library's `SigningKey`, so its private half stays in
`xmip-core-provision`. A request's parts are refused padded, its members
named twice, and its key's point off the curve (ADR-0034, amendment
2026-11-16).

## Verification

Unit tests here; the whole exchange is proved in `internal-ca`'s tests
against its ACME server, offline. The workflow is manual-only and calls the
versioned shared workflow at `xmip-io/.github@v1`.
