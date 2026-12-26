//! SCRAM-SHA-256 (RFC 5802 and RFC 7677) as PostgreSQL uses it, for both sides of the pooler.
//!
//! Channel binding (`SCRAM-SHA-256-PLUS`) is not offered: the pooler does not speak TLS.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::PoolError;

/// Name of the only SASL mechanism the pooler speaks.
pub(crate) const MECHANISM: &str = "SCRAM-SHA-256";
/// `PostgreSQL`'s default iteration count, used for the clients of the pooler.
pub(crate) const ITERATIONS: u32 = 4096;
/// Highest iteration count accepted from a server: each one costs CPU time on this side.
pub(crate) const MAX_ITERATIONS: u32 = 1_000_000;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 18;

type Key = [u8; 32];

fn bad(what: &'static str) -> PoolError {
    PoolError::protocol_violation(what)
}

fn random<const N: usize>() -> Result<[u8; N], PoolError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| PoolError::io(&std::io::ErrorKind::Other.into()))?;
    Ok(bytes)
}

/// Returns a random printable nonce.
pub(crate) fn nonce() -> Result<String, PoolError> {
    Ok(BASE64.encode(random::<NONCE_BYTES>()?))
}

fn hmac(key: &[u8], data: &[u8]) -> Result<Key, PoolError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| PoolError::auth_failed())?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn xor(a: &Key, b: &Key) -> Key {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Normalizes with `SASLprep`; like `PostgreSQL`, a password it rejects is used as it is.
fn salted_password(password: &str, salt: &[u8], iterations: u32) -> Key {
    let prepared = stringprep::saslprep(password).unwrap_or(password.into());
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(prepared.as_bytes(), salt, iterations, &mut out);
    out
}

fn decode(text: &str, what: &'static str) -> Result<Vec<u8>, PoolError> {
    BASE64.decode(text).map_err(|_| bad(what))
}

fn valid_nonce(nonce: &str) -> bool {
    !nonce.is_empty() && nonce.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// The client role: what the pooler does when the `PostgreSQL` server asks for SCRAM.
pub(crate) struct Client<'a> {
    password: &'a str,
    nonce: String,
}

impl<'a> Client<'a> {
    pub(crate) fn new(password: &'a str, nonce: String) -> Self {
        Self { password, nonce }
    }

    /// `PostgreSQL` takes the user from the startup packet, so the name goes empty.
    fn first_bare(&self) -> String {
        format!("n=,r={}", self.nonce)
    }

    pub(crate) fn first(&self) -> String {
        format!("n,,{}", self.first_bare())
    }

    /// Answers the server's challenge; returns the final message and the signature to expect.
    pub(crate) fn finish(&self, server_first: &str) -> Result<(String, Key), PoolError> {
        self.finish_for(&self.first_bare(), server_first)
    }

    fn finish_for(&self, bare: &str, server_first: &str) -> Result<(String, Key), PoolError> {
        let mut parts = server_first.split(',');
        let full = parts.next().and_then(|p| p.strip_prefix("r="));
        let salt = parts.next().and_then(|p| p.strip_prefix("s="));
        let count = parts.next().and_then(|p| p.strip_prefix("i="));
        let (Some(full), Some(salt), Some(count)) = (full, salt, count) else {
            return Err(bad("malformed SCRAM challenge"));
        };
        if !valid_nonce(full) || full.len() <= self.nonce.len() || !full.starts_with(&self.nonce) {
            return Err(bad("SCRAM challenge with a foreign nonce"));
        }
        let salt = decode(salt, "malformed SCRAM salt")?;
        let count = count.parse().map_err(|_| bad("malformed SCRAM count"))?;
        if salt.is_empty() || count == 0 || count > MAX_ITERATIONS {
            return Err(bad("SCRAM parameters out of range"));
        }
        let salted = salted_password(self.password, &salt, count);
        let client_key = hmac(&salted, b"Client Key")?;
        let without_proof = format!("c=biws,r={full}");
        let message = format!("{bare},{server_first},{without_proof}");
        let signature = hmac(&Sha256::digest(client_key), message.as_bytes())?;
        let proof = BASE64.encode(xor(&client_key, &signature));
        let expected = hmac(&hmac(&salted, b"Server Key")?, message.as_bytes())?;
        Ok((format!("{without_proof},p={proof}"), expected))
    }
}

/// Checks the server's final message: only a server that knows the password can sign it.
pub(crate) fn check_server_final(server_final: &str, expected: &Key) -> Result<(), PoolError> {
    let Some(signature) = server_final
        .split(',')
        .next()
        .and_then(|p| p.strip_prefix("v="))
    else {
        return Err(PoolError::auth_failed());
    };
    let signature = decode(signature, "malformed SCRAM signature")?;
    if bool::from(signature.as_slice().ct_eq(expected)) {
        Ok(())
    } else {
        Err(PoolError::auth_failed())
    }
}

/// The server role: what the pooler does with its own clients.
pub(crate) struct Server {
    first_bare: String,
    gs2_header: String,
    full_nonce: String,
    salt: [u8; SALT_BYTES],
}

impl Server {
    pub(crate) fn new(client_first: &str) -> Result<Self, PoolError> {
        Self::with(client_first, &nonce()?, random()?)
    }

    fn with(client_first: &str, nonce: &str, salt: [u8; SALT_BYTES]) -> Result<Self, PoolError> {
        // "n": no channel binding. "y": the client could, and saw that this side does not offer it.
        let Some((gs2_header, bare)) = ["n,,", "y,,"]
            .iter()
            .find_map(|h| client_first.strip_prefix(h).map(|bare| (*h, bare)))
        else {
            return Err(bad("unsupported SCRAM header"));
        };
        let mut parts = bare.split(',');
        let named = parts.next().is_some_and(|p| p.starts_with("n="));
        let theirs = parts.next().and_then(|p| p.strip_prefix("r="));
        let Some(theirs) = theirs.filter(|n| named && valid_nonce(n)) else {
            return Err(bad("malformed SCRAM request"));
        };
        Ok(Self {
            first_bare: bare.to_string(),
            gs2_header: gs2_header.to_string(),
            full_nonce: format!("{theirs}{nonce}"),
            salt,
        })
    }

    pub(crate) fn first(&self) -> String {
        let salt = BASE64.encode(self.salt);
        format!("r={},s={salt},i={ITERATIONS}", self.full_nonce)
    }

    /// Checks the client's proof and returns the final message that proves this side in turn.
    ///
    /// `password` is `None` for an unknown user, which costs the same time and fails the same way.
    pub(crate) fn finish(
        &self,
        client_final: &str,
        password: Option<&str>,
    ) -> Result<String, PoolError> {
        let Some((without_proof, proof)) = client_final.rsplit_once(",p=") else {
            return Err(bad("SCRAM answer without a proof"));
        };
        let mut parts = without_proof.split(',');
        let binding = parts.next().and_then(|p| p.strip_prefix("c="));
        let nonce = parts.next().and_then(|p| p.strip_prefix("r="));
        if binding != Some(BASE64.encode(&self.gs2_header).as_str()) {
            return Err(bad("SCRAM channel binding does not match"));
        }
        if nonce != Some(self.full_nonce.as_str()) {
            return Err(bad("SCRAM nonce does not match"));
        }
        let proof = decode(proof, "malformed SCRAM proof")?;
        let proof: Key = proof.try_into().map_err(|_| bad("malformed SCRAM proof"))?;

        let salted = salted_password(password.unwrap_or_default(), &self.salt, ITERATIONS);
        let stored_key: Key = Sha256::digest(hmac(&salted, b"Client Key")?).into();
        let message = format!("{},{},{without_proof}", self.first_bare, self.first());
        let signature = hmac(&stored_key, message.as_bytes())?;
        let given: Key = Sha256::digest(xor(&proof, &signature)).into();
        if !bool::from(given.ct_eq(&stored_key)) || password.is_none() {
            return Err(PoolError::auth_failed());
        }
        let signature = hmac(&hmac(&salted, b"Server Key")?, message.as_bytes())?;
        Ok(format!("v={}", BASE64.encode(signature)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The example exchange of RFC 7677, section 3.
    const CLIENT_NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    fn rfc_client() -> Client<'static> {
        Client::new("pencil", CLIENT_NONCE.to_string())
    }

    fn rfc_server() -> Server {
        let salt = BASE64.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let first = format!("n,,n=user,r={CLIENT_NONCE}");
        Server::with(
            &first,
            "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
            salt.try_into().unwrap(),
        )
        .unwrap()
    }

    fn exchange(theirs: &str, ours: Option<&str>) -> Result<(), PoolError> {
        let client = Client::new(theirs, nonce()?);
        let server = Server::new(&client.first())?;
        let (answer, expected) = client.finish(&server.first())?;
        check_server_final(&server.finish(&answer, ours)?, &expected)
    }

    #[test]
    fn both_roles_reproduce_the_rfc_7677_example() {
        let bare = format!("n=user,r={CLIENT_NONCE}");
        let (answer, expected) = rfc_client().finish_for(&bare, SERVER_FIRST).unwrap();
        assert_eq!(answer, CLIENT_FINAL);
        check_server_final(SERVER_FINAL, &expected).unwrap();
        let server = rfc_server();
        assert_eq!(server.first(), SERVER_FIRST);
        assert_eq!(
            server.finish(CLIENT_FINAL, Some("pencil")).unwrap(),
            SERVER_FINAL
        );
    }

    #[test]
    fn only_the_right_password_passes() {
        exchange("pw", Some("pw")).unwrap();
        exchange("contrase\u{f1}a \u{2168}", Some("contrase\u{f1}a IX")).unwrap(); // SASLprep
        for (theirs, ours) in [("pw", Some("other")), ("", None), ("pw", None)] {
            assert_eq!(exchange(theirs, ours).unwrap_err().code(), "auth_failed");
        }
    }

    #[test]
    fn an_answer_cannot_be_replayed() {
        let client = Client::new("pw", nonce().unwrap());
        let (old, new) = (Server::new(&client.first()), Server::new(&client.first()));
        let (answer, _) = client.finish(&old.unwrap().first()).unwrap();
        assert!(new.unwrap().finish(&answer, Some("pw")).is_err());
    }

    #[test]
    fn a_server_that_does_not_know_the_password_is_refused() {
        let (_, expected) = rfc_client().finish(SERVER_FIRST).unwrap();
        let forged = format!("v={}", BASE64.encode([0u8; 32]));
        for text in [forged.as_str(), "v=", "v=AAAA", "e=other-error", "", "v=*"] {
            assert!(check_server_final(text, &expected).is_err(), "{text}");
        }
    }

    #[test]
    fn the_client_role_refuses_a_malformed_challenge() {
        let full = format!("{CLIENT_NONCE}x");
        for text in [
            String::new(),
            format!("r={full},s=AAAA"),
            format!("m=x,r={full},s=AAAA,i=4096"),
            format!("r={CLIENT_NONCE},s=AAAA,i=4096"),
            "r=someone-else-altogether,s=AAAA,i=4096".to_string(),
            format!("r={full},s=,i=4096"),
            format!("r={full},s=*,i=4096"),
            format!("r={full},s=AAAA,i=0"),
            format!("r={full},s=AAAA,i=-1"),
            format!("r={full},s=AAAA,i={}", MAX_ITERATIONS + 1),
            format!("r={full},s=AAAA,i=99999999999999"),
        ] {
            assert!(rfc_client().finish(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_server_role_refuses_a_malformed_request_or_answer() {
        for text in [
            "",
            "n,,",
            "n=,r=abc",
            "p=tls-server-end-point,,n=,r=abc",
            "n,a=admin,n=,r=abc",
            "n,,m=x,n=,r=abc",
            "n,,n=,r=",
            "n,,n=,r=a b",
            "n,,r=abc,n=",
        ] {
            assert!(Server::new(text).is_err(), "{text}");
        }
        let server = rfc_server();
        for text in [
            String::new(),
            CLIENT_FINAL.replace("c=biws", "c=eSws"),
            CLIENT_FINAL.replace("r=rOpr", "r=xOpr"),
            CLIENT_FINAL.replace("p=dHz", "p=*Hz"),
            CLIENT_FINAL.replace("p=dHzb", "p="),
            CLIENT_FINAL.replace("p=dHz", "p=eHz"),
        ] {
            assert!(server.finish(&text, Some("pencil")).is_err(), "{text}");
        }
    }
}
