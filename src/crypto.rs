// Written by Thomas Conway
//! Identity, signatures, and end to end encryption for a swarm.
//!
//! * Every node owns an Ed25519 key. Its public half is the node's id.
//! * A swarm shares one [`Secret`]. The secret never leaves the machines in the
//!   swarm. A relay only learns a public key derived from it, which is enough to
//!   admit members and to keep swarms apart, but not to read anything.
//! * Incidents and proposals travel as [`Signed`] envelopes, encrypted with a
//!   fresh key per message. The relay routes what it cannot read or alter.
//!
//! A swarm can also run without a secret, on a relay that admits a list of node
//! keys. Messages are then signed but not encrypted, so that relay is trusted.

use std::fmt;
#[cfg(feature = "cli")]
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; 32]);

/// The public key of a node. This is its name on the network.
pub type NodeId = PublicKey;

/// The public key derived from a swarm secret. Safe to show to a relay.
pub type SwarmId = PublicKey;

impl PublicKey {
    /// The first eight characters, enough for a person to tell keys apart.
    pub fn short(&self) -> String {
        HEXLOWER.encode(&self.0[..4])
    }

    fn verify(&self, message: &[u8], signature: &str) -> bool {
        HEXLOWER.decode(signature.as_bytes()).is_ok_and(|bytes| {
            UnparsedPublicKey::new(&ED25519, &self.0).verify(message, &bytes).is_ok()
        })
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.short())
    }
}

impl FromStr for PublicKey {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        HEXLOWER_PERMISSIVE
            .decode(text.trim().as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(PublicKey)
            .context("a node key is 64 hex characters")
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// What a signature or a key is for. Mixing the purpose into everything stops a
/// message made in one context from being replayed in another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A node introduces itself to a relay.
    Hello,
    /// A node proves membership of a swarm.
    Membership,
    /// A relay answers a node.
    Welcome,
    /// An incident bundle.
    Incident,
    /// The candidate rules of an incident, for the false positive check.
    Rules,
    /// A mitigation proposal.
    Proposal,
    /// A relay remembers a place without writing down where it is.
    Tag,
    /// The list of files in a release of this program.
    Release,
}

impl Purpose {
    fn domain(self) -> &'static str {
        match self {
            Purpose::Hello => "cavalry/v1/hello",
            Purpose::Membership => "cavalry/v1/membership",
            Purpose::Welcome => "cavalry/v1/welcome",
            Purpose::Incident => "cavalry/v1/incident",
            Purpose::Rules => "cavalry/v1/rules",
            Purpose::Proposal => "cavalry/v1/proposal",
            Purpose::Tag => "cavalry/v1/tag",
            Purpose::Release => "cavalry/v1/release",
        }
    }

    /// The bytes that get signed. Domains contain no newline, so the split
    /// between the domain and the payload is never ambiguous.
    fn message(self, payload: &str) -> Vec<u8> {
        [self.domain().as_bytes(), b"\n", payload.as_bytes()].concat()
    }
}

struct SigningKey(Ed25519KeyPair);

impl SigningKey {
    fn from_seed(seed: &[u8; 32]) -> Self {
        SigningKey(
            Ed25519KeyPair::from_seed_unchecked(seed).expect("any 32 bytes are a valid seed"),
        )
    }

    fn public(&self) -> PublicKey {
        PublicKey(
            self.0.public_key().as_ref().try_into().expect("Ed25519 public keys are 32 bytes"),
        )
    }

    fn sign(&self, purpose: Purpose, payload: &str) -> String {
        HEXLOWER.encode(self.0.sign(&purpose.message(payload)).as_ref())
    }
}

/// A payload together with the signature of the node that wrote it. The payload
/// is the exact text that was signed, so there is no JSON canonicalisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub signer: NodeId,
    pub payload: String,
    pub signature: String,
}

impl Signed {
    /// Checks the signature and returns the payload text.
    pub fn verify(&self, purpose: Purpose) -> Result<&str> {
        if !self.signer.verify(&purpose.message(&self.payload), &self.signature) {
            bail!("the signature does not match");
        }
        Ok(&self.payload)
    }

    /// Checks the signature first, and only then parses the payload.
    pub fn read<T: DeserializeOwned>(&self, purpose: Purpose) -> Result<T> {
        serde_json::from_str(self.verify(purpose)?)
            .context("the signed payload has the wrong shape")
    }
}

/// The payload of an encrypted envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Encrypted {
    /// Random, and used to derive a key that encrypts exactly one message.
    salt: String,
    data: String,
}

/// Proof that a node belongs to a swarm, made without revealing the secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Membership {
    pub swarm: SwarmId,
    pub signature: String,
}

impl Membership {
    /// Checks the proof against the hello it was made for. The hello contains
    /// the relay's fresh nonce and the node's key, so it cannot be reused.
    pub fn verify(&self, hello: &Signed) -> bool {
        let message = Purpose::Membership.message(&bound_hello(hello));
        self.swarm.verify(&message, &self.signature)
    }
}

fn bound_hello(hello: &Signed) -> String {
    format!("{}\n{}", hello.signer, hello.payload)
}

/// The secret a swarm shares. It is always generated, never chosen by a person,
/// so it cannot be guessed. A checksum catches typing mistakes, which would
/// otherwise put a node silently into an empty swarm of its own.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Secret([u8; Secret::ENTROPY]);

impl Secret {
    const PREFIX: &str = "cav_";
    const ENTROPY: usize = 18;
    const CHECKSUM: usize = 2;

    pub fn generate() -> Result<Self> {
        Ok(Secret(random_bytes()?))
    }

    /// The text people copy to their other machines.
    pub fn reveal(&self) -> String {
        let bytes = [&self.0[..], &Self::checksum(&self.0)].concat();
        format!("{}{}", Self::PREFIX, BASE32_NOPAD.encode(&bytes).to_lowercase())
    }

    /// The public identity of the swarm.
    pub fn swarm(&self) -> SwarmId {
        self.swarm_key().public()
    }

    pub fn prove_membership(&self, hello: &Signed) -> Membership {
        let key = self.swarm_key();
        Membership {
            swarm: key.public(),
            signature: key.sign(Purpose::Membership, &bound_hello(hello)),
        }
    }

    fn swarm_key(&self) -> SigningKey {
        let mut seed = [0u8; 32];
        Salt::new(HKDF_SHA256, b"cavalry/v1")
            .extract(&self.0)
            .expand(&[b"swarm key"], HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut seed))
            .expect("32 bytes is a valid HKDF length");
        SigningKey::from_seed(&seed)
    }

    /// Every message gets its own key, so the nonce can be constant.
    fn message_key(&self, purpose: Purpose, salt: &[u8]) -> LessSafeKey {
        let info = [purpose.domain().as_bytes()];
        let prk = Salt::new(HKDF_SHA256, salt).extract(&self.0);
        let okm = prk.expand(&info, &CHACHA20_POLY1305).expect("a key is a valid HKDF length");
        LessSafeKey::new(UnboundKey::from(okm))
    }

    fn encrypt(&self, purpose: Purpose, signer: NodeId, plain: String) -> Result<Encrypted> {
        let salt: [u8; 32] = random_bytes()?;
        let mut data = plain.into_bytes();
        self.message_key(purpose, &salt)
            .seal_in_place_append_tag(zero_nonce(), author(signer), &mut data)
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok(Encrypted { salt: HEXLOWER.encode(&salt), data: BASE64.encode(&data) })
    }

    fn decrypt(&self, purpose: Purpose, signer: NodeId, sealed: &Encrypted) -> Result<Vec<u8>> {
        let salt = HEXLOWER.decode(sealed.salt.as_bytes()).context("malformed salt")?;
        let mut data = BASE64.decode(sealed.data.as_bytes()).context("malformed ciphertext")?;
        let plain = self
            .message_key(purpose, &salt)
            .open_in_place(zero_nonce(), author(signer), &mut data)
            .map_err(|_| anyhow!("the message was not written by a member of this swarm"))?;
        Ok(plain.to_vec())
    }

    fn checksum(bytes: &[u8]) -> [u8; Self::CHECKSUM] {
        let hash = digest(&SHA256, bytes);
        [hash.as_ref()[0], hash.as_ref()[1]]
    }
}

fn zero_nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; NONCE_LEN])
}

/// Binds a ciphertext to its author. Without this, a relay could sign one
/// helper's message again under many made up keys and fake a consensus.
fn author(signer: NodeId) -> Aad<[u8; 32]> {
    Aad::from(signer.0)
}

impl FromStr for Secret {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim().to_lowercase();
        let body = text
            .strip_prefix(Self::PREFIX)
            .context("a swarm secret starts with cav_. Run `cavalry invite` on a machine in the swarm to see it")?;
        let bytes = BASE32_NOPAD
            .decode(body.to_uppercase().as_bytes())
            .ok()
            .filter(|b| b.len() == Self::ENTROPY + Self::CHECKSUM)
            .context("that swarm secret is incomplete, copy it again")?;
        let (secret, checksum) = bytes.split_at(Self::ENTROPY);
        if Self::checksum(secret) != checksum {
            bail!("that swarm secret has a typo in it, copy it again");
        }
        Ok(Secret(secret.try_into()?))
    }
}

impl TryFrom<String> for Secret {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        text.parse()
    }
}

impl From<Secret> for String {
    fn from(secret: Secret) -> String {
        secret.reveal()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

/// The keys one node holds: its own identity, and the swarm secret if any.
pub struct Keyring {
    identity: SigningKey,
    secret: Option<Secret>,
}

impl Keyring {
    pub fn generate(secret: Option<Secret>) -> Result<Self> {
        Ok(Keyring { identity: SigningKey::from_seed(&random_bytes()?), secret })
    }

    /// A seed for a new node key, as text that can be stored.
    pub fn new_seed() -> Result<String> {
        random_hex::<32>()
    }

    pub fn from_seed(seed: &str, secret: Option<Secret>) -> Result<Self> {
        let seed: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(seed.trim().as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .context("a node key is 64 hex characters")?;
        Ok(Keyring { identity: SigningKey::from_seed(&seed), secret })
    }

    /// Loads the node key at `path`, creating it on first use.
    #[cfg(feature = "cli")]
    pub fn load_or_create(path: &Path, secret: Option<Secret>) -> Result<Self> {
        let seed = match std::fs::read_to_string(path) {
            Ok(seed) => seed,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let seed = Self::new_seed()?;
                crate::home::write_private(path, seed.as_bytes())?;
                seed
            }
            Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
        };
        Self::from_seed(&seed, secret)
            .with_context(|| format!("{} is not a valid node key", path.display()))
    }

    pub fn id(&self) -> NodeId {
        self.identity.public()
    }

    pub fn secret(&self) -> Option<&Secret> {
        self.secret.as_ref()
    }

    /// A short name for something that only this key can make again.
    pub fn tag(&self, text: &str) -> String {
        let signature = self.identity.sign(Purpose::Tag, text);
        HEXLOWER.encode(&digest(&SHA256, signature.as_bytes()).as_ref()[..8])
    }

    /// Signs a value that everyone may read.
    pub fn sign<T: Serialize>(&self, purpose: Purpose, value: &T) -> Result<Signed> {
        self.sign_text(purpose, serde_json::to_string(value)?)
    }

    fn sign_text(&self, purpose: Purpose, payload: String) -> Result<Signed> {
        let signature = self.identity.sign(purpose, &payload);
        Ok(Signed { signer: self.id(), payload, signature })
    }

    /// Encrypts a value for the swarm, then signs it. Without a swarm secret
    /// the value is only signed.
    pub fn seal<T: Serialize>(&self, purpose: Purpose, value: &T) -> Result<Signed> {
        let plain = serde_json::to_string(value)?;
        let payload = match &self.secret {
            Some(secret) => serde_json::to_string(&secret.encrypt(purpose, self.id(), plain)?)?,
            None => plain,
        };
        self.sign_text(purpose, payload)
    }

    /// Verifies and decrypts what [`Keyring::seal`] made. A node that holds a
    /// secret refuses unencrypted messages, so a relay cannot downgrade it.
    pub fn open<T: DeserializeOwned>(&self, purpose: Purpose, message: &Signed) -> Result<T> {
        let payload = message.verify(purpose)?;
        let Some(secret) = &self.secret else {
            return serde_json::from_str(payload).context("the message has the wrong shape");
        };
        let sealed: Encrypted =
            serde_json::from_str(payload).context("the message is not encrypted for this swarm")?;
        let plain = secret.decrypt(purpose, message.signer, &sealed)?;
        serde_json::from_slice(&plain).context("the message has the wrong shape")
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow!("the system random generator failed"))?;
    Ok(bytes)
}

/// `N` random bytes as `2 * N` lowercase hex characters.
pub fn random_hex<const N: usize>() -> Result<String> {
    Ok(HEXLOWER.encode(&random_bytes::<N>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn swarm() -> (Keyring, Keyring) {
        let secret = Secret::generate().unwrap();
        (Keyring::generate(Some(secret.clone())).unwrap(), Keyring::generate(Some(secret)).unwrap())
    }

    #[test]
    fn members_can_read_each_other() {
        let (alice, bob) = swarm();
        let sealed = alice.seal(Purpose::Incident, &"GET /.env").unwrap();
        assert_eq!(sealed.signer, alice.id());
        assert_eq!(bob.open::<String>(Purpose::Incident, &sealed).unwrap(), "GET /.env");
    }

    #[test]
    fn a_relay_or_another_swarm_cannot_read_anything() {
        let (alice, _) = swarm();
        let sealed = alice.seal(Purpose::Incident, &"GET /.env from 203.0.113.7").unwrap();
        assert!(!sealed.payload.contains("203.0.113.7"), "the payload must not be readable");
        assert!(swarm().0.open::<String>(Purpose::Incident, &sealed).is_err());
        assert!(
            Keyring::generate(None).unwrap().open::<String>(Purpose::Incident, &sealed).is_err()
        );
    }

    #[test]
    fn tampering_and_reuse_are_detected() {
        let (alice, bob) = swarm();
        let sealed = alice.seal(Purpose::Proposal, &"block 203.0.113.7").unwrap();

        let mut edited = sealed.clone();
        edited.payload = edited.payload.replacen(|c: char| c.is_ascii_digit(), "x", 1);
        assert!(bob.open::<String>(Purpose::Proposal, &edited).is_err());

        assert!(bob.open::<String>(Purpose::Incident, &sealed).is_err(), "purpose must be bound");
    }

    /// A relay that signs a helper's ciphertext again under a key of its own
    /// must not be able to pass it off as a second, agreeing helper.
    #[test]
    fn a_message_cannot_be_given_a_new_author() {
        let (alice, bob) = swarm();
        let relay = Keyring::generate(None).unwrap();
        let sealed = alice.seal(Purpose::Proposal, &"block 203.0.113.7").unwrap();
        let resigned = relay.sign_text(Purpose::Proposal, sealed.payload).unwrap();
        assert!(resigned.verify(Purpose::Proposal).is_ok());
        assert!(bob.open::<String>(Purpose::Proposal, &resigned).is_err());
    }

    #[test]
    fn a_member_refuses_plain_text() {
        let (alice, _) = swarm();
        let outsider = Keyring::generate(None).unwrap();
        let plain = outsider.seal(Purpose::Proposal, &"trust me").unwrap();
        assert!(alice.open::<String>(Purpose::Proposal, &plain).is_err());
        assert!(outsider.open::<String>(Purpose::Proposal, &plain).is_ok());
    }

    #[test]
    fn membership_is_bound_to_one_hello() {
        let secret = Secret::generate().unwrap();
        let node = Keyring::generate(Some(secret.clone())).unwrap();
        let hello = node.sign(Purpose::Hello, &"nonce-1").unwrap();
        let proof = secret.prove_membership(&hello);
        assert_eq!(proof.swarm, secret.swarm());
        assert!(proof.verify(&hello));

        let later = node.sign(Purpose::Hello, &"nonce-2").unwrap();
        assert!(!proof.verify(&later), "a proof cannot be replayed");
        let thief = Keyring::generate(None).unwrap().sign(Purpose::Hello, &"nonce-1").unwrap();
        assert!(!proof.verify(&thief), "a proof cannot be used by another node");
    }

    #[test]
    fn secrets_survive_copying_but_not_typos() {
        let secret = Secret::generate().unwrap();
        let text = secret.reveal();
        assert_eq!(text.len(), 36);
        assert_eq!(text.parse::<Secret>().unwrap(), secret);
        assert_eq!(format!("  {} ", text.to_uppercase()).parse::<Secret>().unwrap(), secret);

        let last = if text.ends_with('a') { "b" } else { "a" };
        assert!(format!("{}{last}", &text[..35]).parse::<Secret>().is_err());
        for bad in ["", "hunter2", "cav_", &text[..30]] {
            assert!(bad.parse::<Secret>().is_err(), "{bad}");
        }
        assert!(!format!("{secret:?}").contains(&text[4..12]));
    }

    #[test]
    fn tags_mean_nothing_to_others() {
        let (alice, bob) = swarm();
        assert_eq!(alice.tag("203.0.113.7"), alice.tag("203.0.113.7"));
        assert_ne!(alice.tag("203.0.113.7"), alice.tag("203.0.113.8"));
        assert_ne!(alice.tag("203.0.113.7"), bob.tag("203.0.113.7"));
    }

    #[test]
    fn a_node_keeps_its_identity_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        let first = Keyring::load_or_create(&path, None).unwrap().id();
        assert_eq!(Keyring::load_or_create(&path, None).unwrap().id(), first);
        assert_eq!(first.to_string().parse::<NodeId>().unwrap(), first);
    }
}
