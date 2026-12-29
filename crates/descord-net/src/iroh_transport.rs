//! Internet-capable P2P transport backed by **Iroh** (QUIC + NAT hole-punching + relays).
//!
//! Endpoints are encoded as `iroh://<base64url-EndpointAddr>` strings so they drop cleanly
//! into `ContactTicket.endpoint` alongside legacy `host:port` / `.onion:port` addresses.

use std::str::FromStr;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use descord_crypto::sealed::SealedEnvelope;
use iroh::{
    endpoint::{presets, StoppedError, VarInt},
    Endpoint, EndpointAddr, EndpointId, SecretKey,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::privacy::{apply_timing_jitter, generate_cover_chaff, PrivacyTransportConfig};
use crate::{NetError, PeerNode, Result, WirePacket, MAX_FRAME_BYTES};

/// Application-Layer Protocol Negotiation identifier for Descord P2P streams.
pub const DESCORD_ALPN: &[u8] = b"descord/p2p/1";

/// URI scheme prefix used for Iroh endpoints inside `ContactTicket.endpoint`.
pub const IROH_ENDPOINT_PREFIX: &str = "iroh://";

/// Maximum time `IrohNode::bind` waits for initial home-relay discovery before continuing.
const ONLINE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a sender waits for the peer to acknowledge a packet before reporting failure.
const DELIVERY_ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Interpret the outcome of waiting for a finished stream to be acknowledged.
///
/// Only a full acknowledgement counts as delivered. Anything else is an error, so the
/// caller keeps the message queued; if it did arrive, the ratchet rejects the duplicate.
fn confirm_delivery(
    outcome: std::result::Result<
        std::result::Result<Option<VarInt>, StoppedError>,
        tokio::time::error::Elapsed,
    >,
) -> Result<()> {
    match outcome {
        Ok(Ok(None)) => Ok(()),
        Ok(Ok(Some(code))) => Err(NetError::IrohError(format!(
            "peer refused the packet (code {code})"
        ))),
        Ok(Err(e)) => Err(NetError::IrohError(format!(
            "connection lost before delivery was confirmed: {e}"
        ))),
        Err(_) => Err(NetError::IrohError(
            "peer did not confirm delivery in time".into(),
        )),
    }
}

/// Encode an Iroh `EndpointAddr` into a portable `iroh://...` URI string.
pub fn encode_endpoint_addr(addr: &EndpointAddr) -> Result<String> {
    let json = serde_json::to_vec(addr)?;
    Ok(format!("{IROH_ENDPOINT_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
}

/// Decode an `iroh://...` URI string into an Iroh `EndpointAddr`.
///
/// Accepts either:
/// - `iroh://<base64url-json-EndpointAddr>` (includes relay + direct address hints), or
/// - `iroh://<endpoint-id>` (bare public key, resolved via DNS/Pkarr address lookup).
pub fn decode_endpoint_addr(endpoint: &str) -> Result<EndpointAddr> {
    let raw = endpoint
        .strip_prefix(IROH_ENDPOINT_PREFIX)
        .ok_or_else(|| NetError::IrohError(format!("missing '{IROH_ENDPOINT_PREFIX}' prefix")))?;

    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(raw) {
        if let Ok(addr) = serde_json::from_slice::<EndpointAddr>(&bytes) {
            return Ok(addr);
        }
    }

    let id = EndpointId::from_str(raw)
        .map_err(|e| NetError::IrohError(format!("invalid iroh endpoint: {e}")))?;
    Ok(EndpointAddr::new(id))
}

/// Returns `true` if `endpoint` uses the `iroh://` P2P scheme.
pub fn is_iroh_endpoint(endpoint: &str) -> bool {
    endpoint.starts_with(IROH_ENDPOINT_PREFIX)
}

/// Cloneable sender handle backed by a running Iroh `Endpoint`.
///
/// Routes `iroh://...` endpoints over QUIC (with automatic NAT traversal & relay fallback)
/// and transparently falls back to `PeerNode` (TCP / Tor SOCKS5) for `host:port` or `.onion:port`.
#[derive(Clone)]
pub struct IrohSender {
    endpoint: Endpoint,
}

impl IrohSender {
    /// Current `iroh://...` URI string including live relay and direct addresses.
    pub fn endpoint_string(&self) -> Result<String> {
        encode_endpoint_addr(&self.endpoint.addr())
    }

    /// Stable public `EndpointId` (hex/z32 string) of this node.
    pub fn endpoint_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// Send a `WirePacket` respecting `PrivacyTransportConfig` (timing jitter + transport routing).
    pub async fn send_packet(
        &self,
        endpoint: &str,
        packet: &WirePacket,
        config: &PrivacyTransportConfig,
    ) -> Result<()> {
        if !is_iroh_endpoint(endpoint) {
            return PeerNode::send_packet(endpoint, packet, config).await;
        }

        apply_timing_jitter(config.jitter_min_ms, config.jitter_max_ms).await;

        let payload = serde_json::to_vec(packet)?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(NetError::FrameTooLarge(payload.len()));
        }

        let addr = decode_endpoint_addr(endpoint)?;
        let conn = self
            .endpoint
            .connect(addr, DESCORD_ALPN)
            .await
            .map_err(|e| NetError::IrohError(format!("connect failed: {e}")))?;

        let mut send = conn
            .open_uni()
            .await
            .map_err(|e| NetError::IrohError(format!("open_uni failed: {e}")))?;

        let len_prefix = (payload.len() as u32).to_be_bytes();
        send.write_all(&len_prefix)
            .await
            .map_err(|e| NetError::IrohError(format!("write length failed: {e}")))?;
        send.write_all(&payload)
            .await
            .map_err(|e| NetError::IrohError(format!("write payload failed: {e}")))?;
        send.finish()
            .map_err(|e| NetError::IrohError(format!("finish stream failed: {e}")))?;

        // Dropping `conn` closes it, so wait until the peer has received everything.
        confirm_delivery(tokio::time::timeout(DELIVERY_ACK_TIMEOUT, send.stopped()).await)
    }

    /// Send a Sealed Sender envelope to `endpoint`.
    pub async fn send_sealed(
        &self,
        endpoint: &str,
        envelope: &SealedEnvelope,
        config: &PrivacyTransportConfig,
    ) -> Result<()> {
        self.send_packet(endpoint, &WirePacket::Sealed(envelope.clone()), config)
            .await
    }

    /// Send a dummy cover-traffic chaff packet to obscure real traffic patterns.
    pub async fn send_cover_chaff(
        &self,
        endpoint: &str,
        config: &PrivacyTransportConfig,
    ) -> Result<()> {
        let chaff = generate_cover_chaff(config.packet_pad_bytes);
        self.send_packet(endpoint, &WirePacket::CoverChaff(chaff), config)
            .await
    }
}

/// Running Internet-capable P2P node powered by Iroh QUIC.
pub struct IrohNode {
    endpoint: Endpoint,
    incoming_rx: mpsc::Receiver<WirePacket>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl IrohNode {
    /// Bind an Internet-routable Iroh P2P node using the `N0` preset (public relays + DNS/Pkarr).
    ///
    /// Pass `secret_key_bytes` (e.g. derived from the vault identity) for a persistent `EndpointId`.
    pub async fn bind(secret_key_bytes: Option<[u8; 32]>) -> Result<Self> {
        let mut builder = Endpoint::builder(presets::N0).alpns(vec![DESCORD_ALPN.to_vec()]);
        if let Some(bytes) = secret_key_bytes {
            builder = builder.secret_key(SecretKey::from_bytes(&bytes));
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| NetError::IrohError(format!("endpoint bind failed: {e}")))?;

        // Wait briefly for relay registration so initial contact tickets include a home relay URL.
        if tokio::time::timeout(ONLINE_WAIT_TIMEOUT, endpoint.online())
            .await
            .is_err()
        {
            warn!("Iroh endpoint did not reach home relay within timeout; continuing with local addresses");
        }

        info!(endpoint_id = %endpoint.id(), "Iroh P2P node bound");
        Ok(Self::spawn_accept_loop(endpoint))
    }

    /// Bind a local-only Iroh node without external relays (ideal for deterministic offline tests).
    pub async fn bind_local(secret_key_bytes: Option<[u8; 32]>) -> Result<Self> {
        let mut builder = Endpoint::builder(presets::Minimal).alpns(vec![DESCORD_ALPN.to_vec()]);
        if let Some(bytes) = secret_key_bytes {
            builder = builder.secret_key(SecretKey::from_bytes(&bytes));
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| NetError::IrohError(format!("local endpoint bind failed: {e}")))?;

        Ok(Self::spawn_accept_loop(endpoint))
    }

    fn spawn_accept_loop(endpoint: Endpoint) -> Self {
        let (incoming_tx, incoming_rx) = mpsc::channel(128);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let accept_ep = endpoint.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!("IrohNode shutting down");
                        break;
                    }
                    incoming_opt = accept_ep.accept() => {
                        let Some(incoming) = incoming_opt else {
                            break;
                        };
                        let tx = incoming_tx.clone();
                        tokio::spawn(async move {
                            match incoming.await {
                                Ok(conn) => {
                                    if let Err(err) = handle_connection(conn, tx).await {
                                        debug!("Iroh connection closed: {err}");
                                    }
                                }
                                Err(err) => {
                                    warn!("Iroh incoming handshake failed: {err}");
                                }
                            }
                        });
                    }
                }
            }
        });

        Self {
            endpoint,
            incoming_rx,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    /// Current `iroh://...` URI string for sharing inside a `ContactTicket`.
    pub fn endpoint_string(&self) -> Result<String> {
        encode_endpoint_addr(&self.endpoint.addr())
    }

    /// Stable public `EndpointId` of this node.
    pub fn endpoint_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// Clone a sender handle that can transmit packets concurrently while `recv_packet` runs.
    pub fn sender(&self) -> IrohSender {
        IrohSender {
            endpoint: self.endpoint.clone(),
        }
    }

    /// Receive the next real wire packet (cover-traffic chaff is silently discarded).
    pub async fn recv_packet(&mut self) -> Option<WirePacket> {
        while let Some(pkt) = self.incoming_rx.recv().await {
            if matches!(pkt, WirePacket::CoverChaff(_)) {
                debug!("Discarded cover-traffic chaff packet");
                continue;
            }
            return Some(pkt);
        }
        None
    }
}

impl Drop for IrohNode {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_connection(
    conn: iroh::endpoint::Connection,
    tx: mpsc::Sender<WirePacket>,
) -> Result<()> {
    loop {
        let mut recv = match conn.accept_uni().await {
            Ok(stream) => stream,
            Err(_) => return Ok(()),
        };

        let mut len_buf = [0u8; 4];
        if recv.read_exact(&mut len_buf).await.is_err() {
            continue;
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_FRAME_BYTES {
            warn!("Dropped oversized Iroh P2P frame ({len} bytes)");
            continue;
        }

        let mut payload = vec![0u8; len];
        if recv.read_exact(&mut payload).await.is_err() {
            continue;
        }

        match serde_json::from_slice::<WirePacket>(&payload) {
            Ok(packet) => {
                let _ = tx.send(packet).await;
            }
            Err(err) => {
                warn!("Dropped malformed Iroh P2P packet: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use descord_crypto::{
        identity::LocalIdentity,
        ratchet::{RatchetSession, SignedPrekeyPair},
        sealed::{seal_message, unseal_message, SealedPayload},
    };

    #[tokio::test]
    async fn iroh_endpoint_addr_roundtrip() {
        let node = IrohNode::bind_local(Some([7u8; 32])).await.expect("bind");
        let uri = node.endpoint_string().expect("encode uri");
        assert!(is_iroh_endpoint(&uri));

        let decoded = decode_endpoint_addr(&uri).expect("decode uri");
        assert_eq!(decoded.id.to_string(), node.endpoint_id());

        // Bare endpoint ID URI should also parse cleanly.
        let bare = format!("{IROH_ENDPOINT_PREFIX}{}", node.endpoint_id());
        let decoded_bare = decode_endpoint_addr(&bare).expect("decode bare id");
        assert_eq!(decoded_bare.id.to_string(), node.endpoint_id());
    }

    #[tokio::test]
    async fn iroh_quic_sealed_sender_and_chaff_filtering() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));
        let bob_spk = SignedPrekeyPair::generate(&bob);
        let bob_bundle = bob_spk.to_bundle(&bob);

        let alice_node = IrohNode::bind_local(Some([1u8; 32]))
            .await
            .expect("bind alice");
        let mut bob_node = IrohNode::bind_local(Some([2u8; 32]))
            .await
            .expect("bind bob");

        let bob_ep = bob_node.endpoint_string().expect("bob endpoint");
        let alice_sender = alice_node.sender();
        let cfg = PrivacyTransportConfig::local_direct();

        // Cover-traffic chaff must be silently discarded by Bob.
        alice_sender
            .send_cover_chaff(&bob_ep, &cfg)
            .await
            .expect("send chaff");

        // Real Sealed Sender + Double Ratchet message over Iroh QUIC.
        let mut alice_sess = RatchetSession::initiate(&alice, &bob_bundle).unwrap();
        let ratchet_msg = alice_sess.encrypt(b"hello over iroh quic").unwrap();
        let sealed = seal_message(
            &alice,
            &bob.public_identity(),
            SealedPayload::Ratchet(ratchet_msg),
        )
        .unwrap();

        alice_sender
            .send_sealed(&bob_ep, &sealed, &cfg)
            .await
            .expect("send sealed over iroh");

        let pkt = bob_node.recv_packet().await.expect("recv sealed");
        match pkt {
            WirePacket::Sealed(env) => {
                let unsealed = unseal_message(&bob, &env).unwrap();
                assert_eq!(unsealed.sender.peer_id, alice.public_identity().peer_id);
                let SealedPayload::Ratchet(rm) = unsealed.payload else {
                    panic!("expected ratchet payload");
                };
                let mut bob_sess =
                    RatchetSession::respond(&bob, &bob_spk, rm.x3dh_init.as_ref().unwrap())
                        .unwrap();
                let pt = bob_sess.decrypt(&rm).unwrap();
                assert_eq!(pt, b"hello over iroh quic");
            }
            _ => panic!("expected Sealed packet after chaff was discarded"),
        }
    }

    #[tokio::test]
    async fn iroh_quic_group_epoch_share_and_message_delivery() {
        use descord_crypto::group::GroupState;

        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));

        let alice_node = IrohNode::bind_local(Some([3u8; 32]))
            .await
            .expect("bind alice");
        let mut bob_node = IrohNode::bind_local(Some([4u8; 32]))
            .await
            .expect("bind bob");

        let bob_ep = bob_node.endpoint_string().expect("bob endpoint");
        let alice_sender = alice_node.sender();
        let cfg = PrivacyTransportConfig::local_direct();

        // Alice creates a group and adds Bob -> sends GroupEpochShare over Iroh QUIC.
        let mut alice_grp = GroupState::create("grp-net-1".into(), "Core Ops".into(), &alice);
        let shares = alice_grp
            .add_member(&alice, bob.public_identity())
            .expect("add bob");
        let bob_share = shares
            .into_iter()
            .find(|(id, _)| id == &bob.public_identity().peer_id)
            .expect("bob share")
            .1;

        alice_sender
            .send_packet(&bob_ep, &WirePacket::GroupEpochShare(bob_share), &cfg)
            .await
            .expect("send group epoch share");

        let share_pkt = bob_node.recv_packet().await.expect("recv share");
        let bob_grp = match share_pkt {
            WirePacket::GroupEpochShare(env) => {
                GroupState::apply_epoch_share(&bob, &alice.public_identity(), &env)
                    .expect("apply share")
            }
            _ => panic!("expected GroupEpochShare"),
        };
        assert_eq!(bob_grp.epoch, 1);

        // Alice sends an encrypted GroupMessage over Iroh QUIC -> Bob decrypts it.
        let grp_msg = alice_grp
            .encrypt_group_message(&alice, b"hello encrypted group over iroh")
            .expect("encrypt group msg");
        alice_sender
            .send_packet(&bob_ep, &WirePacket::GroupMessage(grp_msg), &cfg)
            .await
            .expect("send group msg");

        let msg_pkt = bob_node.recv_packet().await.expect("recv group msg");
        match msg_pkt {
            WirePacket::GroupMessage(gm) => {
                let pt = bob_grp.decrypt_group_message(&gm).expect("decrypt group msg");
                assert_eq!(pt, b"hello encrypted group over iroh");
            }
            _ => panic!("expected GroupMessage"),
        }
    }

    #[tokio::test]
    async fn only_acknowledged_packets_count_as_delivered() {
        assert!(confirm_delivery(Ok(Ok(None))).is_ok());
        assert!(confirm_delivery(Ok(Ok(Some(VarInt::from_u32(1))))).is_err());
        assert!(confirm_delivery(Ok(Err(StoppedError::ZeroRttRejected))).is_err());
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending()).await;
        assert!(confirm_delivery(elapsed).is_err());
    }
}
