//! Peer-to-peer networking layer for Descord.
//!
//! Phase 2 adds:
//! - **Sealed Sender** wire packets (`WirePacket::Sealed`)
//! - **Tor SOCKS5** outbound routing (`connect_via_socks5`, compatible with Arti & Tor daemon)
//! - **Timing jitter** and **cover-traffic chaff** (`WirePacket::CoverChaff`, silently dropped)

pub mod iroh_transport;
pub mod privacy;
pub mod socks5;

pub use iroh_transport::{IrohNode, IrohSender, DESCORD_ALPN, IROH_ENDPOINT_PREFIX};

use std::net::SocketAddr;

use descord_crypto::{
    e2ee::EncryptedEnvelope,
    group::GroupMessage,
    sealed::SealedEnvelope,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tracing::{debug, warn};

use crate::privacy::{apply_timing_jitter, generate_cover_chaff, PrivacyTransportConfig};
use crate::socks5::{connect_via_socks5, split_host_port};

/// Maximum framed packet size (1 MiB) to guard against memory exhaustion.
pub(crate) const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("Tor/SOCKS5 proxy error: {0}")]
    ProxyError(String),
    #[error("Iroh P2P transport error: {0}")]
    IrohError(String),
}

pub type Result<T> = std::result::Result<T, NetError>;

/// Top-level wire frame carried between Descord P2P nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WirePacket {
    /// Phase 2 Sealed Sender envelope (hides sender identity from relays).
    Sealed(SealedEnvelope),
    /// Phase 1 legacy E2EE envelope (kept for backwards compatibility).
    Legacy(EncryptedEnvelope),
    /// Phase 5 encrypted group epoch key share (welcome/invite or epoch rotation).
    GroupEpochShare(EncryptedEnvelope),
    /// Phase 5 encrypted and signed group channel message.
    GroupMessage(GroupMessage),
    /// Dummy cover-traffic chaff packet, silently discarded upon receipt.
    CoverChaff(String),
}

/// Running local P2P node listening for incoming E2EE wire packets.
pub struct PeerNode {
    local_addr: SocketAddr,
    incoming_rx: mpsc::Receiver<WirePacket>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl PeerNode {
    /// Bind a local P2P listener on `bind_addr` (use `"127.0.0.1:0"` for an ephemeral port).
    pub async fn bind(bind_addr: &str) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (incoming_tx, incoming_rx) = mpsc::channel(128);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!("PeerNode shutting down");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((mut stream, _peer_addr)) => {
                                let tx = incoming_tx.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = read_wire_frame(&mut stream, tx).await {
                                        warn!("Dropped malformed P2P frame: {err}");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!("P2P accept error: {err}");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            incoming_rx,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint_string(&self) -> String {
        self.local_addr.to_string()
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

    /// Backwards-compatible receiver for Phase 1 `EncryptedEnvelope` packets.
    pub async fn recv(&mut self) -> Option<EncryptedEnvelope> {
        while let Some(pkt) = self.recv_packet().await {
            if let WirePacket::Legacy(env) = pkt {
                return Some(env);
            }
        }
        None
    }

    /// Send a `WirePacket` respecting `PrivacyTransportConfig` (Tor SOCKS5 + timing jitter).
    pub async fn send_packet(
        endpoint: &str,
        packet: &WirePacket,
        config: &PrivacyTransportConfig,
    ) -> Result<()> {
        apply_timing_jitter(config.jitter_min_ms, config.jitter_max_ms).await;

        let payload = serde_json::to_vec(packet)?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(NetError::FrameTooLarge(payload.len()));
        }

        let mut stream = if config.tor_enabled {
            let (host, port) = split_host_port(endpoint)?;
            connect_via_socks5(&config.tor_socks5_addr, &host, port).await?
        } else {
            TcpStream::connect(endpoint).await?
        };

        let len_prefix = (payload.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(&payload).await?;
        stream.shutdown().await?;
        Ok(())
    }

    /// Send a Sealed Sender envelope using the provided privacy configuration.
    pub async fn send_sealed(
        endpoint: &str,
        envelope: &SealedEnvelope,
        config: &PrivacyTransportConfig,
    ) -> Result<()> {
        Self::send_packet(endpoint, &WirePacket::Sealed(envelope.clone()), config).await
    }

    /// Send a dummy cover-traffic chaff packet to obscure real traffic patterns.
    pub async fn send_cover_chaff(
        endpoint: &str,
        config: &PrivacyTransportConfig,
    ) -> Result<()> {
        let chaff = generate_cover_chaff(config.packet_pad_bytes);
        Self::send_packet(endpoint, &WirePacket::CoverChaff(chaff), config).await
    }

    /// Backwards-compatible Phase 1 direct envelope sender.
    pub async fn send_envelope(endpoint: &str, envelope: &EncryptedEnvelope) -> Result<()> {
        Self::send_packet(
            endpoint,
            &WirePacket::Legacy(envelope.clone()),
            &PrivacyTransportConfig::local_direct(),
        )
        .await
    }
}

impl Drop for PeerNode {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn read_wire_frame(stream: &mut TcpStream, tx: mpsc::Sender<WirePacket>) -> Result<()> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(NetError::FrameTooLarge(len));
    }

    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    let packet: WirePacket = serde_json::from_slice(&payload)?;
    let _ = tx.send(packet).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use descord_crypto::{
        e2ee::{decrypt_message, encrypt_message},
        identity::LocalIdentity,
        ratchet::{RatchetSession, SignedPrekeyPair},
        sealed::{seal_message, unseal_message, SealedPayload},
    };

    #[tokio::test]
    async fn p2p_e2ee_message_delivery() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));

        let mut bob_node = PeerNode::bind("127.0.0.1:0").await.expect("bind bob");
        let bob_endpoint = bob_node.endpoint_string();

        let envelope =
            encrypt_message(&alice, &bob.public_identity(), b"gm privately").expect("encrypt");
        PeerNode::send_envelope(&bob_endpoint, &envelope)
            .await
            .expect("send");

        let received = bob_node.recv().await.expect("recv");
        let plaintext =
            decrypt_message(&bob, &alice.public_identity(), &received).expect("decrypt");
        assert_eq!(plaintext, b"gm privately");
    }

    #[tokio::test]
    async fn p2p_sealed_sender_with_double_ratchet_and_chaff_filtering() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));
        let bob_spk = SignedPrekeyPair::generate(&bob);
        let bob_bundle = bob_spk.to_bundle(&bob);

        let mut bob_node = PeerNode::bind("127.0.0.1:0").await.expect("bind bob");
        let bob_ep = bob_node.endpoint_string();
        let cfg = PrivacyTransportConfig::local_direct();

        // Send a cover-traffic chaff packet first — Bob must silently ignore it
        PeerNode::send_cover_chaff(&bob_ep, &cfg)
            .await
            .expect("send chaff");

        // Send a real Sealed Sender + Double Ratchet message
        let mut alice_sess = RatchetSession::initiate(&alice, &bob_bundle).unwrap();
        let ratchet_msg = alice_sess.encrypt(b"invisible over the wire").unwrap();
        let sealed = seal_message(
            &alice,
            &bob.public_identity(),
            SealedPayload::Ratchet(ratchet_msg),
        )
        .unwrap();
        PeerNode::send_sealed(&bob_ep, &sealed, &cfg)
            .await
            .expect("send sealed");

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
                assert_eq!(pt, b"invisible over the wire");
            }
            _ => panic!("expected Sealed packet after chaff was discarded"),
        }
    }
}
