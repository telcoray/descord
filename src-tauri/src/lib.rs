use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use descord_crypto::{
    e2ee::decrypt_message,
    group::GroupState,
    identity::{ContactTicket, PeerIdentity},
    sealed::{seal_message, unseal_message, SealedEnvelope, SealedPayload},
};
use descord_net::{
    privacy::{generate_cover_chaff, PrivacyTransportConfig},
    IrohNode, IrohSender, PeerNode, WirePacket,
};
use descord_storage::{
    EncryptedStore, MessageDeliveryStatus, StoredContact, StoredGroupMessage, StoredMessage,
    StoredPrivacySettings,
};
use descord_web3::{
    helios::{fetch_and_verify_account_state, VerifiedAccountState},
    mempool::send_private_raw_transaction,
    rpc::{fetch_erc5564_announcements, get_eth_balance, json_rpc_call},
    shielded::{ShieldedDefiSwapIntent, ShieldedNote},
    stealth::{generate_stealth_address, StealthAnnouncement, StealthMetaAddress},
    tx::{secret_key_to_eth_address, Eip1559Tx, SignedEip1559Tx},
    zk_pool::{
        encode_shielded_deposit_calldata, MerkleInclusionProof, ShieldedDepositCalldata,
        ShieldedMerkleTree,
    },
    Web3PrivacyConfig,
};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;
use tracing::warn;

struct AppState {
    vault_path: PathBuf,
    store: Arc<Mutex<Option<EncryptedStore>>>,
    iroh_sender: Arc<Mutex<Option<IrohSender>>>,
    endpoint: Arc<Mutex<Option<String>>>,
}

impl AppState {
    fn new(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            store: Arc::new(Mutex::new(None)),
            iroh_sender: Arc::new(Mutex::new(None)),
            endpoint: Arc::new(Mutex::new(None)),
        }
    }
}

fn to_transport_config(settings: &StoredPrivacySettings) -> PrivacyTransportConfig {
    PrivacyTransportConfig {
        tor_enabled: settings.tor_enabled,
        tor_socks5_addr: settings.tor_socks5_addr.clone(),
        packet_pad_bytes: 512,
        jitter_min_ms: settings.jitter_min_ms,
        jitter_max_ms: settings.jitter_max_ms,
        cover_traffic_interval_secs: settings.cover_traffic_interval_secs,
        send_typing_indicators: settings.send_typing_indicators,
        send_read_receipts: settings.send_read_receipts,
        broadcast_online_presence: settings.broadcast_online_presence,
    }
}

async fn handle_incoming_packet(
    app: &AppHandle,
    store_arc: &Arc<Mutex<Option<EncryptedStore>>>,
    packet: WirePacket,
) {
    let mut guard = store_arc.lock().await;
    let Some(store) = guard.as_mut() else {
        return;
    };

    match packet {
        WirePacket::Sealed(sealed_env) => match unseal_message(store.identity(), &sealed_env) {
            Ok(unsealed) => {
                let sender_id = unsealed.sender.peer_id.clone();
                // Pin check: if sender is already a saved contact, public keys must match verbatim.
                if let Some(existing) = store.get_contact(&sender_id) {
                    if existing.identity.signing_public_key != unsealed.sender.signing_public_key
                        || existing.identity.dh_public_key != unsealed.sender.dh_public_key
                    {
                        warn!("Rejected SealedEnvelope with mismatched keys for known peer {sender_id}");
                        return;
                    }
                }
                let plaintext_opt = match unsealed.payload {
                    SealedPayload::PlainBytes(s) => Some(s),
                    SealedPayload::Ratchet(rm) => {
                        match store.ratchet_decrypt(&unsealed.sender, &rm) {
                            Ok(pt) => Some(String::from_utf8_lossy(&pt).into_owned()),
                            Err(err) => {
                                warn!("Failed to decrypt ratchet message from {sender_id}: {err}");
                                None
                            }
                        }
                    }
                };
                if let Some(content) = plaintext_opt {
                    if let Ok(saved) =
                        store.append_message(&sender_id, sender_id.clone(), content, false)
                    {
                        let _ = app.emit("descord://incoming-message", saved);
                    }
                }
            }
            Err(err) => warn!("Failed to unseal incoming SealedEnvelope: {err}"),
        },
        WirePacket::Legacy(envelope) => {
            let Some(contact) = store.get_contact(&envelope.sender_peer_id).cloned() else {
                warn!(
                    "Ignored legacy envelope from unknown peer {}",
                    envelope.sender_peer_id
                );
                return;
            };

            match decrypt_message(store.identity(), &contact.identity, &envelope) {
                Ok(plaintext) => {
                    let content = String::from_utf8_lossy(&plaintext).into_owned();
                    if let Ok(saved) = store.append_message(
                        &contact.identity.peer_id,
                        contact.identity.peer_id.clone(),
                        content,
                        false,
                    ) {
                        let _ = app.emit("descord://incoming-message", saved);
                    }
                }
                Err(err) => {
                    warn!("Failed to verify/decrypt incoming envelope: {err}");
                }
            }
        }
        WirePacket::GroupEpochShare(envelope) => {
            let Some(contact) = store.get_contact(&envelope.sender_peer_id).cloned() else {
                warn!(
                    "Ignored group epoch share from unknown peer {}",
                    envelope.sender_peer_id
                );
                return;
            };

            match GroupState::apply_epoch_share(store.identity(), &contact.identity, &envelope) {
                Ok(new_group) => {
                    if let Some(existing) = store.get_group(&new_group.group_id) {
                        if !existing.members.contains_key(&envelope.sender_peer_id) {
                            warn!(
                                "Rejected GroupEpochShare for group {} from non-member {}",
                                new_group.group_id, envelope.sender_peer_id
                            );
                            return;
                        }
                        if existing.epoch >= new_group.epoch {
                            return;
                        }
                    }
                    if store.upsert_group(new_group.clone()).is_ok() {
                        let _ = app.emit("descord://group-updated", new_group);
                    }
                }
                Err(err) => {
                    warn!("Failed to apply incoming GroupEpochShare: {err}");
                }
            }
        }
        WirePacket::GroupMessage(group_msg) => {
            let Some(group) = store.get_group(&group_msg.group_id) else {
                warn!(
                    "Ignored group message for unknown group {}",
                    group_msg.group_id
                );
                return;
            };

            match group.decrypt_group_message(&group_msg) {
                Ok(plaintext) => {
                    let content = String::from_utf8_lossy(&plaintext).into_owned();
                    if let Ok(saved) = store.append_group_message(
                        &group_msg.group_id,
                        group_msg.epoch,
                        group_msg.sender_peer_id,
                        content,
                        false,
                    ) {
                        let _ = app.emit("descord://incoming-group-message", saved);
                    }
                }
                Err(err) => {
                    warn!("Failed to verify/decrypt incoming GroupMessage: {err}");
                }
            }
        }
        WirePacket::CoverChaff(_) => {}
    }
}

async fn send_wire_packet(
    state: &AppState,
    endpoint: &str,
    packet: &WirePacket,
    config: &PrivacyTransportConfig,
) -> Result<(), String> {
    let iroh_sender = state.iroh_sender.lock().await.clone();
    if let Some(sender) = iroh_sender {
        sender
            .send_packet(endpoint, packet, config)
            .await
            .map_err(|e| e.to_string())
    } else {
        PeerNode::send_packet(endpoint, packet, config)
            .await
            .map_err(|e| e.to_string())
    }
}

async fn flush_pending_outbound(
    app: &AppHandle,
    store_arc: &Arc<Mutex<Option<EncryptedStore>>>,
    iroh_sender_arc: &Arc<Mutex<Option<IrohSender>>>,
    only_peer_id: Option<&str>,
) -> usize {
    let (pending, transport_cfg) = {
        let guard = store_arc.lock().await;
        let Some(store) = guard.as_ref() else {
            return 0;
        };
        let cfg = to_transport_config(store.privacy_settings());
        let mut pending = store.list_pending_outbound();
        if let Some(pid) = only_peer_id {
            pending.retain(|item| item.peer_id == pid);
        }
        for item in &mut pending {
            if let Some(ep) = store
                .get_contact(&item.peer_id)
                .and_then(|c| c.endpoint.clone())
            {
                item.endpoint = ep;
            }
        }
        (pending, cfg)
    };

    let sender_opt = iroh_sender_arc.lock().await.clone();
    let mut unreachable = HashSet::new();
    let mut delivered_count = 0usize;

    for item in pending {
        if unreachable.contains(&item.peer_id) {
            continue;
        }
        let Ok(env) = serde_json::from_str::<SealedEnvelope>(&item.sealed_envelope_json) else {
            let mut guard = store_arc.lock().await;
            if let Some(store) = guard.as_mut() {
                let _ = store.remove_pending_outbound(item.id);
                if let Some(msg_id) = item.message_id {
                    if let Ok(Some(updated)) = store.update_message_status(
                        &item.peer_id,
                        msg_id,
                        MessageDeliveryStatus::Failed,
                    ) {
                        let _ = app.emit("descord://message-status-updated", updated);
                    }
                }
            }
            continue;
        };

        let pkt = WirePacket::Sealed(env);
        let send_res = if let Some(sender) = sender_opt.as_ref() {
            sender.send_packet(&item.endpoint, &pkt, &transport_cfg).await
        } else {
            PeerNode::send_packet(&item.endpoint, &pkt, &transport_cfg).await
        };

        let mut guard = store_arc.lock().await;
        if let Some(store) = guard.as_mut() {
            if send_res.is_ok() {
                delivered_count += 1;
                let _ = store.remove_pending_outbound(item.id);
                if let Some(msg_id) = item.message_id {
                    if let Ok(Some(updated)) = store.update_message_status(
                        &item.peer_id,
                        msg_id,
                        MessageDeliveryStatus::Sent,
                    ) {
                        let _ = app.emit("descord://message-status-updated", updated);
                    }
                }
            } else {
                // Still queued and retried on every pass, so never reported as failed:
                // the user would resend it and the contact would get it twice.
                let _ = store.bump_pending_outbound_attempt(item.id);
                if let Some(msg_id) = item.message_id {
                    if let Ok(Some(updated)) = store.update_message_status(
                        &item.peer_id,
                        msg_id,
                        MessageDeliveryStatus::Queued,
                    ) {
                        let _ = app.emit("descord://message-status-updated", updated);
                    }
                }
            }
        }
        if send_res.is_err() {
            unreachable.insert(item.peer_id);
        }
    }

    delivered_count
}

fn spawn_background_delivery_and_chaff(
    app: AppHandle,
    store_arc: Arc<Mutex<Option<EncryptedStore>>>,
    iroh_sender_arc: Arc<Mutex<Option<IrohSender>>>,
) {
    tauri::async_runtime::spawn(async move {
        let mut tick: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            tick = tick.wrapping_add(1);

            // 1. Retry queued offline messages and emit live delivery status updates
            let _ = flush_pending_outbound(&app, &store_arc, &iroh_sender_arc, None).await;

            // 2. Periodic cover-traffic chaff when enabled
            let (transport_cfg, chaff_target, chaff_secs) = {
                let guard = store_arc.lock().await;
                let Some(store) = guard.as_ref() else {
                    continue;
                };
                let cfg = to_transport_config(store.privacy_settings());
                let chaff_secs = store.privacy_settings().cover_traffic_interval_secs;
                let contacts = store.list_contacts();
                let target = if !contacts.is_empty() {
                    contacts[(tick as usize) % contacts.len()].endpoint.clone()
                } else {
                    None
                };
                (cfg, target, chaff_secs)
            };

            if let (Some(secs), Some(ep)) = (chaff_secs, chaff_target) {
                let every_ticks = (secs / 15).max(1);
                if tick.is_multiple_of(every_ticks) {
                    let chaff = WirePacket::CoverChaff(generate_cover_chaff(
                        transport_cfg.packet_pad_bytes,
                    ));
                    let sender_opt = iroh_sender_arc.lock().await.clone();
                    if let Some(sender) = sender_opt.as_ref() {
                        let _ = sender.send_packet(&ep, &chaff, &transport_cfg).await;
                    } else {
                        let _ = PeerNode::send_packet(&ep, &chaff, &transport_cfg).await;
                    }
                }
            }
        }
    });
}

async fn start_p2p_listener(
    app: AppHandle,
    state: &AppState,
    transport_key: [u8; 32],
) -> Result<String, String> {
    if let Some(sender) = state.iroh_sender.lock().await.as_ref() {
        return sender.endpoint_string().map_err(|e| e.to_string());
    }
    if let Some(existing) = state.endpoint.lock().await.clone() {
        return Ok(existing);
    }

    let store_arc = Arc::clone(&state.store);
    let iroh_arc = Arc::clone(&state.iroh_sender);

    match IrohNode::bind(Some(transport_key)).await {
        Ok(mut node) => {
            let sender = node.sender();
            let endpoint = node.endpoint_string().map_err(|e| e.to_string())?;
            *state.iroh_sender.lock().await = Some(sender);
            *state.endpoint.lock().await = Some(endpoint.clone());

            let bg_store = Arc::clone(&store_arc);
            spawn_background_delivery_and_chaff(app.clone(), bg_store, iroh_arc);

            tauri::async_runtime::spawn(async move {
                while let Some(packet) = node.recv_packet().await {
                    handle_incoming_packet(&app, &store_arc, packet).await;
                }
            });

            Ok(endpoint)
        }
        Err(err) => {
            warn!("Iroh P2P bind failed ({err}); falling back to local TCP PeerNode");
            let mut node = PeerNode::bind("127.0.0.1:0")
                .await
                .map_err(|e| e.to_string())?;
            let endpoint = node.endpoint_string();
            *state.endpoint.lock().await = Some(endpoint.clone());

            let bg_store = Arc::clone(&store_arc);
            spawn_background_delivery_and_chaff(app.clone(), bg_store, iroh_arc);

            tauri::async_runtime::spawn(async move {
                while let Some(packet) = node.recv_packet().await {
                    handle_incoming_packet(&app, &store_arc, packet).await;
                }
            });

            Ok(endpoint)
        }
    }
}

#[tauri::command]
fn vault_exists(state: State<'_, AppState>) -> bool {
    state.vault_path.exists()
}

#[tauri::command]
async fn create_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    passphrase: String,
    display_name: Option<String>,
) -> Result<PeerIdentity, String> {
    let store = EncryptedStore::create(&state.vault_path, passphrase, display_name)
        .map_err(|e| e.to_string())?;
    let pub_id = store.public_identity();
    let transport_key = store.identity().derive_transport_key();
    *state.store.lock().await = Some(store);
    let _ = start_p2p_listener(app, &state, transport_key).await?;
    Ok(pub_id)
}

#[tauri::command]
async fn unlock_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<PeerIdentity, String> {
    let store = EncryptedStore::open(&state.vault_path, passphrase).map_err(|e| e.to_string())?;
    let pub_id = store.public_identity();
    let transport_key = store.identity().derive_transport_key();
    *state.store.lock().await = Some(store);
    let _ = start_p2p_listener(app, &state, transport_key).await?;
    Ok(pub_id)
}

#[tauri::command]
async fn get_identity(state: State<'_, AppState>) -> Result<PeerIdentity, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.public_identity())
}

#[tauri::command]
async fn export_contact_ticket(state: State<'_, AppState>) -> Result<ContactTicket, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let live_iroh = state
        .iroh_sender
        .lock()
        .await
        .as_ref()
        .and_then(|s| s.endpoint_string().ok());
    let endpoint = live_iroh.or(state.endpoint.lock().await.clone());
    store
        .identity()
        .create_contact_ticket_with_prekey(endpoint, Some(store.signed_prekey_bundle()))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn import_contact_ticket(
    state: State<'_, AppState>,
    ticket: ContactTicket,
) -> Result<StoredContact, String> {
    ticket.verify().map_err(|e| e.to_string())?;
    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    store
        .upsert_contact(ticket.identity, ticket.endpoint, ticket.prekey_bundle)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_contacts(state: State<'_, AppState>) -> Result<Vec<StoredContact>, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.list_contacts())
}

#[tauri::command]
async fn get_messages(
    state: State<'_, AppState>,
    peer_id: String,
) -> Result<Vec<StoredMessage>, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.get_messages(&peer_id))
}

#[tauri::command]
async fn send_p2p_message(
    state: State<'_, AppState>,
    peer_id: String,
    content: String,
) -> Result<StoredMessage, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Message cannot be empty".into());
    }

    let (sealed_env, endpoint, self_peer_id, transport_cfg) = {
        let mut guard = state.store.lock().await;
        let store = guard.as_mut().ok_or("Vault is locked")?;
        let contact = store
            .get_contact(&peer_id)
            .cloned()
            .ok_or("Unknown contact peer_id")?;
        let endpoint = contact
            .endpoint
            .clone()
            .ok_or("Contact has no P2P endpoint")?;

        let payload = match store
            .ratchet_encrypt(&peer_id, trimmed.as_bytes())
            .map_err(|e| e.to_string())?
        {
            Some(rm) => SealedPayload::Ratchet(rm),
            None => SealedPayload::PlainBytes(trimmed.to_string()),
        };

        let sealed = seal_message(store.identity(), &contact.identity, payload)
            .map_err(|e| e.to_string())?;
        let cfg = to_transport_config(store.privacy_settings());
        (sealed, endpoint, store.public_identity().peer_id, cfg)
    };

    let send_res = send_wire_packet(
        &state,
        &endpoint,
        &WirePacket::Sealed(sealed_env.clone()),
        &transport_cfg,
    )
    .await;

    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    let status = if send_res.is_ok() {
        MessageDeliveryStatus::Sent
    } else {
        MessageDeliveryStatus::Queued
    };
    let saved = store
        .append_message_with_status(&peer_id, self_peer_id, trimmed.to_string(), true, status)
        .map_err(|e| e.to_string())?;
    if let Err(err) = send_res {
        warn!("Peer {peer_id} unreachable ({err}); queuing encrypted message for automatic retry");
        let env_json = serde_json::to_string(&sealed_env).map_err(|e| e.to_string())?;
        store
            .enqueue_outbound(Some(saved.id), peer_id.clone(), endpoint, env_json)
            .map_err(|e| e.to_string())?;
    }
    Ok(saved)
}

#[tauri::command]
async fn retry_queued_messages(
    app: AppHandle,
    state: State<'_, AppState>,
    peer_id: Option<String>,
) -> Result<usize, String> {
    let delivered = flush_pending_outbound(
        &app,
        &state.store,
        &state.iroh_sender,
        peer_id.as_deref(),
    )
    .await;
    Ok(delivered)
}

#[tauri::command]
async fn get_privacy_settings(
    state: State<'_, AppState>,
) -> Result<StoredPrivacySettings, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.privacy_settings().clone())
}

#[tauri::command]
async fn update_privacy_settings(
    state: State<'_, AppState>,
    settings: StoredPrivacySettings,
) -> Result<StoredPrivacySettings, String> {
    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    store
        .update_privacy_settings(settings)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_group(
    state: State<'_, AppState>,
    group_id: String,
    name: String,
) -> Result<GroupState, String> {
    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    let group = GroupState::create(group_id, name, store.identity());
    store
        .upsert_group(group.clone())
        .map_err(|e| e.to_string())?;
    Ok(group)
}

#[tauri::command]
async fn list_groups(state: State<'_, AppState>) -> Result<Vec<GroupState>, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.list_groups())
}

#[tauri::command]
async fn add_group_member(
    state: State<'_, AppState>,
    group_id: String,
    peer_id: String,
) -> Result<GroupState, String> {
    let (updated_group, deliveries, transport_cfg) = {
        let mut guard = state.store.lock().await;
        let store = guard.as_mut().ok_or("Vault is locked")?;
        let contact = store
            .get_contact(&peer_id)
            .cloned()
            .ok_or("Contact not found in vault")?;
        let mut group = store
            .get_group(&group_id)
            .cloned()
            .ok_or("Group not found")?;

        let shares = group
            .add_member(store.identity(), contact.identity)
            .map_err(|e| e.to_string())?;
        store
            .upsert_group(group.clone())
            .map_err(|e| e.to_string())?;

        let mut targets = Vec::new();
        for (target_peer_id, env) in shares {
            if let Some(ep) = store
                .get_contact(&target_peer_id)
                .and_then(|c| c.endpoint.clone())
            {
                targets.push((target_peer_id, ep, env));
            }
        }
        let cfg = to_transport_config(store.privacy_settings());
        (group, targets, cfg)
    };

    for (target_peer_id, ep, env) in deliveries {
        if let Err(err) = send_wire_packet(
            &state,
            &ep,
            &WirePacket::GroupEpochShare(env),
            &transport_cfg,
        )
        .await
        {
            warn!("Failed to deliver GroupEpochShare to {target_peer_id}: {err}");
        }
    }

    Ok(updated_group)
}

#[tauri::command]
async fn remove_group_member(
    state: State<'_, AppState>,
    group_id: String,
    peer_id: String,
) -> Result<GroupState, String> {
    let (updated_group, deliveries, transport_cfg) = {
        let mut guard = state.store.lock().await;
        let store = guard.as_mut().ok_or("Vault is locked")?;
        if peer_id == store.public_identity().peer_id {
            return Err("Cannot remove yourself from the group".into());
        }
        let mut group = store
            .get_group(&group_id)
            .cloned()
            .ok_or("Group not found")?;

        let shares = group
            .remove_member(store.identity(), &peer_id)
            .map_err(|e| e.to_string())?;
        store
            .upsert_group(group.clone())
            .map_err(|e| e.to_string())?;

        let mut targets = Vec::new();
        for (target_peer_id, env) in shares {
            if let Some(ep) = store
                .get_contact(&target_peer_id)
                .and_then(|c| c.endpoint.clone())
            {
                targets.push((target_peer_id, ep, env));
            }
        }
        let cfg = to_transport_config(store.privacy_settings());
        (group, targets, cfg)
    };

    for (target_peer_id, ep, env) in deliveries {
        if let Err(err) = send_wire_packet(
            &state,
            &ep,
            &WirePacket::GroupEpochShare(env),
            &transport_cfg,
        )
        .await
        {
            warn!("Failed to deliver rotated GroupEpochShare to {target_peer_id}: {err}");
        }
    }

    Ok(updated_group)
}

#[tauri::command]
async fn get_group_messages(
    state: State<'_, AppState>,
    group_id: String,
) -> Result<Vec<StoredGroupMessage>, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.get_group_messages(&group_id))
}

#[tauri::command]
async fn send_group_message(
    state: State<'_, AppState>,
    group_id: String,
    content: String,
) -> Result<StoredGroupMessage, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Message cannot be empty".into());
    }

    let (group_msg, recipient_endpoints, self_peer_id, transport_cfg) = {
        let mut guard = state.store.lock().await;
        let store = guard.as_mut().ok_or("Vault is locked")?;
        let self_id = store.public_identity().peer_id;
        let mut group = store
            .get_group(&group_id)
            .cloned()
            .ok_or("Group not found")?;

        let msg = group
            .encrypt_group_message(store.identity(), trimmed.as_bytes())
            .map_err(|e| e.to_string())?;
        store
            .upsert_group(group.clone())
            .map_err(|e| e.to_string())?;

        let mut endpoints = Vec::new();
        for member_id in group.members.keys() {
            if member_id == &self_id {
                continue;
            }
            if let Some(ep) = store.get_contact(member_id).and_then(|c| c.endpoint.clone()) {
                endpoints.push((member_id.clone(), ep));
            }
        }
        let cfg = to_transport_config(store.privacy_settings());
        (msg, endpoints, self_id, cfg)
    };

    let packet = WirePacket::GroupMessage(group_msg.clone());
    for (member_id, ep) in recipient_endpoints {
        if let Err(err) = send_wire_packet(&state, &ep, &packet, &transport_cfg).await {
            warn!("Failed to deliver GroupMessage to {member_id}: {err}");
        }
    }

    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    store
        .append_group_message(
            &group_id,
            group_msg.epoch,
            self_peer_id,
            trimmed.to_string(),
            true,
        )
        .map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
struct BroadcastTxResult {
    signed: SignedEip1559Tx,
    broadcast_tx_hash: Option<String>,
    via_private_mempool: bool,
}

#[tauri::command]
async fn get_wallet_address(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let eoa_secret = store.stealth_keys().primary_eoa_secret();
    secret_key_to_eth_address(&eoa_secret).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_onchain_balance(state: State<'_, AppState>) -> Result<String, String> {
    let (address, cfg) = {
        let guard = state.store.lock().await;
        let store = guard.as_ref().ok_or("Vault is locked")?;
        let eoa_secret = store.stealth_keys().primary_eoa_secret();
        let addr = secret_key_to_eth_address(&eoa_secret).map_err(|e| e.to_string())?;
        (addr, store.web3_config().clone())
    };
    get_eth_balance(&cfg, &address)
        .await
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn sign_and_broadcast_eip1559_tx(
    state: State<'_, AppState>,
    to: String,
    value_wei: String,
    nonce: u64,
    max_priority_fee_gwei: String,
    max_fee_gwei: String,
    gas_limit: u64,
    data_hex: Option<String>,
    broadcast: bool,
) -> Result<BroadcastTxResult, String> {
    let value: u128 = value_wei
        .parse()
        .map_err(|_| "value_wei must be an unsigned integer string".to_string())?;
    let prio_gwei: u128 = max_priority_fee_gwei
        .parse()
        .map_err(|_| "max_priority_fee_gwei must be an unsigned integer string".to_string())?;
    let max_gwei: u128 = max_fee_gwei
        .parse()
        .map_err(|_| "max_fee_gwei must be an unsigned integer string".to_string())?;

    let (signed, cfg) = {
        let guard = state.store.lock().await;
        let store = guard.as_ref().ok_or("Vault is locked")?;
        let cfg = store.web3_config().clone();
        let tx = Eip1559Tx {
            chain_id: cfg.chain_id,
            nonce,
            max_priority_fee_per_gas: prio_gwei.saturating_mul(1_000_000_000),
            max_fee_per_gas: max_gwei.saturating_mul(1_000_000_000),
            gas_limit,
            to,
            value_wei: value,
            data_hex: data_hex.unwrap_or_default(),
        };
        let eoa_secret = store.stealth_keys().primary_eoa_secret();
        let signed = tx.sign(&eoa_secret).map_err(|e| e.to_string())?;
        (signed, cfg)
    };

    let broadcast_tx_hash = if broadcast {
        let hash = if cfg.private_mempool_only {
            send_private_raw_transaction(&cfg, &signed.raw_tx_hex)
                .await
                .map_err(|e| e.to_string())?
        } else {
            let val = json_rpc_call(
                &cfg,
                "eth_sendRawTransaction",
                serde_json::json!([signed.raw_tx_hex]),
            )
            .await
            .map_err(|e| e.to_string())?;
            val.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| "expected tx hash string from RPC".to_string())?
        };
        Some(hash)
    } else {
        None
    };

    Ok(BroadcastTxResult {
        signed,
        broadcast_tx_hash,
        via_private_mempool: cfg.private_mempool_only,
    })
}

#[tauri::command]
async fn send_stealth_payment_notice(
    state: State<'_, AppState>,
    peer_id: String,
    recipient_meta_uri: String,
    metadata: Option<String>,
) -> Result<StealthAnnouncement, String> {
    let meta = StealthMetaAddress::from_uri(&recipient_meta_uri).map_err(|e| e.to_string())?;
    let announcement = generate_stealth_address(&meta, metadata).map_err(|e| e.to_string())?;

    let notice_text = format!(
        "[ERC-5564 Stealth Payment Notice] address={} ephemeral={} view_tag={} meta={}",
        announcement.stealth_address,
        announcement.ephemeral_pub_key,
        announcement.view_tag,
        announcement.metadata.as_deref().unwrap_or("-")
    );

    let (sealed_env, endpoint, self_peer_id, transport_cfg) = {
        let guard = state.store.lock().await;
        let store = guard.as_ref().ok_or("Vault is locked")?;
        let contact = store
            .get_contact(&peer_id)
            .cloned()
            .ok_or("Unknown contact peer_id")?;
        let endpoint = contact
            .endpoint
            .clone()
            .ok_or("Contact has no P2P endpoint")?;
        let sealed = seal_message(
            store.identity(),
            &contact.identity,
            SealedPayload::PlainBytes(notice_text.clone()),
        )
        .map_err(|e| e.to_string())?;
        let cfg = to_transport_config(store.privacy_settings());
        (sealed, endpoint, store.public_identity().peer_id, cfg)
    };

    send_wire_packet(
        &state,
        &endpoint,
        &WirePacket::Sealed(sealed_env),
        &transport_cfg,
    )
    .await?;

    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    let _ = store.append_message(&peer_id, self_peer_id, notice_text, true);

    Ok(announcement)
}

#[tauri::command]
async fn scan_onchain_stealth_logs(
    state: State<'_, AppState>,
    announcer_address: String,
    from_block: String,
    to_block: String,
) -> Result<Vec<StealthAnnouncement>, String> {
    let cfg = {
        let guard = state.store.lock().await;
        let store = guard.as_ref().ok_or("Vault is locked")?;
        store.web3_config().clone()
    };

    let fetched = fetch_erc5564_announcements(&cfg, &announcer_address, &from_block, &to_block)
        .await
        .map_err(|e| e.to_string())?;

    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let mut owned = Vec::new();
    for ann in fetched {
        if store
            .stealth_keys()
            .scan_and_derive_key(&ann)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            owned.push(ann);
        }
    }
    Ok(owned)
}

#[tauri::command]
async fn get_stealth_meta_address(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let meta = store
        .stealth_keys()
        .meta_address()
        .map_err(|e| e.to_string())?;
    Ok(meta.to_uri())
}

#[tauri::command]
fn prepare_stealth_payment(
    recipient_meta_uri: String,
    metadata: Option<String>,
) -> Result<StealthAnnouncement, String> {
    let meta = StealthMetaAddress::from_uri(&recipient_meta_uri).map_err(|e| e.to_string())?;
    generate_stealth_address(&meta, metadata).map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_stealth_announcements(
    state: State<'_, AppState>,
    announcements: Vec<StealthAnnouncement>,
) -> Result<Vec<StealthAnnouncement>, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let mut owned = Vec::new();
    for ann in announcements {
        if store
            .stealth_keys()
            .scan_and_derive_key(&ann)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            owned.push(ann);
        }
    }
    Ok(owned)
}

#[tauri::command]
async fn get_web3_privacy_config(state: State<'_, AppState>) -> Result<Web3PrivacyConfig, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.web3_config().clone())
}

#[tauri::command]
async fn update_web3_privacy_config(
    state: State<'_, AppState>,
    config: Web3PrivacyConfig,
) -> Result<Web3PrivacyConfig, String> {
    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    store
        .update_web3_config(config)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_shielded_balance(
    state: State<'_, AppState>,
    chain_id: u64,
    token_address: String,
) -> Result<String, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store
        .shielded_ledger()
        .shielded_balance(chain_id, &token_address)
        .to_string())
}

#[tauri::command]
async fn record_shielded_deposit(
    state: State<'_, AppState>,
    chain_id: u64,
    token_address: String,
    amount_wei: String,
) -> Result<ShieldedNote, String> {
    let amount: u128 = amount_wei
        .parse()
        .map_err(|_| "amount_wei must be a valid unsigned integer string".to_string())?;
    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    let owner_secret = store.stealth_keys().spending_secret;
    let note = store
        .shielded_ledger_mut()
        .record_deposit(chain_id, &token_address, amount, &owner_secret)
        .map_err(|e| e.to_string())?;
    store.flush().map_err(|e| e.to_string())?;
    Ok(note)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn prepare_shielded_swap(
    state: State<'_, AppState>,
    chain_id: u64,
    token_in: String,
    token_out: String,
    amount_in_wei: String,
    min_amount_out_wei: String,
    relayer_fee_wei: String,
    dex_router: String,
) -> Result<ShieldedDefiSwapIntent, String> {
    let amount_in: u128 = amount_in_wei
        .parse()
        .map_err(|_| "invalid amount_in_wei".to_string())?;
    let min_out: u128 = min_amount_out_wei
        .parse()
        .map_err(|_| "invalid min_amount_out_wei".to_string())?;
    let fee: u128 = relayer_fee_wei
        .parse()
        .map_err(|_| "invalid relayer_fee_wei".to_string())?;

    let mut guard = state.store.lock().await;
    let store = guard.as_mut().ok_or("Vault is locked")?;
    let owner_secret = store.stealth_keys().spending_secret;
    let intent = store
        .shielded_ledger_mut()
        .prepare_shielded_swap(
            chain_id,
            &token_in,
            &token_out,
            amount_in,
            min_out,
            fee,
            &dex_router,
            &owner_secret,
        )
        .map_err(|e| e.to_string())?;
    store.flush().map_err(|e| e.to_string())?;
    Ok(intent)
}

#[tauri::command]
async fn list_shielded_notes(state: State<'_, AppState>) -> Result<Vec<ShieldedNote>, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    Ok(store.shielded_ledger().list_notes().to_vec())
}

#[tauri::command]
async fn get_shielded_merkle_root(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let tree = ShieldedMerkleTree::from_notes(store.shielded_ledger().list_notes())
        .map_err(|e| e.to_string())?;
    Ok(tree.root_hex())
}

#[tauri::command]
async fn prove_shielded_note_inclusion(
    state: State<'_, AppState>,
    leaf_index: usize,
) -> Result<MerkleInclusionProof, String> {
    let guard = state.store.lock().await;
    let store = guard.as_ref().ok_or("Vault is locked")?;
    let tree = ShieldedMerkleTree::from_notes(store.shielded_ledger().list_notes())
        .map_err(|e| e.to_string())?;
    tree.prove(leaf_index).map_err(|e| e.to_string())
}

#[tauri::command]
async fn encode_shielded_deposit(
    state: State<'_, AppState>,
    pool_address: String,
    commitment: String,
    token_address: String,
    amount_wei: String,
) -> Result<ShieldedDepositCalldata, String> {
    let _guard = state.store.lock().await;
    let amount: u128 = amount_wei
        .parse()
        .map_err(|_| "amount_wei must be an unsigned integer string".to_string())?;
    let calldata_hex = encode_shielded_deposit_calldata(&commitment, &token_address, amount)
        .map_err(|e| e.to_string())?;
    Ok(ShieldedDepositCalldata {
        pool_address,
        commitment,
        token_address,
        amount_wei,
        calldata_hex,
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn sign_stealth_sweep_tx(
    state: State<'_, AppState>,
    announcement: StealthAnnouncement,
    to: String,
    value_wei: String,
    nonce: u64,
    max_priority_fee_gwei: String,
    max_fee_gwei: String,
    gas_limit: u64,
    broadcast: bool,
) -> Result<BroadcastTxResult, String> {
    let value: u128 = value_wei
        .parse()
        .map_err(|_| "value_wei must be an unsigned integer string".to_string())?;
    let prio_gwei: u128 = max_priority_fee_gwei
        .parse()
        .map_err(|_| "max_priority_fee_gwei must be an unsigned integer string".to_string())?;
    let max_gwei: u128 = max_fee_gwei
        .parse()
        .map_err(|_| "max_fee_gwei must be an unsigned integer string".to_string())?;

    let (signed, cfg) = {
        let guard = state.store.lock().await;
        let store = guard.as_ref().ok_or("Vault is locked")?;
        let key_hex = store
            .stealth_keys()
            .scan_and_derive_key(&announcement)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Stealth announcement does not belong to this vault".to_string())?;
        let key_bytes = hex::decode(key_hex).map_err(|e| e.to_string())?;
        let key_arr: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "invalid derived stealth key length".to_string())?;
        let cfg = store.web3_config().clone();
        let tx = Eip1559Tx {
            chain_id: cfg.chain_id,
            nonce,
            max_priority_fee_per_gas: prio_gwei.saturating_mul(1_000_000_000),
            max_fee_per_gas: max_gwei.saturating_mul(1_000_000_000),
            gas_limit,
            to,
            value_wei: value,
            data_hex: String::new(),
        };
        let signed = tx.sign(&key_arr).map_err(|e| e.to_string())?;
        (signed, cfg)
    };

    let broadcast_tx_hash = if broadcast {
        let hash = if cfg.private_mempool_only {
            send_private_raw_transaction(&cfg, &signed.raw_tx_hex)
                .await
                .map_err(|e| e.to_string())?
        } else {
            let val = json_rpc_call(
                &cfg,
                "eth_sendRawTransaction",
                serde_json::json!([signed.raw_tx_hex]),
            )
            .await
            .map_err(|e| e.to_string())?;
            val.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| "expected tx hash string from RPC".to_string())?
        };
        Some(hash)
    } else {
        None
    };

    Ok(BroadcastTxResult {
        signed,
        broadcast_tx_hash,
        via_private_mempool: cfg.private_mempool_only,
    })
}

#[tauri::command]
async fn verify_account_state_helios(
    state: State<'_, AppState>,
    address: Option<String>,
) -> Result<VerifiedAccountState, String> {
    let (target_addr, cfg) = {
        let guard = state.store.lock().await;
        let store = guard.as_ref().ok_or("Vault is locked")?;
        let addr = match address {
            Some(a) if !a.trim().is_empty() => a,
            _ => {
                let eoa_secret = store.stealth_keys().primary_eoa_secret();
                secret_key_to_eth_address(&eoa_secret).map_err(|e| e.to_string())?
            }
        };
        (addr, store.web3_config().clone())
    };
    fetch_and_verify_account_state(&cfg, &target_addr)
        .await
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let vault_path = data_dir.join("descord.vault");
            app.manage(AppState::new(vault_path));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_exists,
            create_vault,
            unlock_vault,
            get_identity,
            export_contact_ticket,
            import_contact_ticket,
            list_contacts,
            get_messages,
            send_p2p_message,
            retry_queued_messages,
            get_privacy_settings,
            update_privacy_settings,
            create_group,
            list_groups,
            add_group_member,
            remove_group_member,
            get_group_messages,
            send_group_message,
            get_wallet_address,
            get_onchain_balance,
            sign_and_broadcast_eip1559_tx,
            sign_stealth_sweep_tx,
            send_stealth_payment_notice,
            scan_onchain_stealth_logs,
            get_stealth_meta_address,
            prepare_stealth_payment,
            scan_stealth_announcements,
            get_web3_privacy_config,
            update_web3_privacy_config,
            get_shielded_balance,
            record_shielded_deposit,
            prepare_shielded_swap,
            list_shielded_notes,
            get_shielded_merkle_root,
            prove_shielded_note_inclusion,
            encode_shielded_deposit,
            verify_account_state_helios,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Descord desktop application");
}
