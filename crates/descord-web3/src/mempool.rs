//! Private Mempool transaction submission over Tor SOCKS5 (Phase 4).
//!
//! Routes raw signed transactions (`eth_sendRawTransaction`) exclusively to
//! private mempool relays (e.g. Flashbots Protect / MEV Blocker) over Tor so
//! transactions are never exposed in public mempools and never leak the sender's IP.

use serde_json::Value;

use crate::{rpc::json_rpc_call, Result, Web3Error, Web3PrivacyConfig};

/// Submit a signed raw Ethereum transaction (`0x...`) exclusively to the configured
/// private mempool endpoint, routed over Tor SOCKS5 when `rpc_over_tor` is enabled.
pub async fn send_private_raw_transaction(
    config: &Web3PrivacyConfig,
    signed_tx_hex: &str,
) -> Result<String> {
    if !signed_tx_hex.starts_with("0x") {
        return Err(Web3Error::RpcError(
            "signed transaction must be 0x-prefixed hex".into(),
        ));
    }

    let mempool_cfg = Web3PrivacyConfig {
        rpc_endpoint: config.private_mempool_endpoint.clone(),
        ..config.clone()
    };

    let result: Value = json_rpc_call(
        &mempool_cfg,
        "eth_sendRawTransaction",
        serde_json::json!([signed_tx_hex]),
    )
    .await?;

    result
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| Web3Error::RpcError("expected tx hash string from private mempool".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn private_mempool_submits_raw_tx_over_tor() {
        let mock_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = mock_proxy.local_addr().unwrap().to_string();

        let task = tokio::spawn(async move {
            let (mut s, _) = mock_proxy.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            let mut domain = vec![0u8; hdr[4] as usize];
            s.read_exact(&mut domain).await.unwrap();
            assert_eq!(String::from_utf8(domain).unwrap(), "flashbots-relay.onion");
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            let mut req_buf = vec![0u8; 1024];
            let n = s.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.contains("eth_sendRawTransaction"));

            let body = r#"{"jsonrpc":"2.0","id":1,"result":"0xdeadbeef"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let cfg = Web3PrivacyConfig {
            rpc_over_tor: true,
            tor_socks5_addr: proxy_addr,
            private_mempool_endpoint: "http://flashbots-relay.onion:8545".into(),
            ..Default::default()
        };

        let tx_hash = send_private_raw_transaction(&cfg, "0x02f86b0180")
            .await
            .expect("private mempool tx");
        assert_eq!(tx_hash, "0xdeadbeef");
        task.await.unwrap();
    }
}
