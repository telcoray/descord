//! Privacy-preserving Ethereum JSON-RPC 2.0 client routed over Tor SOCKS5.
//!
//! Ensures that RPC providers (Infura, Alchemy, public nodes) NEVER see the user's
//! real IP address when checking balances, scanning stealth events, or broadcasting
//! transactions to a private mempool.

use descord_net::socks5::connect_via_socks5;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{Result, Web3Error, Web3PrivacyConfig};

#[derive(Debug, Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: Value,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    result: Option<Value>,
    error: Option<Value>,
}

/// Parse `http://host:port/path` into `(host, port, path)`.
fn parse_http_url(url: &str) -> Result<(String, u16, String)> {
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| Web3Error::RpcError("only http:// endpoints supported in Phase 3 raw client".into()))?;
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (stripped, "/".into()),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| Web3Error::RpcError("invalid port".into()))?,
        ),
        None => (host_port.to_string(), 80),
    };
    Ok((host, port, path))
}

/// Execute a JSON-RPC 2.0 call over `http://` or `https://`, routing through
/// Tor SOCKS5 (`socks5h://` for remote DNS resolution) when `config.rpc_over_tor` is true.
pub async fn json_rpc_call(
    config: &Web3PrivacyConfig,
    method: &str,
    params: Value,
) -> Result<Value> {
    if config.rpc_endpoint.starts_with("https://") {
        return json_rpc_call_https(config, method, params).await;
    }

    let (host, port, path) = parse_http_url(&config.rpc_endpoint)?;

    let mut stream = if config.rpc_over_tor {
        connect_via_socks5(&config.tor_socks5_addr, &host, port)
            .await
            .map_err(|e| Web3Error::RpcError(e.to_string()))?
    } else {
        TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| Web3Error::RpcError(e.to_string()))?
    };

    let body = serde_json::to_string(&JsonRpcRequest {
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
    })?;

    let http_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(http_req.as_bytes())
        .await
        .map_err(|e| Web3Error::RpcError(e.to_string()))?;

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .await
        .map_err(|e| Web3Error::RpcError(e.to_string()))?;

    let resp_str = String::from_utf8_lossy(&raw_resp);
    let (_, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| Web3Error::RpcError("malformed HTTP response".into()))?;

    let parsed: JsonRpcResponse = serde_json::from_str(resp_body.trim())?;
    if let Some(err) = parsed.error {
        return Err(Web3Error::RpcError(err.to_string()));
    }
    parsed
        .result
        .ok_or_else(|| Web3Error::RpcError("empty JSON-RPC result".into()))
}

async fn json_rpc_call_https(
    config: &Web3PrivacyConfig,
    method: &str,
    params: Value,
) -> Result<Value> {
    let mut builder = reqwest::Client::builder();
    if config.rpc_over_tor {
        let proxy_url = format!("socks5h://{}", config.tor_socks5_addr);
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| Web3Error::RpcError(format!("invalid Tor SOCKS5 proxy: {e}")))?;
        builder = builder.proxy(proxy);
    }

    let client = builder
        .build()
        .map_err(|e| Web3Error::RpcError(format!("failed to build HTTPS RPC client: {e}")))?;

    let payload = JsonRpcRequest {
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
    };

    let resp = client
        .post(&config.rpc_endpoint)
        .json(&payload)
        .send()
        .await
        .map_err(|e| Web3Error::RpcError(format!("HTTPS RPC request failed: {e}")))?;

    let parsed: JsonRpcResponse = resp
        .json()
        .await
        .map_err(|e| Web3Error::RpcError(format!("invalid JSON-RPC response: {e}")))?;

    if let Some(err) = parsed.error {
        return Err(Web3Error::RpcError(err.to_string()));
    }
    parsed
        .result
        .ok_or_else(|| Web3Error::RpcError("empty JSON-RPC result".into()))
}

/// Fetch an account's native balance (`eth_getBalance`) in wei as a hex string.
pub async fn get_eth_balance(config: &Web3PrivacyConfig, address: &str) -> Result<String> {
    let val = json_rpc_call(
        config,
        "eth_getBalance",
        serde_json::json!([address, "latest"]),
    )
    .await?;
    val.as_str()
        .map(ToString::to_string)
        .ok_or_else(|| Web3Error::RpcError("expected hex balance string".into()))
}

/// Fetch an account's transaction nonce (`eth_getTransactionCount`).
pub async fn get_nonce(config: &Web3PrivacyConfig, address: &str) -> Result<u64> {
    let val = json_rpc_call(
        config,
        "eth_getTransactionCount",
        serde_json::json!([address, "pending"]),
    )
    .await?;
    let hex_str = val
        .as_str()
        .ok_or_else(|| Web3Error::RpcError("expected hex nonce string".into()))?;
    u64::from_str_radix(hex_str.trim_start_matches("0x"), 16)
        .map_err(|e| Web3Error::RpcError(format!("invalid hex nonce: {e}")))
}

/// Query on-chain ERC-5564 `Announcement(uint256,address,address,bytes,bytes)` logs
/// from `announcer_address` via `eth_getLogs` over Tor/RPC.
pub async fn fetch_erc5564_announcements(
    config: &Web3PrivacyConfig,
    announcer_address: &str,
    from_block: &str,
    to_block: &str,
) -> Result<Vec<crate::stealth::StealthAnnouncement>> {
    let topic0 = format!(
        "0x{}",
        hex::encode(crate::stealth::keccak256(
            b"Announcement(uint256,address,address,bytes,bytes)"
        ))
    );

    let logs = json_rpc_call(
        config,
        "eth_getLogs",
        serde_json::json!([{
            "address": announcer_address,
            "fromBlock": from_block,
            "toBlock": to_block,
            "topics": [topic0]
        }]),
    )
    .await?;

    let arr = logs
        .as_array()
        .ok_or_else(|| Web3Error::RpcError("expected array from eth_getLogs".into()))?;

    let mut announcements = Vec::new();
    for log in arr {
        let Some(topics) = log.get("topics").and_then(|t| t.as_array()) else {
            continue;
        };
        if topics.len() < 3 {
            continue;
        }
        let scheme_hex = topics[1].as_str().unwrap_or("0x0").trim_start_matches("0x");
        let scheme_id = u64::from_str_radix(scheme_hex, 16).unwrap_or(0);
        let stealth_topic = topics[2].as_str().unwrap_or("").trim_start_matches("0x");
        if stealth_topic.len() < 40 {
            continue;
        }
        let stealth_address =
            crate::stealth::eip55_checksum(&stealth_topic[stealth_topic.len() - 40..]);

        // ABI-encoded data: (bytes ephemeralPubKey, bytes metadata)
        let data_hex = log
            .get("data")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .trim_start_matches("0x");
        let Ok(data) = hex::decode(data_hex) else {
            continue;
        };
        if data.len() < 128 {
            continue;
        }
        let eph_offset = usize::from_be_bytes(
            data[24..32]
                .try_into()
                .unwrap_or([0; std::mem::size_of::<usize>()]),
        );
        let meta_offset = usize::from_be_bytes(
            data[56..64]
                .try_into()
                .unwrap_or([0; std::mem::size_of::<usize>()]),
        );
        if eph_offset + 32 > data.len() || meta_offset + 32 > data.len() {
            continue;
        }
        let eph_len = usize::from_be_bytes(
            data[eph_offset + 24..eph_offset + 32]
                .try_into()
                .unwrap_or([0; std::mem::size_of::<usize>()]),
        );
        let meta_len = usize::from_be_bytes(
            data[meta_offset + 24..meta_offset + 32]
                .try_into()
                .unwrap_or([0; std::mem::size_of::<usize>()]),
        );
        if eph_offset + 32 + eph_len > data.len() || meta_offset + 32 + meta_len > data.len() {
            continue;
        }
        let eph_bytes = &data[eph_offset + 32..eph_offset + 32 + eph_len];
        let meta_bytes = &data[meta_offset + 32..meta_offset + 32 + meta_len];
        let view_tag = meta_bytes.first().copied().unwrap_or(0);
        let metadata = if meta_bytes.len() > 1 {
            Some(String::from_utf8_lossy(&meta_bytes[1..]).into_owned())
        } else {
            None
        };

        announcements.push(crate::stealth::StealthAnnouncement {
            scheme_id,
            stealth_address,
            ephemeral_pub_key: hex::encode(eph_bytes),
            view_tag,
            metadata,
        });
    }

    Ok(announcements)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn json_rpc_call_routes_over_tor_socks5() {
        // Spin up a mock SOCKS5 proxy that immediately serves a JSON-RPC HTTP reply
        let mock_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = mock_proxy.local_addr().unwrap().to_string();

        let proxy_task = tokio::spawn(async move {
            let (mut s, _) = mock_proxy.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            let mut domain = vec![0u8; hdr[4] as usize];
            s.read_exact(&mut domain).await.unwrap();
            assert_eq!(String::from_utf8(domain).unwrap(), "rpc-node.onion");
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            // Read HTTP request and return mock eth_blockNumber
            let mut req_buf = vec![0u8; 1024];
            let _ = s.read(&mut req_buf).await.unwrap();
            let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x14a7b2"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let cfg = Web3PrivacyConfig {
            rpc_over_tor: true,
            tor_socks5_addr: proxy_addr,
            rpc_endpoint: "http://rpc-node.onion:8545".into(),
            ..Default::default()
        };

        let res = json_rpc_call(&cfg, "eth_blockNumber", serde_json::json!([]))
            .await
            .expect("rpc over tor");
        assert_eq!(res, serde_json::json!("0x14a7b2"));
        proxy_task.await.unwrap();
    }
}
