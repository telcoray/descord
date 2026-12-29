//! Pure-Rust async RFC 1928 SOCKS5 client for routing P2P traffic over Tor
//! (compatible with both embedded Arti SOCKS5 and system Tor daemon).
//!
//! Always sends hostnames using ATYP `0x03` (Domain Name) so `.onion` addresses
//! and peer hostnames are resolved strictly inside Tor with **zero local DNS leaks**.

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{NetError, Result};

/// Connect to `target_host:target_port` through a SOCKS5 proxy at `proxy_addr`.
pub async fn connect_via_socks5(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr).await?;

    // 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting_resp = [0u8; 2];
    stream.read_exact(&mut greeting_resp).await?;
    if greeting_resp[0] != 0x05 || greeting_resp[1] != 0x00 {
        return Err(NetError::ProxyError(format!(
            "SOCKS5 handshake rejected: {:?}",
            greeting_resp
        )));
    }

    // 2. CONNECT request using ATYP=0x03 (Domain Name) to prevent local DNS leaks
    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(NetError::ProxyError("target hostname exceeds 255 bytes".into()));
    }

    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.push(0x05); // VER
    req.push(0x01); // CMD = CONNECT
    req.push(0x00); // RSV
    req.push(0x03); // ATYP = DOMAINNAME
    req.push(host_bytes.len() as u8);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    // 3. Read reply header: VER, REP, RSV, ATYP
    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[0] != 0x05 || reply_hdr[1] != 0x00 {
        return Err(NetError::ProxyError(format!(
            "SOCKS5 CONNECT failed with reply code 0x{:02x}",
            reply_hdr[1]
        )));
    }

    // Consume BND.ADDR + BND.PORT
    match reply_hdr[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(NetError::ProxyError(format!(
                "unknown SOCKS5 address type 0x{other:02x}"
            )));
        }
    }

    Ok(stream)
}

/// Split `"host:port"` (including `.onion:port` or IPv4 `127.0.0.1:9000`).
pub fn split_host_port(endpoint: &str) -> Result<(String, u16)> {
    let (host, port_str) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| NetError::ProxyError(format!("invalid endpoint '{endpoint}'")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| NetError::ProxyError(format!("invalid port in '{endpoint}'")))?;
    Ok((host.trim_matches(['[', ']']).to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_handshake_routes_onion_without_local_dns() {
        let mock_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = mock_proxy.local_addr().unwrap().to_string();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = mock_proxy.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[3], 0x03); // Domain name (no local DNS)
            let mut domain = vec![0u8; hdr[4] as usize];
            s.read_exact(&mut domain).await.unwrap();
            assert_eq!(String::from_utf8(domain).unwrap(), "descordexample.onion");
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 9001);

            // Reply success
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
        });

        let stream = connect_via_socks5(&proxy_addr, "descordexample.onion", 9001)
            .await
            .expect("socks5 connect");
        drop(stream);
        server_task.await.unwrap();
    }
}
