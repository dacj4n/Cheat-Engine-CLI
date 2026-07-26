//! Remote ceserver protocol — TCP client for remote CE connections.
//!
//! Protocol: JSON-over-TCP (compatible with custom ceserver implementations).
//! Default port: 52736

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};

/// Active remote connection
static REMOTE: std::sync::LazyLock<Mutex<Option<RemoteConn>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

struct RemoteConn {
    stream: TcpStream,
    host: String,
    port: u16,
}

/// Connect to a ceserver instance
pub fn connect(host: &str, port: u16) -> Result<()> {
    let addr = format!("{}:{}", host, port);
    let stream = TcpStream::connect_timeout(
        &addr.parse()?,
        std::time::Duration::from_secs(5),
    )
    .context(format!("Failed to connect to {}", addr))?;

    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .context("Failed to set read timeout")?;

    match REMOTE.lock() {
        Ok(mut r) => {
            *r = Some(RemoteConn { stream, host: host.to_string(), port });
            println!("Connected to ceserver at {}:{}", host, port);
        }
        Err(_) => bail!("Remote lock poisoned"),
    }
    Ok(())
}

/// Disconnect from ceserver
pub fn disconnect() -> Result<()> {
    match REMOTE.lock() {
        Ok(mut r) => {
            if let Some(conn) = r.take() {
                drop(conn); // close TCP stream
                println!("Disconnected from ceserver.");
            } else {
                println!("Not connected.");
            }
        }
        Err(_) => bail!("Remote lock poisoned"),
    }
    Ok(())
}

/// Check if connected
pub fn is_connected() -> bool {
    match REMOTE.lock() {
        Ok(r) => r.is_some(),
        Err(_) => false,
    }
}

/// Get remote info string
pub fn remote_info() -> String {
    match REMOTE.lock() {
        Ok(r) => {
            if let Some(ref c) = *r {
                format!("Connected to {}:{}", c.host, c.port)
            } else {
                "Not connected".to_string()
            }
        }
        Err(_) => "Lock error".to_string(),
    }
}

/// Send a JSON command and receive response
pub fn remote_send(cmd: &str) -> Result<String> {
    let stream = {
        match REMOTE.lock() {
            Ok(r) => {
                if let Some(ref c) = *r {
                    let s = c.stream.try_clone().context("Failed to clone stream")?;
                    s
                } else {
                    bail!("Not connected to remote. Use 'ce connect HOST:PORT' first.");
                }
            }
            Err(_) => bail!("Remote lock poisoned"),
        }
    };

    let mut writer = std::io::BufWriter::new(&stream);
    writeln!(writer, "{}", cmd).context("Write failed")?;
    writer.flush().context("Flush failed")?;

    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    reader.read_line(&mut line).context("Read failed")?;

    Ok(line.trim().to_string())
}

/// Remote attach by PID
pub fn remote_attach(pid: u32) -> Result<String> {
    let cmd = serde_json::json!({ "cmd": "attach", "pid": pid });
    remote_send(&cmd.to_string())
}

/// Remote scan exact
pub fn remote_scan_exact(value: &str, vtype: &str) -> Result<String> {
    let cmd = serde_json::json!({ "cmd": "scan_exact", "value": value, "type": vtype });
    remote_send(&cmd.to_string())
}

/// Remote read memory
pub fn remote_read(address: usize, size: usize) -> Result<String> {
    let cmd = serde_json::json!({ "cmd": "read", "address": address, "size": size });
    remote_send(&cmd.to_string())
}

/// Remote write memory
pub fn remote_write(address: usize, bytes: &[u8]) -> Result<String> {
    let hex = bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join("");
    let cmd = serde_json::json!({ "cmd": "write", "address": address, "value": hex });
    remote_send(&cmd.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_not_connected() {
        assert!(!is_connected());
    }

    #[test]
    fn test_disconnect_not_connected() {
        assert!(disconnect().is_ok());
    }

    #[test]
    fn test_remote_send_not_connected() {
        assert!(remote_send("ping").is_err());
    }

    #[test]
    fn test_connect_invalid() {
        assert!(connect("127.0.0.1", 19999).is_err());
    }
}
