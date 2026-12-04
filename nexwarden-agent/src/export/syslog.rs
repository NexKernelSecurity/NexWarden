// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `[[sink.syslog]]` and `[[sink.wazuh]]`: one message per event over UDP, TCP or
//! TLS.
//!
//! Formats:
//! - `rfc5424`: `<PRI>1 TIMESTAMP HOST APP PROCID MSGID - {native JSON}`
//! - `cef`: `<PRI>Mmm dd hh:mm:ss HOST CEF:0|NEXKERNEL|NexWarden|...` (RFC 3164 header, UTC)
//! - `json`: `<PRI>Mmm dd hh:mm:ss HOST APP: {native JSON}` (what deploy/wazuh/ decodes)
//!
//! Stream framing (TCP/TLS): octet counting (RFC 6587) for `rfc5424`, a newline
//! after each message otherwise (Wazuh and most CEF collectors expect that).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use serde_json::Value;
use tokio::{
    io::AsyncWriteExt as _,
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::{SendError, Sink, SinkStats, schema};
use crate::config::{self, SyslogFormat, Transport};

/// Largest UDP datagram sent (longer messages are truncated).
const MAX_DATAGRAM: usize = 65_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Facility code of a syslog facility name.
pub fn facility(name: &str) -> Option<u8> {
    Some(match name {
        "kern" => 0,
        "user" => 1,
        "mail" => 2,
        "daemon" => 3,
        "auth" => 4,
        "syslog" => 5,
        "lpr" => 6,
        "news" => 7,
        "uucp" => 8,
        "cron" => 9,
        "authpriv" => 10,
        "ftp" => 11,
        "ntp" => 12,
        "security" => 13,
        "console" => 14,
        "local0" => 16,
        "local1" => 17,
        "local2" => 18,
        "local3" => 19,
        "local4" => 20,
        "local5" => 21,
        "local6" => 22,
        "local7" => 23,
        _ => return None,
    })
}

enum Conn {
    Udp(UdpSocket, SocketAddr),
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

/// The syslog sink.
pub struct SyslogSink {
    address: String,
    transport: Transport,
    format: SyslogFormat,
    facility: u8,
    app: String,
    host: String,
    pid: u32,
    tls: Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>,
    conn: Option<Conn>,
}

/// A header field: printable ASCII without spaces, or `-`.
fn field(s: &str) -> String {
    let f: String = s
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(255)
        .collect();
    if f.is_empty() { "-".into() } else { f }
}

impl SyslogSink {
    /// `wazuh`: the defaults of `[[sink.wazuh]]` (JSON format).
    pub fn new(c: &config::SyslogSink, wazuh: bool, host: &str) -> anyhow::Result<Self> {
        let format = c.format.unwrap_or(if wazuh {
            SyslogFormat::Json
        } else {
            SyslogFormat::Rfc5424
        });
        let tls = match c.protocol {
            Transport::Tls => {
                let cfg = super::tls::client_config(c.ca_file.as_deref())?;
                let name = match &c.server_name {
                    Some(n) => n.clone(),
                    None => c
                        .address
                        .rsplit_once(':')
                        .map(|(h, _)| h.trim_matches(['[', ']']).to_owned())
                        .unwrap_or_default(),
                };
                let name = rustls::pki_types::ServerName::try_from(name)
                    .map_err(|e| anyhow::anyhow!("TLS server name: {e}"))?;
                Some((TlsConnector::from(Arc::clone(&cfg)), name))
            }
            _ => None,
        };
        Ok(Self {
            address: c.address.clone(),
            transport: c.protocol,
            format,
            facility: facility(&c.facility).unwrap_or(20),
            app: field(&c.app_name),
            host: field(host),
            pid: std::process::id(),
            tls,
            conn: None,
        })
    }

    /// One event as a syslog message (no framing).
    pub fn message(&self, v: &Value) -> String {
        let pri = u16::from(self.facility) * 8 + u16::from(schema::syslog_severity(v));
        let host = v
            .get("host")
            .and_then(Value::as_str)
            .map_or_else(|| self.host.clone(), field);
        let ts = v
            .get("time")
            .and_then(Value::as_str)
            .and_then(|t| t.parse::<jiff::Timestamp>().ok())
            .unwrap_or_else(jiff::Timestamp::now);
        match self.format {
            SyslogFormat::Rfc5424 => format!(
                "<{pri}>1 {ts:.6} {host} {} {} {} - {v}",
                self.app,
                self.pid,
                field(schema::kind(v)),
            ),
            SyslogFormat::Cef => format!("<{pri}>{} {host} {}", bsd_time(ts), schema::cef(v)),
            SyslogFormat::Json => format!("<{pri}>{} {host} {}: {v}", bsd_time(ts), self.app),
        }
    }

    async fn connect(&mut self) -> Result<&mut Conn, SendError> {
        if self.conn.is_none() {
            let retry = |e: String| SendError::Retry(format!("{}: {e}", self.address));
            let addr = tokio::net::lookup_host(&self.address)
                .await
                .map_err(|e| retry(e.to_string()))?
                .next()
                .ok_or_else(|| retry("no address".into()))?;
            let conn = match self.transport {
                Transport::Udp => {
                    let bind: SocketAddr = if addr.is_ipv4() {
                        ([0, 0, 0, 0], 0).into()
                    } else {
                        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                    };
                    let s = UdpSocket::bind(bind)
                        .await
                        .map_err(|e| retry(e.to_string()))?;
                    Conn::Udp(s, addr)
                }
                Transport::Tcp | Transport::Tls => {
                    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
                        .await
                        .map_err(|_| retry("connect timed out".into()))?
                        .map_err(|e| retry(e.to_string()))?;
                    let _ = tcp.set_nodelay(true);
                    match &self.tls {
                        None => Conn::Tcp(tcp),
                        Some((connector, name)) => {
                            let tls = tokio::time::timeout(
                                CONNECT_TIMEOUT,
                                connector.connect(name.clone(), tcp),
                            )
                            .await
                            .map_err(|_| retry("TLS handshake timed out".into()))?
                            .map_err(|e| retry(format!("TLS: {e}")))?;
                            Conn::Tls(Box::new(tls))
                        }
                    }
                }
            };
            self.conn = Some(conn);
        }
        self.conn
            .as_mut()
            .ok_or_else(|| SendError::Retry("not connected".into()))
    }

    fn frame(&self, msg: &str, out: &mut Vec<u8>) {
        if self.format == SyslogFormat::Rfc5424 {
            out.extend_from_slice(format!("{} ", msg.len()).as_bytes());
            out.extend_from_slice(msg.as_bytes());
        } else {
            out.extend_from_slice(msg.as_bytes());
            out.push(b'\n');
        }
    }
}

/// `Mmm dd hh:mm:ss` (RFC 3164), in UTC.
fn bsd_time(ts: jiff::Timestamp) -> String {
    ts.to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%b %e %H:%M:%S")
        .to_string()
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Sink for SyslogSink {
    async fn send(&mut self, batch: &[Value], _: &SinkStats) -> Result<(), SendError> {
        let msgs: Vec<String> = batch.iter().map(|v| self.message(v)).collect();
        let mut buf = Vec::new();
        if self.transport != Transport::Udp {
            for m in &msgs {
                self.frame(m, &mut buf);
            }
        }
        let address = self.address.clone();
        let res = match self.connect().await? {
            Conn::Udp(s, addr) => {
                let mut r = Ok(());
                for m in &msgs {
                    if let Err(e) = s.send_to(truncate(m, MAX_DATAGRAM).as_bytes(), *addr).await {
                        r = Err(e);
                        break;
                    }
                }
                r
            }
            Conn::Tcp(s) => tokio::time::timeout(WRITE_TIMEOUT, s.write_all(&buf))
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
            Conn::Tls(s) => tokio::time::timeout(WRITE_TIMEOUT, async {
                s.write_all(&buf).await?;
                s.flush().await
            })
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
        };
        res.map_err(|e| {
            self.conn = None;
            SendError::Retry(format!("{address}: {e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::{io::AsyncBufReadExt as _, net::TcpListener};

    use super::*;
    use crate::export::schema::tests::connect;

    fn sink(
        format: Option<SyslogFormat>,
        protocol: Transport,
        address: String,
        wazuh: bool,
    ) -> SyslogSink {
        let c = config::SyslogSink {
            address,
            protocol,
            format,
            ..config::SyslogSink::default()
        };
        SyslogSink::new(&c, wazuh, "agent-host").unwrap()
    }

    #[test]
    fn formats() {
        let s = sink(None, Transport::Udp, "127.0.0.1:514".into(), false);
        let m = s.message(&connect());
        // local4 (20) * 8 + warning (4) = 164; the event's own host wins.
        assert!(
            m.starts_with("<164>1 2026-12-04T10:00:00.123456Z hmi-01 nexwarden "),
            "{m}"
        );
        assert!(m.contains(" connect - {\"comm\":\"curl\""), "{m}");
        let w = sink(None, Transport::Udp, "127.0.0.1:514".into(), true).message(&connect());
        assert!(
            w.starts_with("<164>Dec  4 10:00:00 hmi-01 nexwarden: {"),
            "{w}"
        );
        let c = sink(
            Some(SyslogFormat::Cef),
            Transport::Udp,
            "127.0.0.1:514".into(),
            false,
        )
        .message(&connect());
        assert!(
            c.starts_with("<164>Dec  4 10:00:00 hmi-01 CEF:0|NEXKERNEL|NexWarden|"),
            "{c}"
        );
        assert_eq!(facility("authpriv"), Some(10));
        assert_eq!(facility("bogus"), None);
    }

    #[tokio::test]
    async fn udp_delivers_one_datagram_per_event() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut s = sink(
            None,
            Transport::Udp,
            rx.local_addr().unwrap().to_string(),
            false,
        );
        s.send(&[connect(), connect()], &SinkStats::default())
            .await
            .unwrap();
        let mut buf = [0u8; 65536];
        for _ in 0..2 {
            let n = rx.recv(&mut buf).await.unwrap();
            let m = std::str::from_utf8(&buf[..n]).unwrap();
            let json = m.split_once(" - ").unwrap().1;
            assert_eq!(serde_json::from_str::<Value>(json).unwrap(), connect());
        }
    }

    #[tokio::test]
    async fn tcp_octet_counting_and_reconnect() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let mut s = sink(None, Transport::Tcp, addr.to_string(), false);
        s.send(&[connect()], &SinkStats::default()).await.unwrap();
        let (mut c, _) = l.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = tokio::io::AsyncReadExt::read(&mut c, &mut buf)
            .await
            .unwrap();
        let text = std::str::from_utf8(&buf[..n]).unwrap();
        let (len, msg) = text.split_once(' ').unwrap();
        assert_eq!(len.parse::<usize>().unwrap(), msg.len());
        // The collector goes away: the next send fails (retry), then reconnects.
        drop(c);
        drop(l);
        let mut failed = false;
        for _ in 0..20 {
            if s.send(&[connect()], &SinkStats::default()).await.is_err() {
                failed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(failed, "a dead collector is noticed");
        let l = TcpListener::bind(addr).await.unwrap();
        s.send(&[connect()], &SinkStats::default()).await.unwrap();
        assert!(l.accept().await.is_ok());
    }

    #[tokio::test]
    async fn wazuh_over_tcp_is_newline_framed() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut s = sink(
            None,
            Transport::Tcp,
            l.local_addr().unwrap().to_string(),
            true,
        );
        s.send(&[connect(), connect()], &SinkStats::default())
            .await
            .unwrap();
        let (c, _) = l.accept().await.unwrap();
        let mut lines = tokio::io::BufReader::new(c).lines();
        for _ in 0..2 {
            let line = lines.next_line().await.unwrap().unwrap();
            let json = line.split_once("nexwarden: ").unwrap().1;
            assert_eq!(
                serde_json::from_str::<Value>(json).unwrap()["remote"],
                "93.184.216.34:443"
            );
        }
    }
}
