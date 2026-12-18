//! Metrics for Prometheus, and the two health checks (docs/MAKER.md).
//!
//! No label names a swap, a taker or an address (PRIV-7). The values still
//! tell what the maker holds, so the listener stays on this machine unless the
//! operator says otherwise.

use std::fmt::Write;

use anyhow::{Context, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};

/// Builds the text exposition format.
#[derive(Debug, Default)]
pub struct Page {
    text: String,
    last: &'static str,
}

impl Page {
    /// One sample. Samples of one metric must follow each other.
    pub fn add(&mut self, name: &'static str, kind: &str, help: &str, labels: &[(&str, &str)], value: f64) {
        if self.last != name {
            let _ = write!(self.text, "# HELP xss_maker_{name} {help}\n# TYPE xss_maker_{name} {kind}\n");
            self.last = name;
        }
        let _ = write!(self.text, "xss_maker_{name}");
        if !labels.is_empty() {
            let list: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{}\"", escape(v))).collect();
            let _ = write!(self.text, "{{{}}}", list.join(","));
        }
        let _ = writeln!(self.text, " {value}");
    }

    pub fn gauge(&mut self, name: &'static str, help: &str, labels: &[(&str, &str)], value: f64) {
        self.add(name, "gauge", help, labels, value);
    }

    pub fn counter(&mut self, name: &'static str, help: &str, labels: &[(&str, &str)], value: u64) {
        self.add(name, "counter", help, labels, value as f64);
    }

    pub fn finish(self) -> String {
        self.text
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// An answer: status, content type and body.
pub type Answer = (u16, &'static str, String);

/// Serves `GET` requests until the process ends. `page` gets the path.
pub async fn serve(listener: TcpListener, page: impl Fn(&str) -> Answer + Send + Sync + 'static) {
    let page = std::sync::Arc::new(page);
    // A scraper needs one connection; more are somebody else's.
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let page = page.clone();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(10), answer(stream, &*page)).await;
            drop(slot);
        });
    }
}

async fn answer(mut stream: TcpStream, page: &(impl Fn(&str) -> Answer + ?Sized)) -> Result<()> {
    // Only the first line matters; the rest of the request is read up to a
    // bound so that the peer does not see a reset.
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < 16 * 1024 {
        match stream.read(&mut buf).await? {
            0 => break,
            n => request.extend_from_slice(&buf[..n]),
        }
    }
    let line = request.split(|b| *b == b'\r' || *b == b'\n').next().unwrap_or_default();
    let line = std::str::from_utf8(line).context("request line")?;
    let mut words = line.split(' ');
    let (status, kind, body) = match (words.next(), words.next()) {
        (Some("GET"), Some(path)) => page(path.split('?').next().unwrap_or_default()),
        _ => (405, "text/plain", "GET only\n".into()),
    };
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Service Unavailable",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposition_format() {
        let mut p = Page::default();
        p.gauge("quoting", "Whether it quotes.", &[("direction", "buy_xmr")], 1.0);
        p.gauge("quoting", "Whether it quotes.", &[("direction", "sell_xmr")], 0.0);
        p.counter("quotes_total", "Quotes.", &[("result", "a\"b\\")], 3);
        p.gauge("price", "Price.", &[], 6.25);
        assert_eq!(
            p.finish(),
            "# HELP xss_maker_quoting Whether it quotes.\n# TYPE xss_maker_quoting gauge\n\
             xss_maker_quoting{direction=\"buy_xmr\"} 1\nxss_maker_quoting{direction=\"sell_xmr\"} 0\n\
             # HELP xss_maker_quotes_total Quotes.\n# TYPE xss_maker_quotes_total counter\n\
             xss_maker_quotes_total{result=\"a\\\"b\\\\\"} 3\n\
             # HELP xss_maker_price Price.\n# TYPE xss_maker_price gauge\nxss_maker_price 6.25\n"
        );
    }

    /// The alerts published for operators watch metrics that exist.
    #[test]
    fn every_alert_watches_a_metric() {
        let alerts = include_str!("../../../../docs/maker-alerts.yml");
        let code = [include_str!("mod.rs"), include_str!("metrics.rs")].concat();
        let named: std::collections::BTreeSet<&str> = alerts
            .split("xss_maker_")
            .skip(1)
            .map(|s| s.split(|c: char| !c.is_ascii_lowercase() && c != '_').next().unwrap())
            .collect();
        assert!(named.len() > 10, "{named:?}");
        for name in named {
            assert!(code.contains(&format!("\"{name}\"")), "{name} is not a metric");
        }
    }

    #[tokio::test]
    async fn it_answers_get_requests_only() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, |path| match path {
            "/metrics" => (200, "text/plain", "x 1\n".into()),
            "/readyz" => (503, "application/json", "{}".into()),
            _ => (404, "text/plain", String::new()),
        }));
        let ask = |request: &'static str| async move {
            let mut s = TcpStream::connect(at).await.unwrap();
            s.write_all(request.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        let ok = ask("GET /metrics?x=1 HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n") && ok.ends_with("\r\n\r\nx 1\n"), "{ok}");
        assert!(ask("GET /readyz HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 503"));
        assert!(ask("GET / HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 404"));
        assert!(ask("POST /metrics HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 405"));
        assert!(ask("\r\n\r\n").await.starts_with("HTTP/1.1 405"));
    }
}
