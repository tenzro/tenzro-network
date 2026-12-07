//! How the coordinator reaches a stage.
//!
//! [`StageLink`] is one request and its reply. [`IrohLink`] is the real one:
//! it keeps one QUIC connection to the stage under [`ALPN_STAGE`] and sends
//! every request on a stream of its own, so the calls of many sessions share
//! the connection without waiting for one another. The in-process link of
//! the [`testing`](crate::testing) module serves the tests.

use std::time::Duration;

use async_trait::async_trait;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr};
use tenzro_iroh::bounded;
use tokio::sync::Mutex;

use crate::error::StageError;
use crate::server::{STATUS_OK, STATUS_REFUSED};
use crate::wire::{ALPN_STAGE, Reply, Request, decode, encode};

/// One request to a stage and its reply.
#[async_trait]
pub trait StageLink: Send + Sync + 'static {
    /// Names the stage in logs and receipts.
    fn label(&self) -> String;

    /// Sends `request` and waits for the reply. An error reply of the stage
    /// comes back as `Ok(Reply::Error { .. })`; `Err` is the link failing.
    async fn call(&self, request: &Request) -> Result<Reply, StageError>;
}

/// A stage reached over iroh.
pub struct IrohLink {
    endpoint: Endpoint,
    addr: EndpointAddr,
    conn: Mutex<Option<Connection>>,
    io_timeout: Duration,
    max_request: usize,
    max_reply: usize,
}

impl IrohLink {
    /// A link from `endpoint` to the stage at `addr`. Each dial, stream open
    /// and exchange is bounded by `io_timeout`; messages above 64 MiB are
    /// refused (see [`Self::with_limits`]).
    pub fn new(endpoint: Endpoint, addr: impl Into<EndpointAddr>, io_timeout: Duration) -> Self {
        Self {
            endpoint,
            addr: addr.into(),
            conn: Mutex::new(None),
            io_timeout,
            max_request: 64 << 20,
            max_reply: 64 << 20,
        }
    }

    /// Sets the largest request this link sends and reply it reads.
    pub fn with_limits(mut self, max_request: usize, max_reply: usize) -> Self {
        self.max_request = max_request;
        self.max_reply = max_reply;
        self
    }

    async fn connection(&self) -> Result<Connection, StageError> {
        let mut slot = self.conn.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| c.close_reason().is_none()) {
            return Ok(c.clone());
        }
        let c = bounded::connect(
            &self.endpoint,
            self.addr.clone(),
            ALPN_STAGE,
            self.io_timeout,
        )
        .await
        .map_err(|e| StageError::Link(e.to_string()))?;
        *slot = Some(c.clone());
        Ok(c)
    }

    async fn exchange(&self, conn: &Connection, body: &[u8]) -> Result<(u16, Vec<u8>), StageError> {
        let link = |what: &str, e: &dyn std::fmt::Display| StageError::Link(format!("{what}: {e}"));
        let (mut send, mut recv) = bounded::open_bi(conn, self.io_timeout)
            .await
            .map_err(|e| StageError::Link(e.to_string()))?;
        let len = u32::try_from(body.len())
            .map_err(|_| StageError::Protocol("request above 4 GiB".into()))?;
        let io = async {
            send.write_all(&len.to_le_bytes())
                .await
                .map_err(|e| link("write", &e))?;
            send.write_all(body).await.map_err(|e| link("write", &e))?;
            send.finish().map_err(|e| link("finish", &e))?;
            let mut status = [0u8; 2];
            recv.read_exact(&mut status)
                .await
                .map_err(|e| link("read status", &e))?;
            let reply = recv
                .read_to_end(self.max_reply)
                .await
                .map_err(|e| link("read reply", &e))?;
            Ok((u16::from_le_bytes(status), reply))
        };
        bounded::bounded(self.io_timeout, "the stage exchange", io)
            .await
            .map_err(|e| StageError::Timeout(e.to_string()))?
    }
}

#[async_trait]
impl StageLink for IrohLink {
    fn label(&self) -> String {
        self.addr.id.to_string()
    }

    async fn call(&self, request: &Request) -> Result<Reply, StageError> {
        let body = encode(request, self.max_request)?;
        let conn = self.connection().await?;
        let (status, reply) = match self.exchange(&conn, &body).await {
            Ok(r) => r,
            Err(e) => {
                // Do not reuse a connection that just failed.
                let mut slot = self.conn.lock().await;
                if slot
                    .as_ref()
                    .is_some_and(|c| c.stable_id() == conn.stable_id())
                {
                    *slot = None;
                }
                return Err(e);
            }
        };
        match status {
            STATUS_OK => decode(&reply, self.max_reply),
            STATUS_REFUSED => Err(StageError::Refused),
            other => Err(StageError::Link(format!("stage answered status {other}"))),
        }
    }
}
