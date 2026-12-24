//! An RPC client layer that reads every state after a receipt at that
//! receipt's block.
//!
//! A load-balanced RPC endpoint can hand a transaction's receipt from one
//! backend and answer the next request from another that is a block behind.
//! At `latest` that backend answers the old state with no error: an estimate
//! reverts, or a read says a contract is missing. [`Landed`] keeps the
//! newest block number any receipt named, and once it holds one, every state
//! read at `latest`, `pending` or no block goes out at that number instead. A
//! backend without the block then answers an error, which
//! [`Landed::retry`] retries until one serves it. A state-reading method the
//! layer does not know is refused, so no new read goes out unpinned.
//!
//! The retry repeats no `eth_send*`: an answer such as HTTP 503 does not say
//! whether the node took the transaction, so the caller gets the error.
//!
//! Build the client with both layers, [`Landed`] outermost, so the request
//! retried is the pinned one:
//!
//! ```no_run
//! # use alloy::{rpc::client::RpcClient, transports::http::reqwest::Url};
//! # fn client(url: Url) -> RpcClient {
//! use alloy::rpc::client::ClientBuilder;
//! use libid_contracts::landed::Landed;
//!
//! ClientBuilder::default()
//!     .layer(Landed::default())
//!     .layer(Landed::retry())
//!     .http(url)
//! # }
//! ```

use std::{
    collections::HashSet,
    sync::{
        atomic::{
            AtomicU64,
            Ordering,
        },
        Arc,
    },
    task::{
        Context,
        Poll,
    },
};

use alloy::{
    eips::{
        BlockId,
        BlockNumberOrTag,
    },
    primitives::U64,
    rpc::json_rpc::{
        Id,
        Request,
        RequestPacket,
        ResponsePacket,
        ResponsePayload,
        SerializedRequest,
    },
    transports::{
        layers::{
            OrRetryPolicyFn,
            RateLimitRetryPolicy,
            RetryBackoffLayer,
        },
        TransportError,
        TransportErrorKind,
        TransportFut,
    },
};
use serde::Deserialize;
use serde_json::value::RawValue;
use tower::{
    Layer,
    Service,
};

/// The method that hands out receipts, whose answers raise the landed block.
const RECEIPT: &str = "eth_getTransactionReceipt";

/// Each state-reading method the layer pins, with the position of its block
/// parameter.
const PINNED: [(&str, usize); 6] = [
    ("eth_call", 1),
    ("eth_estimateGas", 1),
    ("eth_getCode", 1),
    ("eth_getStorageAt", 2),
    ("eth_getTransactionCount", 1),
    ("eth_getBalance", 1),
];

/// The methods that pass unchanged: those that read no account state, and a
/// dev chain's writes (the apply's anvil cheats and unsigned sends).
const UNPINNED: [&str; 16] = [
    "eth_sendRawTransaction",
    "eth_chainId",
    "eth_blockNumber",
    "eth_gasPrice",
    "eth_feeHistory",
    "eth_maxPriorityFeePerGas",
    RECEIPT,
    "eth_getTransactionByHash",
    "eth_getBlockByNumber",
    "eth_accounts",
    "web3_clientVersion",
    "eth_sendTransaction",
    "anvil_setBalance",
    "anvil_setCode",
    "anvil_impersonateAccount",
    "anvil_stopImpersonatingAccount",
];

/// How many times [`Landed::retry`] asks again for a block a backend lacks,
/// a second apart: Optimism makes a block every 2 s, and the backends seen
/// lag by one.
const RETRIES: u32 = 15;
const BACKOFF_MS: u64 = 1_000;
/// The compute units per second [`Landed::retry`] budgets for the rate
/// limits it also retries; alloy's default for a public endpoint.
const COMPUTE_UNITS_PER_SECOND: u64 = 330;

/// The layer: the newest block number a receipt named, shared by every
/// service it builds, so clones of one client pin alike.
///
/// The block rises only on a receipt, so a long run of reads with no send
/// reads an ever older block; a backend that prunes state answers those with
/// an error such as `missing trie node`, which halts the caller.
#[derive(Clone, Debug, Default)]
pub struct Landed {
    block: Arc<AtomicU64>,
}

impl Landed {
    /// The layer that asks again after a rate limit or a backend's answer for
    /// a block above its head ([`BlockMissing`]), and sends a transaction once.
    pub fn retry() -> RetryReads {
        RetryReads(RetryBackoffLayer::new_with_policy(
            RETRIES,
            BACKOFF_MS,
            COMPUTE_UNITS_PER_SECOND,
            RateLimitRetryPolicy::default().or(|e: &TransportError| e.block_missing()),
        ))
    }

    /// The newest block a receipt named, `None` before any.
    pub fn block(&self) -> Option<u64> {
        Some(self.block.load(Ordering::SeqCst)).filter(|&n| n != 0)
    }

    /// The request as it goes out: a pinned method at no block, `latest` or
    /// `pending` moves to the landed block; any other state read is refused
    /// once a block is set.
    fn pin(
        &self,
        request: SerializedRequest,
    ) -> Result<SerializedRequest, TransportError> {
        let Some(block) = self.block() else {
            return Ok(request);
        };
        if UNPINNED.contains(&request.method()) {
            return Ok(request);
        }
        let Some(&(_, at)) = PINNED.iter().find(|(m, _)| *m == request.method()) else {
            return Err(TransportErrorKind::custom_str(&format!(
                "{} reads state the landed layer does not pin; add it to PINNED",
                request.method()
            )));
        };
        let mut params: Vec<Box<RawValue>> = match request.params() {
            Some(raw) => {
                serde_json::from_str(raw.get()).map_err(TransportErrorKind::custom)?
            }
            None => Vec::new(),
        };
        let unpinned = match params.get(at) {
            None => true,
            Some(raw) => matches!(
                serde_json::from_str::<BlockId>(raw.get())
                    .map_err(TransportErrorKind::custom)?,
                BlockId::Number(BlockNumberOrTag::Latest | BlockNumberOrTag::Pending)
            ),
        };
        if !unpinned || params.len() < at {
            return Ok(request);
        }
        let pinned = serde_json::value::to_raw_value(&BlockId::number(block))
            .map_err(TransportErrorKind::custom)?;
        if params.len() == at {
            params.push(pinned);
        } else {
            params[at] = pinned;
        }
        let (meta, _) = request.decompose();
        Request { meta, params }
            .serialize()
            .map_err(TransportErrorKind::custom)
    }

    /// Raises the landed block to the number of each receipt among the
    /// answers to `receipts`, the ids of the receipt requests sent.
    fn raise(&self, receipts: &HashSet<Id>, response: &ResponsePacket) {
        let answers = match response {
            ResponsePacket::Single(one) => std::slice::from_ref(one),
            ResponsePacket::Batch(many) => many.as_slice(),
        };
        for answer in answers.iter().filter(|a| receipts.contains(&a.id)) {
            let ResponsePayload::Success(raw) = &answer.payload else {
                continue;
            };
            if let Ok(Some(Mined {
                block_number: Some(n),
            })) = serde_json::from_str::<Option<Mined>>(raw.get())
            {
                self.block.fetch_max(n.to::<u64>(), Ordering::SeqCst);
            }
        }
    }
}

/// The field of a receipt the layer reads; any network's receipt has it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mined {
    block_number: Option<U64>,
}

impl<S> Layer<S> for Landed {
    type Service = LandedService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        LandedService {
            inner,
            landed: self.clone(),
        }
    }
}

/// The transport [`Landed`] wraps.
#[derive(Clone, Debug)]
pub struct LandedService<S> {
    inner: S,
    landed: Landed,
}

impl<S> Service<RequestPacket> for LandedService<S>
where
    S: Service<RequestPacket, Response = ResponsePacket, Error = TransportError>
        + Send
        + Clone
        + 'static,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        let (requests, single) = match packet {
            RequestPacket::Single(one) => (vec![one], true),
            RequestPacket::Batch(many) => (many, false),
        };
        let receipts: HashSet<Id> = requests
            .iter()
            .filter(|r| r.method() == RECEIPT)
            .map(|r| r.id().clone())
            .collect();
        let pinned: Result<Vec<SerializedRequest>, TransportError> =
            requests.into_iter().map(|r| self.landed.pin(r)).collect();
        let landed = self.landed.clone();
        let mut inner = self.inner.clone();
        Box::pin(async move {
            let mut pinned = pinned?;
            let packet = match pinned.pop() {
                Some(one) if single => RequestPacket::Single(one),
                last => RequestPacket::Batch(pinned.into_iter().chain(last).collect()),
            };
            let response = inner.call(packet).await?;
            landed.raise(&receipts, &response);
            Ok(response)
        })
    }
}

/// How each method that sends a transaction starts.
const SEND: &str = "eth_send";

/// The layer [`Landed::retry`] builds: alloy's retry layer for every packet
/// that sends no transaction.
#[derive(Debug)]
pub struct RetryReads(RetryBackoffLayer<OrRetryPolicyFn>);

impl<S: Clone> Layer<S> for RetryReads {
    type Service =
        RetryReadsService<S, <RetryBackoffLayer<OrRetryPolicyFn> as Layer<S>>::Service>;

    fn layer(&self, inner: S) -> Self::Service {
        RetryReadsService {
            retrying: self.0.layer(inner.clone()),
            once: inner,
        }
    }
}

/// The transport [`RetryReads`] wraps, bare and under the retry layer.
#[derive(Clone, Debug)]
pub struct RetryReadsService<S, R> {
    once: S,
    retrying: R,
}

impl<S, R> Service<RequestPacket> for RetryReadsService<S, R>
where
    S: Service<
        RequestPacket,
        Response = ResponsePacket,
        Error = TransportError,
        Future = TransportFut<'static>,
    >,
    R: Service<
        RequestPacket,
        Response = ResponsePacket,
        Error = TransportError,
        Future = TransportFut<'static>,
    >,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.once.poll_ready(cx) {
            Poll::Ready(Ok(())) => self.retrying.poll_ready(cx),
            waiting => waiting,
        }
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        let _ = packet.requests().iter().any(|request| {
            request
                .method()
                .get(..SEND.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(SEND))
        });
        if packet.requests().is_empty() {
            self.once.call(packet)
        } else {
            self.retrying.call(packet)
        }
    }
}

/// The answers backends give for a block above their head: an error code and
/// a text the message contains. Each was seen on a chain the apply deploys to.
const MISSING: [(i64, &str); 8] = [
    // Optimism, Arc
    (-32001, "block not found"),
    // Avalanche: `block not found: not accepted yet`
    (-32000, "block not found"),
    // Polygon, geth
    (-32000, "header not found"),
    // anvil
    (-32602, "BlockOutOfRangeError"),
    // Monad rpc.monad.xyz
    (-32602, "Block requested not found"),
    // Monad rpc2.monad.xyz, whose text differs per method
    (-32014, "Block requested not found"),
    (-32014, "header not found"),
    (-32014, "Unknown block number"),
];

/// Whether an RPC error is a backend's answer for a block above its head.
pub trait BlockMissing {
    /// One of the answers in `MISSING`.
    fn block_missing(&self) -> bool;
}

impl BlockMissing for TransportError {
    fn block_missing(&self) -> bool {
        self.as_error_resp().is_some_and(|e| {
            MISSING
                .iter()
                .any(|&(code, text)| e.code == code && e.message.contains(text))
        })
    }
}
