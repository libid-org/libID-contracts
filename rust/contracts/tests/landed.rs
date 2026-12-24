//! The landed client layer: after a receipt, every state read goes out at
//! that receipt's block, and a backend without the block is asked again.

use std::{
    borrow::Cow,
    sync::{
        Arc,
        Mutex,
    },
    task::{
        Context,
        Poll,
    },
};

use alloy::{
    contract::RawCallBuilder,
    eips::{
        BlockId,
        BlockNumberOrTag,
    },
    network::TransactionBuilder,
    node_bindings::Anvil,
    primitives::{
        address,
        b256,
        Address,
        Bytes,
        B256,
        U256,
        U64,
    },
    providers::{
        ext::AnvilApi,
        Provider,
        ProviderBuilder,
    },
    rpc::{
        client::ClientBuilder,
        json_rpc::{
            ErrorPayload,
            RequestPacket,
            Response,
            ResponsePacket,
            ResponsePayload,
            SerializedRequest,
        },
        types::TransactionRequest,
    },
    signers::local::PrivateKeySigner,
    transports::{
        http::reqwest::Url,
        TransportError,
        TransportErrorKind,
        TransportFut,
    },
};
use libid_contracts::{
    landed::{
        BlockMissing,
        Landed,
    },
    send_once,
};
use serde_json::value::RawValue;
use tower::{
    Layer,
    Service,
};

/// mainnet.optimism.io's receipt of the LibidFactory deploy 0x5f0972fe…6276.
const RECEIPT: &str = include_str!("fixtures/receipt.json");
/// The block that receipt names.
const LANDED: u64 = 160_267_706;
const TX: B256 =
    b256!("5f0972fe77f64582969ebbef648e9644f8e072c4b93859494b14403e6d646276");
const SOMEONE: Address = address!("00000000000000000000000000000000000000aa");
/// The gas an estimate costs before the receipt's block, and in it.
const STALE_GAS: u64 = 21_000;
const LANDED_GAS: u64 = 50_000;

/// Each request a transport was sent: its method and the block it names.
#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<Request>>>);

/// One request as a transport saw it: its method and, for a state read, the
/// block it names.
struct Request {
    method: String,
    block: Option<BlockId>,
}

impl Sent {
    fn record(&self, request: &SerializedRequest) {
        let at = match request.method() {
            "eth_getStorageAt" => Some(2),
            "eth_call"
            | "eth_estimateGas"
            | "eth_getCode"
            | "eth_getTransactionCount"
            | "eth_getBalance" => Some(1),
            _ => None,
        };
        let params: Vec<Box<RawValue>> = request
            .params()
            .map(|raw| serde_json::from_str(raw.get()).expect("params"))
            .unwrap_or_default();
        let block = at
            .and_then(|at| params.get(at))
            .map(|raw| serde_json::from_str(raw.get()).expect("block"));
        self.0.lock().expect("sent").push(Request {
            method: request.method().to_string(),
            block,
        });
    }

    /// The blocks the requests of `method` named, in order.
    fn blocks(&self, method: &str) -> Vec<Option<BlockId>> {
        let sent = self.0.lock().expect("sent");
        sent.iter()
            .filter(|r| r.method == method)
            .map(|r| r.block)
            .collect()
    }
}

/// A backend behind a load balancer, one block short of the receipt's at
/// first: it serves the landed block after `behind` estimates, never with
/// `None`. At `latest` it answers its own head's state, with no error.
#[derive(Clone)]
struct Lagging {
    sent: Sent,
    behind: Option<usize>,
}

impl Lagging {
    fn head(&self) -> u64 {
        let asked = self.sent.blocks("eth_estimateGas").len();
        match self.behind {
            Some(polls) if asked > polls => LANDED,
            _ => LANDED - 1,
        }
    }

    fn answer(&self, request: &SerializedRequest) -> ResponsePayload {
        let head = self.head();
        let at = |raw: Option<BlockId>| match raw {
            Some(BlockId::Number(BlockNumberOrTag::Number(n))) => n,
            _ => head,
        };
        match request.method() {
            "eth_getTransactionReceipt" => ResponsePayload::Success(
                RawValue::from_string(RECEIPT.to_string()).expect("receipt"),
            ),
            "eth_estimateGas" => {
                let block = at(self
                    .sent
                    .blocks("eth_estimateGas")
                    .last()
                    .copied()
                    .flatten());
                if block > head {
                    ResponsePayload::Failure(ErrorPayload {
                        code: -32001,
                        message: Cow::Owned(format!("block not found: {block:#x}")),
                        data: None,
                    })
                } else {
                    let gas = if block >= LANDED {
                        LANDED_GAS
                    } else {
                        STALE_GAS
                    };
                    ResponsePayload::Success(
                        serde_json::value::to_raw_value(&U64::from(gas)).expect("gas"),
                    )
                }
            }
            "eth_chainId" => ResponsePayload::Success(
                serde_json::value::to_raw_value(&U64::from(10)).expect("chain"),
            ),
            other => ResponsePayload::Failure(ErrorPayload {
                code: -32601,
                message: Cow::Owned(format!("{other} is not scripted")),
                data: None,
            }),
        }
    }
}

impl Service<RequestPacket> for Lagging {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        let RequestPacket::Single(request) = packet else {
            return Box::pin(async { Err(TransportErrorKind::custom_str("a batch")) });
        };
        self.sent.record(&request);
        let answer = Response {
            id: request.id().clone(),
            payload: self.answer(&request),
        };
        Box::pin(async move { Ok(ResponsePacket::Single(answer)) })
    }
}

/// A provider over [`Lagging`] through both layers, and what it was sent.
fn lagging(behind: Option<usize>) -> (impl Provider, Sent) {
    let sent = Sent::default();
    let backend = Lagging {
        sent: sent.clone(),
        behind,
    };
    let client = ClientBuilder::default()
        .layer(Landed::default())
        .layer(Landed::retry())
        .transport(backend, false);
    (ProviderBuilder::new().connect_client(client), sent)
}

fn estimate() -> TransactionRequest {
    TransactionRequest::default()
        .with_from(SOMEONE)
        .with_to(SOMEONE)
}

#[tokio::test(start_paused = true)]
async fn an_estimate_after_a_receipt_waits_for_a_backend_with_its_block() {
    let (provider, sent) = lagging(Some(2));
    provider
        .get_transaction_receipt(TX)
        .await
        .expect("receipt")
        .expect("mined");
    let gas = provider.estimate_gas(estimate()).await.expect("estimate");
    assert_eq!(gas, LANDED_GAS, "the receipt's state, not the stale head's");
    assert_eq!(
        sent.blocks("eth_estimateGas"),
        vec![Some(BlockId::number(LANDED)); 3],
        "two block-missing answers, then the block"
    );
}

#[tokio::test(start_paused = true)]
async fn a_block_that_never_arrives_is_an_error_never_a_stale_pass() {
    let (provider, sent) = lagging(None);
    provider
        .get_transaction_receipt(TX)
        .await
        .expect("receipt")
        .expect("mined");
    let refused = provider.estimate_gas(estimate()).await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(
        sent.blocks("eth_estimateGas").len(),
        16,
        "one try and 15 retries"
    );
}

#[tokio::test]
async fn before_any_receipt_nothing_is_pinned() {
    let (provider, sent) = lagging(None);
    assert_eq!(
        provider.estimate_gas(estimate()).await.expect("estimate"),
        STALE_GAS
    );
    assert_ne!(
        sent.blocks("eth_estimateGas"),
        vec![Some(BlockId::number(LANDED))]
    );
}

#[tokio::test]
async fn an_unpinned_state_read_after_a_receipt_is_refused_by_name() {
    let (provider, _) = lagging(None);
    provider
        .get_transaction_receipt(TX)
        .await
        .expect("receipt")
        .expect("mined");
    let refused = provider.get_proof(SOMEONE, vec![]).await;
    let error = refused.expect_err("eth_getProof reads state");
    assert!(error.to_string().contains("eth_getProof"), "{error}");
}

#[test]
fn block_missing_matches_only_a_block_above_the_head() {
    let answer = |code, message: &'static str| {
        TransportError::ErrorResp(ErrorPayload {
            code,
            message: Cow::Borrowed(message),
            data: None,
        })
    };
    assert!(answer(-32001, "block not found: hash 0x9deb44ed").block_missing());
    assert!(answer(
        -32602,
        "BlockOutOfRangeError: block height is 0 but requested was 5"
    )
    .block_missing());
    assert!(answer(-32000, "header not found").block_missing());
    assert!(
        answer(-32000, "block not found: not accepted yet: block 75000000")
            .block_missing()
    );
    assert!(answer(
        -32602,
        "Block requested not found. Request might be querying historical state that is not available."
    )
    .block_missing());
    assert!(answer(-32014, "Block requested not found.").block_missing());
    assert!(answer(-32014, "header not found").block_missing());
    assert!(answer(-32014, "Unknown block number").block_missing());
    assert!(!answer(-32602, "invalid params").block_missing());
    assert!(!answer(-32000, "nonce too low").block_missing());
    assert!(!answer(3, "execution reverted").block_missing());
    assert!(!answer(-32001, "Resource not found").block_missing());
}

/// The anvil client: both layers, a recorder under them, and anvil's first
/// key as the wallet.
fn on_anvil(url: Url, key: PrivateKeySigner) -> (impl Provider, Sent) {
    let sent = Sent::default();
    let client = ClientBuilder::default()
        .layer(Landed::default())
        .layer(Landed::retry())
        .layer(Recording(sent.clone()))
        .http(url);
    (
        ProviderBuilder::new().wallet(key).connect_client(client),
        sent,
    )
}

/// A layer that records each request it passes on.
#[derive(Clone)]
struct Recording(Sent);

impl<S> Layer<S> for Recording {
    type Service = Recorded<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Recorded {
            inner,
            sent: self.0.clone(),
        }
    }
}

#[derive(Clone)]
struct Recorded<S> {
    inner: S,
    sent: Sent,
}

impl<S> Service<RequestPacket> for Recorded<S>
where
    S: Service<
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
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        if let RequestPacket::Single(request) = &packet {
            self.sent.record(request);
        }
        self.inner.call(packet)
    }
}

#[tokio::test]
async fn on_anvil_a_read_after_a_send_goes_out_at_the_receipts_block() {
    let anvil = Anvil::new().spawn();
    let (provider, sent) = on_anvil(anvil.endpoint_url(), anvil.keys()[0].clone().into());
    let paid = TransactionRequest::default()
        .with_to(SOMEONE)
        .with_value(U256::from(7));
    let first = provider
        .send_transaction(paid.clone())
        .await
        .expect("send")
        .get_receipt()
        .await
        .expect("receipt");
    let landed = first.block_number.expect("mined");
    assert_eq!(
        provider.get_balance(SOMEONE).await.expect("balance"),
        U256::from(7)
    );
    assert_eq!(
        sent.blocks("eth_getBalance"),
        vec![Some(BlockId::number(landed))]
    );

    let second = provider
        .send_transaction(paid)
        .await
        .expect("a send after a receipt goes through the pinned fillers")
        .get_receipt()
        .await
        .expect("receipt");
    assert!(second.block_number.expect("mined") > landed);
    assert_eq!(
        sent.blocks("eth_estimateGas").last(),
        Some(&Some(BlockId::number(landed))),
        "the filler's estimate is pinned too"
    );

    provider
        .anvil_set_balance(SOMEONE, U256::from(9))
        .await
        .expect("a dev chain's cheat after a receipt passes");
    let version = provider
        .get_client_version()
        .await
        .expect("web3_clientVersion passes");
    assert!(version.starts_with("anvil"), "{version}");
    provider
        .get_block_by_number(BlockNumberOrTag::Latest)
        .await
        .expect("eth_getBlockByNumber passes")
        .expect("a head block");

    let explicit = BlockId::number(1);
    provider
        .get_code_at(SOMEONE)
        .block_id(explicit)
        .await
        .expect("code");
    assert_eq!(
        sent.blocks("eth_getCode"),
        vec![Some(explicit)],
        "an explicit block passes"
    );
}

/// What an endpoint answers for a send it passed on to the node.
#[derive(Clone, Copy, Debug)]
enum LostAnswer {
    /// HTTP 503.
    Unavailable,
    /// The answer to its own second try.
    NonceTooLow,
}

/// A layer that passes each send on and loses the node's answer to it.
struct Losing(LostAnswer);

impl<S> Layer<S> for Losing {
    type Service = Lost<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Lost {
            inner,
            answer: self.0,
        }
    }
}

#[derive(Clone)]
struct Lost<S> {
    inner: S,
    answer: LostAnswer,
}

impl<S> Service<RequestPacket> for Lost<S>
where
    S: Service<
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
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        let send = match &packet {
            RequestPacket::Single(request)
                if request.method() == "eth_sendRawTransaction" =>
            {
                Some(request.id().clone())
            }
            _ => None,
        };
        let answered = self.inner.call(packet);
        let lost = self.answer;
        Box::pin(async move {
            let answer = answered.await?;
            match (send, lost) {
                (None, _) => Ok(answer),
                (Some(_), LostAnswer::Unavailable) => {
                    Err(TransportErrorKind::http_error(503, String::new()))
                }
                (Some(id), LostAnswer::NonceTooLow) => {
                    Ok(ResponsePacket::Single(Response {
                        id,
                        payload: ResponsePayload::Failure(ErrorPayload {
                            code: -32000,
                            message: Cow::Borrowed("nonce too low"),
                            data: None,
                        }),
                    }))
                }
            }
        })
    }
}

/// A payment the node takes is sent once, whatever the endpoint answers in the
/// node's place: the caller gets an error.
#[tokio::test]
async fn a_payment_whose_answer_is_lost_is_sent_once() {
    for lost in [LostAnswer::Unavailable, LostAnswer::NonceTooLow] {
        let anvil = Anvil::new().spawn();
        let key = PrivateKeySigner::from(anvil.keys()[0].clone());
        let payer = key.address();
        let sent = Sent::default();
        let client = ClientBuilder::default()
            .layer(Landed::default())
            .layer(Landed::retry())
            .layer(Losing(lost))
            .layer(Recording(sent.clone()))
            .http(anvil.endpoint_url());
        let provider = ProviderBuilder::new().wallet(key).connect_client(client);
        let paid = send_once!(
            RawCallBuilder::new_raw(&provider, Bytes::new())
                .to(SOMEONE)
                .value(U256::from(7)),
            "payment",
            &provider,
            payer
        );
        assert_eq!(sent.blocks("eth_sendRawTransaction").len(), 1, "{lost:?}");
        // The node mines a send only after it has answered it.
        let node = ProviderBuilder::new().connect_http(anvil.endpoint_url());
        node.anvil_mine(Some(1), None).await.expect("mine");
        assert_eq!(
            node.get_balance(SOMEONE).await.expect("balance"),
            U256::from(7),
            "{lost:?}"
        );
        assert_eq!(
            node.get_transaction_count(payer).await.expect("nonce"),
            1,
            "{lost:?}"
        );
        let err = paid.expect_err("the answer was lost").to_string();
        assert!(err.contains("payment send failed"), "{err}");
    }
}

#[tokio::test]
async fn an_older_receipt_never_lowers_the_landed_block() {
    let anvil = Anvil::new().spawn();
    let (provider, sent) = on_anvil(anvil.endpoint_url(), anvil.keys()[0].clone().into());
    let paid = TransactionRequest::default()
        .with_to(SOMEONE)
        .with_value(U256::from(7));
    let first = provider
        .send_transaction(paid.clone())
        .await
        .expect("send")
        .get_receipt()
        .await
        .expect("receipt");
    let newest = provider
        .send_transaction(paid)
        .await
        .expect("send")
        .get_receipt()
        .await
        .expect("receipt")
        .block_number
        .expect("mined");
    assert!(newest > first.block_number.expect("mined"));
    provider
        .get_transaction_receipt(first.transaction_hash)
        .await
        .expect("receipt")
        .expect("mined");
    provider.get_balance(SOMEONE).await.expect("balance");
    assert_eq!(
        sent.blocks("eth_getBalance").last(),
        Some(&Some(BlockId::number(newest))),
        "the newest receipt's block, not the older one fetched last"
    );
}
