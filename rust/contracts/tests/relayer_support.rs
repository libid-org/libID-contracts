//! What a relayer needs from the crate: the batch codec, the AUTHORIZED data
//! decoder, the gas constants its quote adds, and the target check.
#![cfg(feature = "testing")]

use alloy::{
    primitives::{
        aliases::U48,
        *,
    },
    providers::{
        ext::AnvilApi,
        Provider,
        ProviderBuilder,
    },
};
use libid_contracts::{
    bindings::wallet::*,
    gas::*,
    testing::deploy_wallet_stack,
    wallet_target::*,
    Artifacts,
};

const FEE: U256 = U256::from_limbs([10_000_000_000_000_000, 0, 0, 0]);

/// The README's onboarding batch, its calldata opaque: link, bind, claim, refund.
fn readme_batch() -> Vec<Execution> {
    let call = |target: u8, value, data: Vec<u8>| Execution {
        target: Address::repeat_byte(target),
        value,
        callData: data.into(),
    };
    let mut link = vec![0xa1, 0xb2, 0xc3, 0xd4];
    link.extend([1; 36]);
    vec![
        call(0x11, FEE, link),
        call(0x22, U256::ZERO, vec![0xde, 0xad, 0xbe, 0xef]),
        call(0x33, U256::ZERO, vec![0x55; 64]),
        call(0x44, FEE, vec![]),
    ]
}

#[test]
fn the_readme_batch_round_trips_and_a_noncanonical_batch_is_refused() {
    let encoded = encode_executions(&readme_batch());
    // cast keccak $(cast abi-encode "f((address,uint256,bytes)[])" <the batch>)
    let cast =
        b256!("0x745146e5c47ae9d9704d0c7e4f80457534d10b87b443a2a7f3389460201f600e");
    assert_eq!(keccak256(&encoded), cast);
    let decoded = decode_executions(&encoded).expect("canonical");
    assert_eq!(decoded, readme_batch());

    // The wallet refuses all: the first three decode leniently (cast) to the
    // same calls, the cut one not at all.
    let canonical = encoded.to_vec();
    let mut trailing = canonical.clone();
    trailing.extend([0; 32]);
    let mut moved = canonical.clone();
    moved[31] = 0x40;
    moved.splice(32..32, [0; 32]);
    let mut dirty = canonical.clone();
    dirty[192] = 1; // the high byte of the first call's target word
    let cut = canonical[..canonical.len() - 1].to_vec();
    for bad in [trailing, moved, dirty, cut] {
        assert!(decode_executions(&bad).is_err());
    }
}

/// The decoder inverts `authorized_data`, `nonce`, which the data does not
/// carry, as zero. It refuses data with a pad word after the head, a dirty
/// `uint48` or a cut tail.
#[test]
fn authorized_data_round_trips_and_noncanonical_data_is_refused() {
    let message = ExecuteMessage {
        execution_calldata: encode_executions(&readme_batch()),
        value: FEE,
        at: U48::from(1_800_000_000u64),
        nonce: U256::ZERO,
        deadline: U48::from(1_800_000_600u64),
        call_gas: [200_000u64, 60_000, 30_000, 9_000].map(U256::from).to_vec(),
    };
    let authorization = ExecuteAuthorization {
        signatures: vec![SessionSignature {
            key: Bytes::from([0x0a; 20]),
            signature: Bytes::from([0x5a; 65]),
        }],
        calls: vec![CallProof::default(); 4],
        domain_proof: vec![B256::repeat_byte(7)],
        paymaster_proof: vec![],
    };
    let data = message.authorized_data(authorization.clone()).to_vec();
    let decoded = ExecuteMessage::from_authorized_data(&data).expect("decodes");
    assert_eq!(decoded, (message, authorization));

    let mut moved = data.clone();
    moved.splice(160..160, [0; 32]);
    for at in [0..32, 96..128, 128..160] {
        let offset = U256::from_be_slice(&moved[at.clone()]) + U256::from(32);
        moved[at].copy_from_slice(&offset.to_be_bytes::<32>());
    }
    let mut dirty = data.clone();
    dirty[64] = 0xff; // the deadline word's high byte
    for bad in [moved, dirty, data[..data.len() - 1].to_vec(), vec![]] {
        assert!(ExecuteMessage::from_authorized_data(&bad).is_err());
    }
}

/// The contracts vouch for a factory wallet whose slot holds a published
/// release, not for an unpublished release planted in the slot, an EIP-7702
/// account, or a contract whose slot holds a published release but that is
/// no wallet, whether its `genesisIdentity` reverts or halts.
#[tokio::test]
async fn the_contracts_vouch_for_their_wallets_only() {
    let provider = ProviderBuilder::new().connect_anvil_with_wallet();
    let owner = provider.get_accounts().await.unwrap()[0];
    let artifacts = Artifacts::embedded();
    let stack = deploy_wallet_stack(&provider, &artifacts, owner)
        .await
        .unwrap();
    let entry_point = address!("0x433709009B8330FDa32311DF1C2AFA402eD8D009");
    assert_eq!(stack.entry_point, entry_point);
    assert!(!provider.get_code_at(entry_point).await.unwrap().is_empty());
    assert_eq!(stack.release.version, 1);
    let vouch = |a| check_target(&provider, stack.factory, a);

    let factory = WalletFactory::new(stack.factory, &provider);
    let (id_node, salt) = (B256::repeat_byte(0xa1), U256::ZERO);
    let wallet = factory.walletAddress(stack.platform, id_node, salt);
    let wallet = wallet.call().await.unwrap();
    let create = factory.createWallet(stack.platform, id_node, salt);
    create.send().await.unwrap().get_receipt().await.unwrap();
    let release = read_release(&provider, wallet).await.unwrap();
    assert_eq!(release, stack.release);
    let vouched = Some(Target::FactoryWallet(stack.release));
    assert_eq!(vouch(wallet).await.unwrap(), vouched);

    let plant = |at: Address, word: U256| {
        provider.anvil_set_storage_at(at, RELEASE_SLOT.into(), B256::from(word))
    };
    let slot = |implementation: Address, version: u64| {
        U256::from_be_slice(implementation.as_slice()) | U256::from(version) << 160
    };
    let published = stack.release.implementation;
    // `uint64(word >> 160)` drops the bits above the version.
    plant(wallet, slot(published, 1) | U256::from(1) << 230)
        .await
        .unwrap();
    assert_eq!(vouch(wallet).await.unwrap(), vouched);
    for (implementation, version) in [(Address::repeat_byte(0xba), 1), (published, 2)] {
        plant(wallet, slot(implementation, version)).await.unwrap();
        let read = read_release(&provider, wallet).await.unwrap();
        assert_eq!(
            (read.implementation, read.version),
            (implementation, version)
        );
        assert_eq!(vouch(wallet).await.unwrap(), None, "{read:?}");
    }

    // An EIP-7702 account where a wallet would be, running the wallet's code
    // on the wallet's storage.
    let salt = U256::from(1);
    let account = factory.walletAddress(stack.platform, id_node, salt);
    let account = account.call().await.unwrap();
    let create = factory.createWallet(stack.platform, id_node, salt);
    create.send().await.unwrap().get_receipt().await.unwrap();
    let delegated = [&[0xef, 0x01, 0x00][..], published.as_slice()].concat();
    provider
        .anvil_set_code(account, delegated.into())
        .await
        .unwrap();
    assert_eq!(vouch(account).await.unwrap(), None, "an EIP-7702 account");

    // INVALID: any call halts.
    let halts = Address::repeat_byte(0x78);
    provider
        .anvil_set_code(halts, vec![0xfe].into())
        .await
        .unwrap();
    for target in [stack.escrow, halts] {
        assert_eq!(vouch(target).await.unwrap(), None, "empty slot {target}");
        plant(target, slot(published, 1)).await.unwrap();
        assert_eq!(vouch(target).await.unwrap(), None, "published {target}");
    }
}

/// A call to the factory says "not a wallet" on a revert or no data, the
/// target's `genesisIdentity` also on a halt; any other error, a rate limit
/// or no answer is an error, never `None`.
#[tokio::test]
async fn a_check_call_is_none_only_when_the_node_answered_it() {
    use alloy::{
        rpc::json_rpc::ErrorPayload,
        transports::mock::Asserter,
    };
    let error = |code: i64, message: &'static str| {
        Some(Err(ErrorPayload {
            code,
            message: message.into(),
            data: None,
        }))
    };
    let implementation = Address::repeat_byte(0x55);
    let word = U256::from_be_slice(implementation.as_slice()) | U256::from(1) << 160;
    for genesis in [false, true] {
        for (call, none) in [
            (error(3, "execution reverted"), true),
            (error(-32003, "EVM error InvalidFEOpcode"), genesis),
            (error(-32000, "missing trie node"), false),
            (error(-32603, "internal error"), false),
            (error(429, "too many requests"), false),
            (Some(Ok(())), true),
            (None, false),
        ] {
            let asserter = Asserter::new();
            asserter.push_success(&Bytes::from([0x60, 0x80]));
            asserter.push_success(&B256::from(word));
            if genesis {
                asserter.push_success(&Bytes::from(implementation.into_word().to_vec()));
            }
            match call.clone() {
                Some(Ok(())) => asserter.push_success(&Bytes::new()),
                Some(Err(error)) => asserter.push_failure(error),
                None => {}
            }
            let provider = ProviderBuilder::new().connect_mocked_client(asserter);
            let checked =
                check_target(&provider, Address::ZERO, Address::repeat_byte(0x66)).await;
            assert_eq!(
                checked.ok(),
                none.then_some(None),
                "{call:?}, genesis {genesis}"
            );
        }
    }
}

alloy::sol! {
    #[sol(rpc)]
    interface IEntryPoint {
        function getNonce(address sender, uint192 key) external view returns (uint256);
    }
}

/// A session key and how it signs a hash.
type Signer = (Bytes, Box<dyn Fn(&B256) -> Bytes>);

/// An ECDSA session key.
fn ecdsa() -> Signer {
    use alloy::signers::{
        local::PrivateKeySigner,
        SignerSync,
    };
    let signer = PrivateKeySigner::random();
    let key = signer.address().to_vec().into();
    let sign = move |hash: &B256| signer.sign_hash_sync(hash).unwrap().as_bytes().into();
    (key, Box::new(sign))
}

/// A passkey behind the ERC-7913 `verifier`: its assertion has the hash as its
/// challenge, with the user present and verified.
fn passkey(verifier: Address) -> Signer {
    use alloy::sol_types::SolValue;
    use base64::prelude::*;
    use p256::ecdsa::{
        signature::Signer as _,
        Signature,
        SigningKey,
    };
    use sha2::{
        Digest,
        Sha256,
    };
    let signer = SigningKey::from_slice(&[7; 32]).unwrap();
    let point = signer.verifying_key().to_encoded_point(false);
    let key = [verifier.as_slice(), &point.as_bytes()[1..]]
        .concat()
        .into();
    let sign = move |hash: &B256| {
        let mut authenticator = [0; 37];
        authenticator[32] = 0x05;
        let challenge = BASE64_URL_SAFE_NO_PAD.encode(hash);
        let client = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}"}}"#);
        let signed = [&authenticator[..], &Sha256::digest(&client)].concat();
        let signature: Signature = signer.sign(&signed);
        let signature = signature.normalize_s().unwrap_or(signature);
        let (r, s) = signature.split_bytes();
        let (r, s) = (B256::from_slice(&r), B256::from_slice(&s));
        let (challenge_at, type_at) = (U256::from(23), U256::from(1));
        let authenticator = Bytes::from(authenticator);
        (r, s, challenge_at, type_at, authenticator, client)
            .abi_encode_params()
            .into()
    };
    (key, Box::new(sign))
}

/// A batch two admin ECDSA keys sign costs its run with dummy signatures,
/// plus the second signer's `verify` and `verify_tail`, to within a few gas,
/// calldata aside.
#[tokio::test]
async fn a_signed_batch_costs_its_dummy_run_and_what_gas_adds() {
    let (dummy, real) = dummy_and_signed(false).await;
    let gas = WalletGas::vendored();
    let quoted = dummy + gas.verify(KeyKind::Ecdsa) + gas.verify_tail();
    // Within a few gas of the forge runs': one gas less here.
    assert!(
        real <= quoted && quoted - real < 16,
        "{real} against {quoted}"
    );
}

/// A dummy passkey assertion over another challenge fails before its P-256
/// check, so a batch a passkey signs first adds its `verify` too: with only the
/// further signer's, the quote is short.
#[tokio::test]
async fn a_passkey_first_batch_adds_its_first_signer_s_verify() {
    let (dummy, real) = dummy_and_signed(true).await;
    let gas = WalletGas::vendored();
    let further = dummy + gas.verify(KeyKind::Ecdsa) + gas.verify_tail();
    let quoted = further + gas.verify(KeyKind::WebAuthn);
    assert!(
        further < real && real <= quoted,
        "{real} against {further} and {quoted}"
    );
}

/// The gas of a batch two admin keys sign, an ECDSA one second and first
/// unless `passkey_first`, less the transaction's base and calldata cost: with
/// their signatures over another hash, which the wallet refuses, then over its
/// own.
async fn dummy_and_signed(passkey_first: bool) -> (u64, u64) {
    use alloy::{
        providers::PendingTransactionBuilder,
        rpc::types::TransactionRequest,
    };
    use libid_contracts::deploy::deploy_contract;
    let provider = ProviderBuilder::new().connect_anvil_with_wallet();
    let owner = provider.get_accounts().await.unwrap()[0];
    let artifacts = Artifacts::embedded();
    let stack = deploy_wallet_stack(&provider, &artifacts, owner)
        .await
        .unwrap();
    let factory = WalletFactory::new(stack.factory, &provider);
    let (id_node, salt) = (B256::repeat_byte(0xa1), U256::ZERO);
    let wallet = factory.walletAddress(stack.platform, id_node, salt);
    let wallet = wallet.call().await.unwrap();
    let create = factory.createWallet(stack.platform, id_node, salt);
    create.send().await.unwrap().get_receipt().await.unwrap();

    let account = IWebWallet::new(wallet, &provider);
    let first = if passkey_first {
        let name = "ERC7913WebAuthnVerifier";
        let code = artifacts.bytecode(name).unwrap();
        passkey(deploy_contract(&provider, code, name).await.unwrap())
    } else {
        ecdsa()
    };
    let signers = [first, ecdsa()];
    let identity = keccak256([stack.platform, id_node].concat());
    let admin = Policy {
        admin: true,
        ..Default::default()
    };
    provider.anvil_impersonate_account(wallet).await.unwrap();
    provider.anvil_set_balance(wallet, FEE).await.unwrap();
    // The impersonated wallet has no key: the node signs its calls.
    for (key, _) in &signers {
        let add = account.addSession(identity, key.clone(), admin.clone());
        let tx = TransactionRequest::default()
            .from(wallet)
            .to(wallet)
            .input(add.calldata().clone().into());
        let hash: B256 = provider
            .raw_request("eth_sendTransaction".into(), (tx,))
            .await
            .unwrap();
        let pending = PendingTransactionBuilder::new(provider.root().clone(), hash);
        assert!(pending.get_receipt().await.unwrap().status());
    }
    provider.anvil_increase_time(1).await.unwrap();
    provider.anvil_mine(Some(1), None).await.unwrap();

    let entry_point = IEntryPoint::new(stack.entry_point, &provider);
    let nonce = entry_point.getNonce(wallet, DIRECT_NONCE_KEY);
    let message = ExecuteMessage {
        execution_calldata: encode_executions(&[Execution {
            target: Address::repeat_byte(0x44),
            value: U256::ZERO,
            callData: Bytes::new(),
        }]),
        value: U256::ZERO,
        at: U48::ZERO,
        nonce: nonce.call().await.unwrap(),
        deadline: U48::from(4_000_000_000u64),
        call_gas: vec![U256::from(100_000)],
    };
    let version = account.release().call().await.unwrap().version;
    let domain_salt = account.eip712Domain().call().await.unwrap().salt;
    let chain_id = provider.get_chain_id().await.unwrap();
    let digest = message.digest(chain_id, wallet, version, domain_salt);
    // Gas used less the transaction's base and calldata cost.
    let run = |hash: B256| {
        let signatures = signers
            .iter()
            .map(|(key, sign)| SessionSignature {
                key: key.clone(),
                signature: sign(&hash),
            })
            .collect();
        let data = message.authorized_data(ExecuteAuthorization {
            signatures,
            ..Default::default()
        });
        let execute = account.execute(AUTHORIZED_MODE, data).gas(1_000_000);
        async move {
            let calldata: u64 = execute
                .calldata()
                .iter()
                .map(|&b| if b == 0 { 4 } else { 16 })
                .sum();
            let receipt = execute.send().await.unwrap().get_receipt().await.unwrap();
            (receipt.status(), receipt.gas_used - 21_000 - calldata)
        }
    };
    let (unsigned, dummy) = run(B256::ZERO).await;
    let (signed, real) = run(digest).await;
    assert!(!unsigned && signed);
    (dummy, real)
}
