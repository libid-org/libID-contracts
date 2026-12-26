#!/usr/bin/env bash
# Writes direct-execute-vector.json from cast alone: the type strings written out, keccak over abi-encode.
# No libID code computes it. Run: ./direct-execute-vector.sh > direct-execute-vector.json
set -euo pipefail

MODE=0x01000000000018f4a5a900000000000000000000000000000000000000000000
EXECUTE_TYPEHASH=$(cast keccak "Execute(bytes32 mode,bytes executionCalldata,uint256 value,uint48 at,uint256 nonce,uint48 deadline,uint256[] callGas)")
USER_OP_TYPEHASH=$(cast keccak "UserOperation(bytes32 userOpHash)")
DOMAIN_TYPEHASH=$(cast keccak "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)")
CHAIN=8453; WALLET=0x0000000000000000000000000000000000001234; VERSION=2; EPOCH=$(cast keccak "epoch"); ROOT_EPOCH=3
NONCE=7; CALLS=0xc0ffee; VALUE=12345; AT=1000; DEADLINE=2000; CALL_GAS_0=200000; CALL_GAS_1=50000
KEY=0x1234; SIG=0x5678; MAX_VALUE=5; SUBMITTER=0x0000000000000000000000000000000000005678
CALL_PROOF=$(cast keccak "call leaf"); DOMAIN_PROOF=$(cast keccak "domain leaf"); PAYMASTER_PROOF=$(cast keccak "paymaster leaf")
USER_OP_HASH=$(cast keccak "op")

# The salt at epoch $1 and root epoch $2, and the domain separator at salt $1.
salt() { cast keccak "$(cast abi-encode "f(bytes32,uint32)" "$1" "$2")"; }
sep() { cast keccak "$(cast abi-encode "f(bytes32,bytes32,bytes32,uint256,address,bytes32)" "$DOMAIN_TYPEHASH" "$(cast keccak WebWallet)" "$(cast keccak "$VERSION")" $CHAIN $WALLET "$1")"; }
SALT=$(salt "$EPOCH" $ROOT_EPOCH)
SEP=$(sep "$SALT")
typed() { cast keccak "$(cast concat-hex 0x1901 "$SEP" "$1")"; }
# EIP-712 hashes an array as keccak256 of its elements' encodings, concatenated.
CALL_GAS_HASH=$(cast keccak "$(cast concat-hex "$(cast to-uint256 $CALL_GAS_0)" "$(cast to-uint256 $CALL_GAS_1)")")
STRUCT=$(cast keccak "$(cast abi-encode "f(bytes32,bytes32,bytes32,uint256,uint48,uint256,uint48,bytes32)" "$EXECUTE_TYPEHASH" $MODE "$(cast keccak $CALLS)" $VALUE $AT $NONCE $DEADLINE "$CALL_GAS_HASH")")
DIGEST=$(typed "$STRUCT")
EPOCH_ZERO_DIGEST=$(cast keccak "$(cast concat-hex 0x1901 "$(sep "$(salt 0x0000000000000000000000000000000000000000000000000000000000000000 0)")" "$STRUCT")")
USER_OP_DIGEST=$(typed "$(cast keccak "$(cast abi-encode "f(bytes32,bytes32)" "$USER_OP_TYPEHASH" "$USER_OP_HASH")")")
AUTH=$(cast abi-encode "f(((bytes,bytes)[],uint48,(uint256,bytes32[])[],bytes32[],bytes32[]))" \
  "([($KEY,$SIG)],$AT,[($MAX_VALUE,[$CALL_PROOF])],[$DOMAIN_PROOF],[$PAYMASTER_PROOF])")
DATA=$(cast abi-encode "f(bytes,uint256,uint48,uint256[],bytes)" $CALLS $VALUE $DEADLINE "[$CALL_GAS_0,$CALL_GAS_1]" "$AUTH")
# A policy, its rules hash and its policy hash.
VALID_AFTER=10; VALID_UNTIL=20; ADMIN=false; SIGNERS=2
SCOPE_ROOT=$(cast keccak s); DOMAINS_ROOT=$(cast keccak d); PAYMASTERS_ROOT=$(cast keccak p)
TOKEN=0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE; AMOUNT=1000000000000000000; PERIOD=86400
RULES_HASH=$(cast keccak "$(cast abi-encode "f(bytes32,bytes32,bytes32,(address,uint128,uint48)[])" \
  "$SCOPE_ROOT" "$DOMAINS_ROOT" "$PAYMASTERS_ROOT" "[($TOKEN,$AMOUNT,$PERIOD)]")")
POLICY_HASH=$(cast keccak "$(cast abi-encode "f(uint48,uint48,bool,uint8,bytes32)" $VALID_AFTER $VALID_UNTIL $ADMIN $SIGNERS "$RULES_HASH")")
# A link or login proof's transaction data: (chainId, wallet, submitter, key, policyHash), policy hash 0 for an empty
# key.
KEYED=$(cast abi-encode "f(uint256,address,address,bytes,bytes32)" $CHAIN $WALLET $SUBMITTER $KEY "$POLICY_HASH")
KEYLESS=$(cast abi-encode "f(uint256,address,address,bytes,bytes32)" $CHAIN $WALLET $SUBMITTER 0x \
  0x0000000000000000000000000000000000000000000000000000000000000000)
# An entry under libid.bind-wallet: (chainId, walletRegistry).
REGISTRY=0x0000000000000000000000000000000000009abc
WALLET_BIND=$(cast abi-encode "f(uint256,address)" $CHAIN $REGISTRY)
NONE=0x0000000000000000000000000000000000000000
UNNAMED=$(cast abi-encode "f(uint256,address,address,bytes,bytes32)" $CHAIN $NONE $NONE $KEY "$POLICY_HASH")
BELOW=$(cast keccak "$(cast abi-encode "f(bytes32,uint48,bytes32)" "$DIGEST" $AT "$(cast keccak $KEY)")")

cat <<JSON
{
  "authorizedMode": "$MODE",
  "executeTypehash": "$EXECUTE_TYPEHASH",
  "userOperationTypehash": "$USER_OP_TYPEHASH",
  "chainId": $CHAIN,
  "wallet": "$WALLET",
  "version": $VERSION,
  "epoch": "$EPOCH",
  "rootEpoch": $ROOT_EPOCH,
  "salt": "$SALT",
  "nonce": $NONCE,
  "executionCalldata": "$CALLS",
  "value": $VALUE,
  "at": $AT,
  "deadline": $DEADLINE,
  "callGas": [$CALL_GAS_0, $CALL_GAS_1],
  "sessionKey": "$KEY",
  "signature": "$SIG",
  "callMaxValue": $MAX_VALUE,
  "callProof": "$CALL_PROOF",
  "domainProof": "$DOMAIN_PROOF",
  "paymasterProof": "$PAYMASTER_PROOF",
  "authorizationHash": "$(cast keccak "$AUTH")",
  "dataHash": "$(cast keccak "$DATA")",
  "digest": "$DIGEST",
  "epochZeroDigest": "$EPOCH_ZERO_DIGEST",
  "belowQuorumHash": "$BELOW",
  "userOpHash": "$USER_OP_HASH",
  "userOpDigest": "$USER_OP_DIGEST",
  "linkIdentityDomain": "$(cast keccak libid.webwallet.link-identity)",
  "addSessionDomain": "$(cast keccak libid.webwallet.add-session)",
  "removeSessionsDomain": "$(cast keccak libid.webwallet.remove-sessions)",
  "releaseIdentityDomain": "$(cast keccak libid.webwallet.release-identity)",
  "walletBindDomain": "$(cast keccak libid.bind-wallet)",
  "walletRegistry": "$REGISTRY",
  "walletBindData": "$WALLET_BIND",
  "submitter": "$SUBMITTER",
  "policy": {
    "validAfter": $VALID_AFTER,
    "validUntil": $VALID_UNTIL,
    "admin": $ADMIN,
    "signers": $SIGNERS,
    "rules": {
      "scopeRoot": "$SCOPE_ROOT",
      "domainsRoot": "$DOMAINS_ROOT",
      "paymastersRoot": "$PAYMASTERS_ROOT",
      "allowances": [{ "token": "$TOKEN", "amount": $AMOUNT, "period": $PERIOD }]
    }
  },
  "rulesHash": "$RULES_HASH",
  "policyHash": "$POLICY_HASH",
  "keyedTransactionData": "$KEYED",
  "keylessTransactionData": "$KEYLESS",
  "unnamedTransactionData": "$UNNAMED"
}
JSON
