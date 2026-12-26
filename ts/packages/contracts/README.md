# @libid/contracts

Typed, viem-ready ABIs for the libid identity stack (NotaryService,
CeremonyProofVerifier, GoogleJwtRoots, IdentityRegistry, HandleEscrow,
ReferralSplitter, ReferralSplitterV2, HandleResolver, LibidFactory, WTIA9, and
the WebWallet's IWebWallet, WalletRegistry, WalletFactory, WalletProxy and
WalletForwarder), the errors a bind or a wallet link or login can revert with,
what a wallet's signers sign, a call builder for every state-changing function,
and the identity helper layer: handle normalization, node derivation and
resolution.

`src/abis/` and `src/calls/` are generated from the forge artifacts
(`solidity/out`) by `scripts/codegen.mjs` and are not committed. Each ABI is
exported `as const satisfies Abi`, so viem infers argument and return types,
and each call builder takes its arguments from that ABI.
`scripts/regen-identity-handles.py` generates the platform table
(`src/platforms/platforms.ts`) and the test vectors (`src/platforms/vectors.ts`,
not published) from the pinned libID-circuits release's `platforms.json` and
`handles.json`, vendored into `solidity/contracts/circuits/`.

```sh
pnpm add @libid/contracts viem
```

`viem` is an optional peer. The root export, `calls` and `identity` import it.
`ceremony` and `platforms` load without it.

## Reading a contract with viem

```ts
import { createPublicClient, http } from 'viem'
import { googleJwtRootsAbi, identityRegistryAbi } from '@libid/contracts/abis'
import { handleNode, idNode, PLATFORM_X_KEY, platformId } from '@libid/contracts/identity'

const client = createPublicClient({ transport: http(RPC_URL) })

// Fully typed: viem infers the argument and return types from the ABI. The
// handle and the id are hashed here, so only their nodes reach the RPC.
const [holder, idAgrees] = await client.readContract({
  address: IDENTITY_REGISTRY,
  abi: identityRegistryAbi,
  functionName: 'resolveHandleNodeAndId',
  args: [
    platformId(PLATFORM_X_KEY),
    handleNode(PLATFORM_X_KEY, 'alice'),
    idNode(PLATFORM_X_KEY, '42'),
  ],
})

// The two generations of Google's key set the list holds.
const [current, previous] = await client.readContract({
  address: GOOGLE_JWT_ROOTS,
  abi: googleJwtRootsAbi,
  functionName: 'currentKeys',
})
```

## Building a call

One builder per state-changing function, namespaced by contract since names
like `initialize` repeat. A builder returns the call as data, to send directly,
batch, or wrap in a smart wallet's `execute`.

```ts
import { calls } from '@libid/contracts/calls'

const call = calls.identityRegistry.publish(IDENTITY_REGISTRY, platformId, 'alice')
// { to: `0x…`, data: `0x…` }

await wallet.sendTransaction(call)
```

Arguments are typed from the ABI, so a wrong type or a missing argument fails
to compile rather than reverting on chain. Payable functions take `value`
before their arguments and set it on the returned call:

```ts
// A JWKS rotation pays the Notary Fee: read it with `quoteRotation` first.
const rotate = calls.googleJwtRoots.rotate(roots, fee, attestedData, proof)
// { to: `0x…`, value: fee, data: `0x…` }
```

## Resolving a handle

```ts
import {
  identitiesOf,
  identityCount,
  idNode,
  platformId,
  primaryHandleOf,
  resolveHandle,
  resolveHandleAndId,
  PLATFORM_X_KEY,
} from '@libid/contracts/identity'

const reader = { client, address: IDENTITY_REGISTRY }
const x = platformId(PLATFORM_X_KEY)

// The holder that last proved a handle, or null. Pass the text as typed: it is
// folded and hashed locally. Text nobody proved, such as `@alice`, answers null.
const holder = await resolveHandle(reader, x, 'Alice')

// Before sending funds: is this id still the account that proved the handle?
const { idAgrees } = await resolveHandleAndId(reader, x, 'alice', idNode(PLATFORM_X_KEY, '42'))

// The one handle a holder displays, on whichever platform, forward-checked on chain.
const primary = await primaryHandleOf(reader, holder!)
// { platformId: x, handle: 'alice' } or null

// Every identity the holder proved, on every platform, a page at a time.
// Order is arbitrary and shifts on removal: read the count and pages at one block.
const total = await identityCount(reader, holder!)
const identities = await identitiesOf(reader, holder!, 0n, 50n)
// [{ platformId: x, idNode: '0x…', handleNode: '0x…', handleCurrent: true }, …]
// Nodes only; the handle text is on chain only when published.
```

## Binding an identity

`bind` takes the platform, this chain's verifier version for it, the payload
the ceremony produced, the handle to disclose, whether that handle becomes
the wallet's primary handle, and the service fee with its receiver. The
registry checks a disclosed handle against the node the proof bound and logs
it in `HandleRevealed`. The value is what `quoteBindFor` returns for the same pair
and payload plus the fee, which goes to the receiver; a bind with no fee passes
`0n` and the zero address. `quoteBindFor` is zero when the Proof Verifier
verified that payload last in the same transaction, such as a standalone
`verify` earlier in the caller's batch, and the full price otherwise;
`quoteBind`, without the payload, is the full price, for showing or funding a
bind before the proof exists. A value fixed before the transaction reverts if
another call verified the same payload earlier in it. The payload's transaction data is either `abi.encode(target)`
under `BIND_DOMAIN` or an Operation List holding one bind entry,
`encodeOperationList([bindOperation(target)])`, under `OPERATIONS_DOMAIN`; the
proof commits to the domain, so each payload has one reading. The target is
the same on every chain, so one payload binds on each. An EOA sends the call directly, a smart wallet wraps it in its
own execute:

```ts
import { calls } from '@libid/contracts/calls'

const github = platformId(PLATFORM_GITHUB_KEY)
const fee = await client.readContract({
  address: IDENTITY_REGISTRY,
  abi: identityRegistryAbi,
  functionName: 'quoteBindFor',
  args: [github, 1, payload],
})
const call = calls.identityRegistry.bind(
  IDENTITY_REGISTRY, fee + serviceFee, github, 1, payload, 'octocat', true, serviceFee, feeReceiver,
)
// call = { to, value, data } — sign and send from the address the payload names.
// The handle is '' to keep the bind unlisted; `true` makes it the wallet's one
// primary handle on any platform, `false` only reveals it.
// calls.identityRegistry.bindPrivately(IDENTITY_REGISTRY, fee + serviceFee, github, 1, payload, serviceFee, feeReceiver)
// is the same with no handle.
// calls.identityRegistry.bindWithFeeCall(IDENTITY_REGISTRY, fee + serviceFee, github, 1, payload, 'octocat', true, serviceFee, feeReceiver, feeData)
// pays a nonzero fee to a contract through its IBindFeeReceiver.onBindFee, which
// learns the binder, the platform, the handle node and the digest, with feeData as given.
// calls.identityRegistry.reveal(IDENTITY_REGISTRY, github, 'octocat') reveals a held handle later.
```

The payload is one `abi.encode`d struct in the shape its Platform Verifier
decodes. `encodeTlsNotaryProof` builds the X and GitHub payload,
`encodeOidcProof` the Google and Telegram one:

```ts
import { encodeTlsNotaryProof } from '@libid/contracts'

const payload = encodeTlsNotaryProof({
  ceremonyVersion: 1,
  operationDomain, authorizationNonce, transactionData,
  tokenSession, identitySession,   // { attestedData, proof } each
  idNode, handleNode,
  proof,
})
```

A ceremony's transaction data is an Operation List under
`OPERATIONS_DOMAIN` (`keccak256("libid.operations")`): each entry carries a
Consumer's domain and the data that domain fixes. One ceremony can carry a
bind and other Consumers' entries together:

```ts
import { bindOperation, encodeOperationList, OPERATIONS_DOMAIN } from '@libid/contracts'

const transactionData = encodeOperationList([
  bindOperation(holder),
  { domain: otherDomain, data: otherData }, // another Consumer's entry
])
// The ceremony runs under OPERATIONS_DOMAIN with this transactionData.
```

The same payload then goes to `bind`, called by `holder`, and to the other
Consumer, once each. Each takes its own entry; `bind` refuses a list with no
bind entry for its chain, or more than one.
`bindWalletOperation(chainId, walletRegistry)` is the bind entry of a login that
does not know the holder yet: on that chain it binds to the wallet
`WalletRegistry.walletFor` gives for the proved identity. A list takes one for
each chain; a `bindOperation` entry counts on every chain. The first call pays the
Notary Fee; the second, in the same batch, pays the Proof Verifier's quote for
the payload, zero right after the first verified it, and gets the claim the
first verified.

A refused bind reverts with the error of whichever contract on its route
refused it: the registry, the Proof Verifier, a Platform Verifier, the Notary
Service, a Honk verifier or, for a bind that pays it, the referral splitter.
`bindErrorsAbi` carries all of them:

```ts
import { decodeErrorResult } from 'viem'
import { bindErrorsAbi } from '@libid/contracts/abis'

const { errorName, args } = decodeErrorResult({ abi: bindErrorsAbi, data: revertData })
// 'HandleNotProved', [disclosed, proved]: the handle bind disclosed is not the proved one.
```

For `telegram/v1`, `AttestationAhead` and `ProofExpired` date the signed
token's `iat`, not an attestation.

The Honk verifiers raise errors such as `SumcheckFailed()` that their own ABI
omits. `honkVerifierErrorsAbi` declares them under bb's names, and
`bindErrorsAbi` includes it.

`walletRegistryErrorsAbi` does the same for a wallet's `linkIdentity`,
`addSessionByLogin` and `removeSessionsByLogin`: WalletRegistry, the same
proof route, then the wallet's own errors (`AppNotListed`,
`FirstSessionRefused`, …). WalletRegistry, the Proof Verifier, the
Platform Verifiers, the Notary Service and the wallet all declare
`FailedCall()`, so that selector alone does not say which one reverted.

## Executing a wallet batch directly

A WebWallet's whole ABI is `webWalletAbi`: its proxy routes every call. Its
signers can sign a batch that anyone then sends as
`execute(AUTHORIZED_MODE, data)`, with no UserOperation. `executeDigest` is
the hash they sign, under the domain of the release the wallet runs and its
salt, and
`authorizedData` builds `data` from the same message. The batch consumes
EntryPoint nonce key `DIRECT_NONCE_KEY` (0):

```ts
import { parseAbi } from 'viem'
import {
  AUTHORIZED_MODE,
  authorizedData,
  calls,
  DIRECT_NONCE_KEY,
  executeDigest,
  webWalletAbi,
} from '@libid/contracts'

const [, version] = await client.readContract({
  address: wallet,
  abi: webWalletAbi,
  functionName: 'release',
})
// The domain's salt: `reset`, revoking an admin, removing or unlinking an
// identity, and a threshold change move it. Read it from `eip712Domain()`,
// or as `walletSalt(epoch(), rootEpoch())`. A wallet without code signs
// with `walletSalt(zeroHash, 0)`.
const [, , , , , salt] = await client.readContract({
  address: wallet,
  abi: webWalletAbi,
  functionName: 'eip712Domain',
})
const nonce = await client.readContract({
  address: ENTRY_POINT, // EntryPoint v0.9
  abi: parseAbi(['function getNonce(address, uint192) view returns (uint256)']),
  functionName: 'getNonce',
  args: [wallet, DIRECT_NONCE_KEY],
})
// executionCalldata is an ERC-7579 batch: abi.encode(Execution[]).
// `value` is the msg.value the batch is sent with; callGas holds each call's
// least gas, one per call.
const message = { executionCalldata, value, at, nonce, deadline, callGas }
// At quorum a session key signs the digest; below quorum, belowQuorumHash of it.
const signature = await session.sign({ hash: executeDigest(message, chainId, wallet, version, salt) })
const data = authorizedData(message, {
  signatures: [{ key: session.address, signature }],
  calls: [],
  domainProof: [],
  paymasterProof: [],
})
const call = calls.webWallet.execute(wallet, value, AUTHORIZED_MODE, data)
```

A UserOperation's signers sign `userOperationDigest(userOpHash, chainId,
wallet, version, salt)`, and its signature is `encodeAuthorization(authorization)`.
An ERC-1271 signature is the same encoding at `at` 0, with no prefix, inside
the ERC-7739 wrapper. Sort a policy's allowances with `sortAllowances` before
`policyHashOf` and building calls.

A link or login proof commits `walletTransactionData(chainId, wallet,
submitter, key, policy)` under one of `LINK_IDENTITY_DOMAIN`,
`ADD_SESSION_DOMAIN` and `REMOVE_SESSIONS_DOMAIN`; an empty key commits policy
hash 0. The submitter is the address that calls the wallet with the proof:
the wallet itself for a link or for a login in its own batch.
`RELEASE_IDENTITY_DOMAIN` is for `WalletRegistry.release` alone: the same data
with an empty key, the identity's entry as the wallet, and the registry's
caller as the submitter. Offer it only where the entry's `isLinked` is false
or fails, or where a removal there left `walletFor` unchanged. A login under
`ADD_SESSION_DOMAIN` may name no wallet: with a key and the zero address for
both, it goes to the wallet `WalletRegistry.walletFor(platformId, idNode)`
gives, which submits it itself. So an app can ask for the login before it
knows who signs in.

## Normalizing a handle locally

`@libid/contracts/platforms` holds the platform table, the checks the
circuits apply to handles and ids, and node derivation, and loads without viem.
`@libid/contracts/identity` re-exports it and adds the registry reads, which
need viem.

Only A–Z fold to a–z. Text no circuit hashes throws
`HandleError`: empty text, a byte outside printable ASCII, a quote, a
backslash, or more bytes than the circuit's buffer.

```ts
import { checkId, normalize, PLATFORM_X_KEY, RULES_X, HandleError } from '@libid/contracts/platforms'

normalize('Alice_1', RULES_X) // 'alice_1'
normalize(' @Alice_1 ', RULES_X) // ' @alice_1 ': nothing is trimmed or stripped
normalize('Ali"ce', RULES_X) // throws HandleError: a quote is refused
checkId(PLATFORM_X_KEY, '2244994945') // passes; checkId(PLATFORM_X_KEY, 'x1') throws IdError
```

On chain only the fold runs; text the circuits refuse has no binding, so it
resolves to nobody.

## Deriving a handle node

A node is `SHA256(tag || value)`, as the platform's circuit outputs it: the
normalized handle under the handle tag, the id as the platform sent it under
the user-id tag. Nodes are unsalted, so anyone can test a guess against one.
Both functions take the platform key, not its id:

```ts
import { checkId, handleNode, idNode, PLATFORM_GOOGLE_KEY } from '@libid/contracts/platforms'

// HandleEscrow.deposit, handleBinding, escrowed, claim, refund
const node = handleNode(PLATFORM_GOOGLE_KEY, 'Alice@Gmail.com')
// idBinding, resolveId, resolveHandleAndId
const id = idNode(PLATFORM_GOOGLE_KEY, '100000000000000000001')
// Throws IdError for an id no circuit would hash; ids are never normalized.
checkId(PLATFORM_GOOGLE_KEY, '100000000000000000001')
```

## Development

```sh
cd solidity && forge build   # codegen reads the artifacts
pnpm -C ts install
pnpm -C ts codegen           # generate src/abis/ + src/calls/ (gitignored; required first)
pnpm -C ts build             # tsc → dist/ (ESM + .d.ts)
pnpm -C ts test              # vitest
pnpm -C ts lint && pnpm -C ts fmt:check
```
