# WebWallet

An account whose sessions belong to linked platform identities. A factory
wallet sits at an address fixed by one identity and a salt. An existing key
can run the same code through EIP-7702.

`WebWallet` is built on OpenZeppelin v5.7.0 `Account` (EntryPoint v0.9) and
has its own `execute`. Its state lives in the wallet's own storage, in
ERC-7201 namespaces under `libid.*`, keyed by an epoch. The code it runs is a
numbered release that `WalletFactory` publishes. A wallet moves to a newer
release only by its own root operation.

`IWebWallet` is a wallet's whole ABI: `IWalletCore`, the implementation's
externals, `IIdentityAdmin`, the ones it routes to `IdentityAdmin`, and every
event and error. The other `I*.sol` files beside this one describe the
factory, the registry and the forwarder.

## Contracts

| Contract | Role | Upgrade |
|---|---|---|
| `WebWallet` | One release: execution, UserOperations, ERC-1271, `reset`, and the routing of identity entries to `IdentityAdmin` | none; wallets move to a newer release by `bump` |
| `IdentityAdmin` | Identities, sessions, logins, app lists and root operations. `WebWallet` runs it through DELEGATECALL | none; part of a release |
| `SessionRules` | What an operation below quorum may do, and the allowances it charges. `WebWallet` delegatecalls it internally; it is never routed | none; part of a release |
| `WalletProxy` | A factory wallet: routes every call with calldata by the release slot, and takes plain ETH | none |
| `WalletForwarder` | An EIP-7702 key's delegate: routes by the release slot, and sends `reset` to the factory's latest release | none, ownerless |
| `WalletFactory` | Publishes numbered releases; deploys wallets with `Create3` | UUPS, owner |
| `WalletRegistry` | Verifies a `libid.webwallet.*` proof for the calling wallet and spends its digest; names the one wallet of each identity | UUPS, owner |

`IdentityAdmin` and `SessionRules` revert `NotDelegated` when called at their
own address.

### Storage

| Namespace | Holds |
|---|---|
| `libid.webwallet.release` | The release slot: `implementation \| version << 160`, one word |
| `libid.webwallet.state` | `epoch`, then `epochs[epoch]`: the genesis, threshold, root delay, sessions, links by index, counters, root queue and app lists |
| `libid.transient.webwallet.lock` | The lock over `execute`, `reset`, `executeRoot` and the key's root-only calls (transient) |
| `libid.transient.webwallet.entryPointBlocked` | Set by a bump for the rest of the transaction (transient) |
| `libid.transient.webwallet.dataStep` | Set while a bump runs the data steps (transient) |
| `libid.transient.webwallet.loginsFirst` | Set while an `AUTHORIZED_MODE` batch runs its head logins (transient) |

A wallet keeps nothing outside these namespaces. Moving the epoch drops
every session, link and setting at once. `epoch()` reads it. A factory
wallet's epoch is zero.

### Frozen interfaces

Code that outlives a release calls these, so every release keeps them:

- The release slot and its packing. `WalletProxy`, `WalletForwarder` and
  every release read it.
- The `libid.webwallet.state` layout. Fields are only appended;
  `WalletStorage.storage-layout` checks it in CI.
- The three transient slots. A bump in one release sets them and the next
  release reads them.
- `IWalletFactory.latest()`, its selector and its two-word answer. The
  forwarder and `WalletProxy` read it.
- `IWalletFactory.release(uint64)`. A bump reads it.
- `IWalletRegistry.check`, its selector and the `Checked` layout, and
  `IWalletRegistry.forget`, its selector. Every release calls them.
- `genesisIdentity()`, its selector, its three-word answer, and that the
  answer takes at most 200,000 gas, all cold, at the prices of every chain it
  runs on. The registry reads it to tell a factory wallet and gives it no
  more. A wallet that needs more counts as another contract, whatever the gas
  limit of the transaction: `release` takes its identities off it. The answer
  takes about 18,000 gas at Ethereum's prices and up to 63,000 at Monad's,
  which charges 10,100 for a cold account and 8,100 for a cold page of slots.
  Check it again when a chain raises these prices.
- `reset(bytes)`. The forwarder routes that selector.
- `VERSION()` and `runDataSteps(uint64)` on a release. The bump running in
  the old release calls them on the new one. `publish` also reads
  `VERSION()`, `FACTORY()` and `REGISTRY()`.

`WalletAbi.t.sol` pins the slots, the frozen selectors and the
`latest()` and `Checked` layouts.

The registry takes a wallet's word for what it links. So every release also:

- calls `forget` whenever it unlinks an identity;
- lets no batch call the registry;
- never changes a factory wallet's genesis or its epoch, data steps
  included.

## Deployment

Each constructor takes the address of what it calls, so the order is:

1. `WalletRegistry()`, the implementation, then its proxy under the
   `LibidFactory` name `"libid.WalletRegistry"`, initialized with its owner
   and the Proof Verifier.
2. `WalletFactory(registryProxy)`, the implementation, then its proxy under
   the name `"libid.WalletFactory"`, initialized with its owner.
3. `IdentityAdmin` and `SessionRules`.
4. `WebWallet(factoryProxy, registryProxy, 1, identityAdmin, sessionRules)`.
5. `factory.publish(webWallet)`, by the owner.
6. `WalletForwarder(factoryProxy)`.
7. `registry.setFactory(factoryProxy)`, by the owner, once.
8. `identities.setWalletRegistry(registryProxy)`, by the owner of
   `IdentityRegistry`, whose implementation must have it.

The registry comes before the factory implementation: the factory keeps the
registry as the immutable `REGISTRY`. The registry learns the factory last
(`FactoryConfigured`). Until then no factory wallet gets its first session.
It takes only a factory whose `REGISTRY()` is the registry itself
(`WrongFactory`), and keeps it (`FactoryAlreadySet`): the entries and the
wallets' addresses depend on it.
Step 8 turns on the `bind-wallet` entry (`WalletRegistryConfigured`). Without
it that entry is refused and everything else works.

A `bind-wallet` entry names one chain and the registry there. A login for
several chains carries one entry for each.

The registry's owner points it at another Proof Verifier with
`setProofVerifier` (`ProofVerifierConfigured`). One-fee onboarding needs
`IdentityRegistry` and `WalletRegistry` to name the same Proof Verifier: the
bind is free only through the verifier that verified the login.

This repo deploys neither proxy. Giving the registry and the factory the same
owner is a requirement on the deployment, and nothing here checks it.

`publish(implementation)` reverts unless the implementation has code
(`ImplementationWithoutCode`), reports `VERSION() == latest + 1`
(`WrongReleaseVersion`), `FACTORY() == factory` (`WrongReleaseFactory`) and
`REGISTRY() == factory.REGISTRY()` (`WrongReleaseRegistry`). A version is
never published twice. A release does not deploy unless its `IdentityAdmin`
and `SessionRules` have code (`TargetWithoutCode`); `publish` does not check
them further.

A later release is `WebWallet(factory, registry, n, identityAdmin,
sessionRules)` with the next `n`, published the same way.

## Onboarding

### Factory wallets

`factory.walletAddress(platformId, idNode, salt)` gives the address before
the wallet exists. Salt 0 is `identityOf(platformId, idNode)`, salt n
`keccak256(abi.encode(platformId, idNode, n))`.

One transaction, sent by anyone, creates the wallet and runs its first
batch. K is the user's new session key. K signs the batch for the predicted
address before it exists.

```solidity
address w = registry.walletFor(platformId, idNode);
// The wallet submits its own login, so it names itself.
bytes memory loginData = abi.encode(block.chainid, w, w, k, policyHashOf(adminPolicy));
// listPayload proves an Operation List holding loginData in its add-session entry, see below.
uint256 loginFee = registry.quoteFor(platformId, verifierVersion, listPayload);

Execution[] memory calls = new Execution[](4);
// First in the batch: K becomes the genesis identity's admin session and signs this batch.
calls[0] = Execution(w, loginFee,
    abi.encodeCall(IIdentityAdmin.addSessionByLogin, (platformId, verifierVersion, listPayload, adminPolicy)));
// The login verified this proof last, so the bind's quote is zero: it attaches no value.
calls[1] = Execution(address(identities), 0,
    abi.encodeCall(IdentityRegistry.bindPrivately, (platformId, verifierVersion, listPayload, 0, address(0))));
calls[2] = Execution(address(escrow), 0, abi.encodeCall(HandleEscrow.claim, (handleNode, tokens, w)));
// The relayer's repayment.
calls[3] = Execution(relayer, loginFee, "");

bytes memory executionCalldata = abi.encode(calls);
// callGas holds four floors, one per call.
// K signs Execute(AUTHORIZED_MODE, executionCalldata, loginFee, at, 0, deadline, callGas)
// under the domain of the release w will run, with salt keccak256(abi.encode(0, 0)): see the
// signing version and salt below.
bytes memory data = abi.encode(executionCalldata, loginFee, deadline, callGas, abi.encode(authorization));

factory.createAndExecute{value: loginFee}(platformId, idNode, 0, AUTHORIZED_MODE, data);
```

- `createWallet` deploys a `WalletProxy` at the address if it has no code.
  The proxy writes the factory's latest release to its slot and runs
  `initialize`, which records the genesis `(platformId, idNode, salt)` and
  links that identity. It adds no session. Anyone may create a wallet; it
  grants nothing.
- `createAndExecute` then calls the wallet's `execute(mode, data)` with
  `msg.value`. The batch passes the same check as any other batch.
- The signing version is the release the wallet runs. When `w` already has
  code, anyone may have created it under an earlier release: read
  `IWebWallet(w).release()` and sign under its version. Only when `w` has no
  code does `createWallet` write `factory.latest()`, so sign under that
  version. A signature under any other version fails as
  `ExecutionNotSigned`, as it does when a release is published before the
  transaction lands: sign again.
- The signing salt is `keccak256(abi.encode(epoch, rootEpoch))`, so
  `keccak256(abi.encode(0, 0))` while `w` has no code. When `w` has code,
  read the salt from `eip712Domain()`.
- `listPayload` is one sign-in proving an Operation List
  (`libid.operations`) with a `bind-identity` entry for `w` and an
  `add-session` entry for `loginData`. The same payload serves the login and
  the bind. A login that does not know `w` yet carries a `bind-wallet` entry
  instead: see [The handle in the same login](#the-handle-in-the-same-login).
- The first session: `addSessionByLogin` adds it only on a factory wallet,
  only for the genesis identity, only with an admin policy, and only from
  the head of the wallet's own batch. Else `FirstSessionRefused`. It is not
  `byProof`.
- `walletFor` gives salt 0 to an identity that has no wallet. When it gives
  another address, the identity is linked there: that wallet takes the same
  login, with no `createAndExecute`.
- After any login, go on only if `walletFor` is the identity's own factory
  wallet at salt 0, or a wallet the person recognises. A phished link can
  make it a stranger's.
- The login need not name the wallet: see
  [A login that names no wallet](#a-login-that-names-no-wallet).
- Any failure reverts the whole transaction, the deployment included, and
  leaves nonce 0 unused. The same signature can be sent again until its
  deadline.

Later sessions come from the wallet's own `addSession`, or from logins.

### EIP-7702 accounts

An existing key delegates to `WalletForwarder` and calls `reset` on its own
address, in one type-4 transaction that the key sends itself:

```solidity
// Type 4, from the key, to the key's own address.
// authorizationList: the key's authorization for this chain id and WalletForwarder.
Execution[] memory calls = new Execution[](2);
// Link only: the transaction data carries an empty key and policy hash 0.
uint256 linkFee = registry.quoteFor(platformId, verifierVersion, payload);
calls[0] = Execution(account, linkFee,
    abi.encodeCall(IIdentityAdmin.linkIdentity, (platformId, verifierVersion, payload)));
// The first session, signing from the next second.
calls[1] = Execution(account, 0,
    abi.encodeCall(IIdentityAdmin.addSession, (identityOf(platformId, idNode), sessionKey, adminPolicy)));

IWebWallet(account).reset(abi.encode(calls));
```

- `reset(bytes executionCalldata)` runs only when
  `msg.sender == tx.origin == address(this)`: the key's own top-level
  transaction. The forwarder checks this before it reads the factory, and
  the release checks it again. It also refuses inside a batch and inside
  `executeRoot`. Every refusal is `ResetRefused`.
- `reset` moves the epoch to
  `keccak256(abi.encode(oldEpoch, blockhash(block.number - 1), block.timestamp))`,
  which drops all state, writes the factory's latest release to the slot,
  and runs `executionCalldata` as a batch with no signature check.
- The account pays: the key pays the gas, and the account's balance pays
  the link fee. There is no sponsored path. A relayer cannot send `reset`.
- An EIP-7702 account has no genesis. The first session comes from the key's
  `addSession`, and signs from the next second. A login cannot add the first
  session (`FirstSessionRefused`).
- Before `reset` the slot is empty: an empty call returns, and any other
  call reverts `NotSetUp`, UserOperations included.
- A plain ETH transfer with the 2,300-gas stipend arrives before and after
  setup. At the forwarder's own address every call reverts `NotDelegated`.

## Execution

`execute(bytes32 mode, bytes executionCalldata)` takes two kinds of mode.
One lock covers both, so a batch cannot call `execute` again
(`Locked`).

### AUTHORIZED batches

`AUTHORIZED_MODE` is batch call type, default exec type and mode selector
`bytes4(keccak256("libid.webwallet.authorized"))`. Anyone may submit it. The
data is:

```solidity
abi.encode(bytes executionCalldata, uint256 value, uint48 deadline, uint256[] callGas, bytes authorization)
// authorization = abi.encode(IWalletCore.Authorization)
```

The wallet:

1. requires `executionCalldata` to be exactly `abi.encode(Execution[])` of
   the calls it decodes to, else `NoncanonicalBatch`;
2. requires one `callGas` floor per call, else `WrongCallGasCount`, and
   `msg.value == value`, else `WrongBatchValue`;
3. reads and consumes its EntryPoint nonce under key 0
   (`EntryPointMissing` when the EntryPoint has no code on the chain);
4. reads the threshold and its EIP-712 domain separator;
5. requires `deadline` nonzero and not passed (`ExecutionExpired`);
6. runs the calls. Before call `i`, with its data already in memory, it
   requires `gasleft() * 63 / 64` of at least `callGas[i] + CALL_OVERHEAD`,
   else `InsufficientCallGas`. A call to `address(0)` is a call to the wallet;
7. checks the signatures against the sessions as the calls left them
   (`ExecutionNotSigned`), the rules below quorum (`ExecutionNotAllowed`),
   and that the block time is inside the signers' window
   (`ExecutionOutsideWindow`).

Signers sign the EIP-712 hash of

```
Execute(bytes32 mode,bytes executionCalldata,uint256 value,uint48 at,uint256 nonce,uint48 deadline,uint256[] callGas)
```

with `mode = AUTHORIZED_MODE`, `at = authorization.at`, and `nonce` the full
key-0 nonce before the batch. A session signs only after the second it was
added in. A login at the head of the batch is the exception.

The threshold and the domain are read before the calls. A batch that changes
either does not help its own check. A batch that revokes or unlinks its own
signer fails it.

Any failure reverts everything, the nonce included, so a failed batch stays
valid until its deadline. Signing another batch at the same nonce does not
cancel it. Only a batch or UserOperation that uses the nonce, or the
deadline, does.

Below quorum the batch is checked by `SessionRules` with no gas charge and no
paymaster. Its value is charged to `NATIVE_TOKEN`.

### The default mode

Mode selector 0, single or batch call type, default or try exec type. The
caller is checked first. It must be:

- the EntryPoint, whose validation checked the operation. After a bump in
  the same transaction it reverts `EntryPointBlocked`;
- or an EIP-7702 account itself, that is, its key. A factory wallet never
  takes it from itself.

Anyone else gets `AccountUnauthorized`. From an allowed caller, any other
mode reverts `UnsupportedMode`. The batch must be canonical.

### UserOperations

- `userOp.signature` is `abi.encode(IWalletCore.Authorization)`.
- Signers sign the EIP-712 hash of `UserOperation(bytes32 userOpHash)` under
  the wallet's domain.
- `callData` must be `execute` in the default mode. Validation refuses
  every nonzero mode selector, `AUTHORIZED_MODE` included.
- Any nonce key works. AUTHORIZED batches share key 0.
- A malformed signature returns `SIG_VALIDATION_FAILED` rather than
  reverting.
- The signers' window goes back to the EntryPoint in the validation data.

### ERC-1271 and ERC-7739

`isValidSignature(hash, signature)`:

- On an EIP-7702 account, a 65-byte ECDSA signature of `hash` by the key
  itself is valid. Dapps keep accepting the key's signatures. Only while the
  account carries a delegation.
- Otherwise `signature` is an ERC-7739 nested signature under
  `eip712Domain()`: `PersonalSign`, or `TypedDataSign` followed by the app
  separator, contents hash and contents type. Its signature part is
  `abi.encode(Authorization)`, with `at` 0. Only `signatures` and
  `domainProof` are read.
- At quorum any signed hash is valid. Below quorum only a `TypedDataSign`
  whose app separator is proved under the governing session's `domainsRoot`.
- Signers sign inside their window.
- `isValidSignature(0x7739…7739, "")` answers `0x77390001`.
- A malformed signature answers `0xffffffff`.

### The signing domain

Every wallet signature is over one EIP-712 domain:

```
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)
name              "WebWallet"
version           the release's VERSION, in decimal: "1", "2", ...
chainId           block.chainid
verifyingContract the wallet
salt              keccak256(abi.encode(epoch(), rootEpoch()))
```

`eip712Domain()` reports these five fields (`0x1f`); read the salt there,
or from `epoch()` and `rootEpoch()`. A bump changes the version, and a
`reset` or a move of the [root epoch](#root-operations) changes the salt,
so each retires every signature made before it: `Execute`, UserOperations
and ERC-1271 alike. A batch waiting for a co-signer dies when the threshold
changes.

## Sessions

A session key is an ERC-7913 signer: a 20-byte address, recovered with
ECDSA, or `verifier || key`. A shorter key reverts `InvalidKey`. A session
belongs to one linked identity.

```solidity
struct Policy {
    uint48 validAfter;
    uint48 validUntil; // 0: no end
    bool admin;
    uint8 signers;     // signatures an operation below quorum takes; 0 counts as 1
    Rules rules;
}
```

- `addSession(identity, key, policy)` is the wallet's own call, for a linked
  identity. The session signs from the next second.
- `revokeSession(key)` is the wallet's own call. Revoking the last admin
  session is a root operation (`RootOperationRequired`). Revoking an admin
  session added before this second voids every queued root operation.
- An admin session never expires: `admin` with a nonzero `validUntil`
  reverts `AdminSessionExpires`.
- Policy bounds at bit 47 or above revert `PolicyOutOfRange`: EntryPoint v0.9
  reads that bit as a block-number flag.
- `sessionOf(key)` returns a live session, else zeros. A session dies when
  its identity is unlinked or its sessions are removed by login. An expired
  one is still returned: compare `validUntil`, 0 for none, with the time. It
  signs after both `activeAt` and `validAfter`.
- `policyHashOf(policy)` (in `WalletStorage.sol`) is what a proof commits.

### Quorum

`threshold()` is how many distinct platforms of admin sessions an operation
needs to be at quorum. It is 1 by default. Many sessions on one platform
count once.

- At quorum, every signature is over the hash itself, and no rule applies.
- Below quorum, the first signature's session governs. Each signer signs
  `keccak256(abi.encode(hash, at, keccak256(governingKey)))`. Reordering the
  signatures changes which session governs, so it invalidates them.
- Below quorum, the operation takes exactly the governing session's
  `signers` signatures, from as many distinct platforms. Above threshold 1,
  none of them may be a session added by login.
- `setThreshold(t)` is a root operation. It reverts `ThresholdTooHigh` when
  `t` exceeds the platforms holding an admin session.
- Revoking an admin session may not leave admin sessions on fewer platforms
  than the threshold, unless it leaves none. A limited session can always be
  revoked.
- An unlink lowers the threshold to the platforms still linked, not to the
  platforms still holding an admin session.

### Below quorum

Only the governing session's `Rules` apply. The other signers' windows still
narrow the operation's.

- An operation has at least one call.
- A call to the wallet, to `address(0)`, to the registry or to the EntryPoint
  is refused: those are admin operations.
- Every call needs `calls[i]`, a proof of the leaf
  `(target, selector, calls[i].maxValue)` under `scopeRoot`, with
  `value <= maxValue`. `scopeRoot == 0` allows no call.
- Native value is charged to `NATIVE_TOKEN` (`0xEeee…EEeE`). With no entry
  its limit is 0.
- ERC-20 `transfer(to, amount)` and `approve(spender, amount)` charge
  `amount` to the target. `transferFrom`, a spending selector on a target
  with no allowance, and any other selector on a target with one are
  refused. Other selectors on a target with no allowance are charged
  nothing. ERC-721 `approve` and `transferFrom` share ERC-20's selectors.
- A UserOperation with a paymaster needs `paymasterProof` under
  `paymastersRoot` and is charged no gas. `paymastersRoot == 0` allows no
  paymaster. Without one, its maximum gas cost,
  `(verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas`,
  is charged to `NATIVE_TOKEN`.

Leaves are OpenZeppelin double-hashed,
`keccak256(bytes.concat(keccak256(abi.encode(...))))`, under sorted-pair
roots:

| Root | Leaf |
|---|---|
| `scopeRoot` | `(address target, bytes4 selector, uint256 maxValue)` |
| `domainsRoot` | `(bytes32 appSeparator)` |
| `paymastersRoot` | `(address paymaster)` |

Calldata shorter than four bytes has selector `0x00000000`.

### Allowances and `at`

- Allowances are listed by strictly ascending token, each with a `period`
  below 2^47, else `BadAllowance`.
- A UserOperation's allowances are charged in validation, even when its
  execution reverts.
- The period is `at - at % period`, or the session's whole life when
  `period == 0`. A charging operation's window is that period intersected
  with the session's.
- A charge needs `at != 0`. An operation that charges nothing ignores `at`.
- Counters are keyed by `(key, rulesHash, token)`. A key added again with
  the same rules keeps its spend.
- Sign with `at` set to the block time. A charging operation's `validUntil`
  is its period's end. Bundlers may refuse an operation close to its
  `validUntil`; near a period's end, wait for the next period.
- `allowanceOf(key, token)` reads a live session's counter.

## Logins

A login is a proof of a linked identity. The submitter attaches exactly
`registry.quoteFor(platformId, verifierVersion, payload)` (`WrongValue`
otherwise): zero when this transaction verified that payload last, else the
full price. It sends the login to the wallet directly, or as a call in the
wallet's own batch, where the submitter is the wallet itself. The wallet calls `WalletRegistry.check` with
its own caller as the submitter. The registry verifies the proof, requires
that it names this chain, the calling wallet, that submitter and the policy,
spends its digest (`DigestSpent` on reuse), and returns the identity, the
key and the app. The wallet applies the result.

- `addSessionByLogin(platformId, verifierVersion, payload, policy)`
  (`libid.webwallet.add-session`) adds a session of a linked identity with no
  admin signature. It is `byProof`, signs from the next second, and must
  pass the identity's app list (`AppNotListed`). A wallet that never had a
  session takes one only as [Onboarding](#factory-wallets) says
  (`FirstSessionRefused`).
- A login the wallet's own `AUTHORIZED_MODE` batch sends before any other
  call starts a second earlier, so its session can sign that batch, under
  its policy like any session: a new device signs in and transacts in one
  transaction. The first other call ends the head. Head logins are checked against the app lists and links as
  they stood before the batch, and the batch against the threshold read
  before its calls. A login any other caller submits, a verifier during a
  head login included, a keyed removal, and a UserOperation's login sign
  from the next second.
- `removeSessionsByLogin(...)` (`libid.webwallet.remove-sessions`) kills
  every session of the identity and voids every queued root operation. With
  an empty key it unlinks the identity, unless it is the genesis, and lowers
  the threshold to the platforms still linked. It never refuses for the last
  admin. With a key it keeps the link and adds the key as
  `addSessionByLogin` does, app list included, signing from the next second.
- `linkIdentity(platformId, verifierVersion, payload)`
  (`libid.webwallet.link-identity`) is the wallet's own call, so it names
  the wallet as its submitter. It carries no key (`LinkSessionRefused`) and
  policy hash 0 (`BadTransactionData`).

A proof's transaction data is

```solidity
abi.encode(uint256 chainId, address wallet, address submitter, bytes sessionKey, bytes32 policyHash)
```

canonically encoded, with `policyHash = policyHashOf(policy)`. An empty key
carries policy hash 0. A zero submitter is refused (`ZeroSubmitter`), and
any caller other than the one named (`WrongSubmitter`): a login placed in a
signed batch cannot be copied out and submitted alone. Name an address
only its holder can call through: the wallet, an EOA, or a contract that
calls the wallet only on its holder's authority; never a public multicall. The registry takes
the submitter from the wallet's argument, never from ERC-2771 calldata.

Under an Operation List (`libid.operations`) these bytes are the data of a
`libid.webwallet.*` entry. The registry takes the one entry under the called
function's domain whose data starts with this chain's id: none reverts
`NoOwnOperation`, more than one `SeveralOwnOperations`. A proof under any
other domain reverts `ForeignOperationDomain`. One list can carry an entry
for each chain, and each chain's wallet takes its own. The registry spends
one digest per proof, so a second wallet entry for the same chain never
runs.

The registry checks the operation's domain, so a link proof cannot serve as
a login. An account that calls `check` directly spends its own proof. A link
proof then makes it the identity's wallet at the registry (see below), and no
wallet links anything.

Watch `SessionAdded` with `byProof` set, `SessionsRemovedByLogin`,
`AppListSet` and `RootQueued` to alert the owner. Sessions cannot be listed
from storage.

An indexer follows the settings by their events: `ThresholdSet`, also
emitted when an unlink lowers the threshold, `RootDelaySet`, and `Bumped`
for a release change. `EpochReset` marks a `reset`: everything indexed for
the account before it is gone.

### One identity, one wallet

A wallet can link many identities. An identity has one wallet on each chain:
its entry in `WalletRegistry`. `walletFor(platformId, idNode)` reads the
entry, or gives the identity's own factory wallet at salt 0 when there is
none.

With one wallet for each identity, a login alone tells an app which wallet to
open. The wallet asks the registry only when a login, a link or an unlink
runs, never while a UserOperation is validated, so ERC-7562 bundlers accept
its operations. A wrong or phished link does not hold an identity: its
owner's next login takes it out, with `removeSessionsByLogin` at a wallet
that links it, or with `release` at any other contract. A hostile contract
can answer `isLinked` with true: offer `release` also when a removal there
left `walletFor` unchanged.

An entry changes in these ways only:

| Proof or call | No entry | The entry is this wallet | The entry is another wallet |
|---|---|---|---|
| Link | this wallet | no change | refused |
| Login that adds a session | this wallet, if the identity is its genesis; else refused | no change | this wallet, if both have this identity as their genesis; else refused |
| Removal by login | refused | cleared if it unlinks the identity | refused |
| `unlink` | | cleared | |

- A refusal is `IdentityElsewhere(entry)`.
- The entry keeps the time of the last login or link that changed it, or
  removal by login. A link that enters a wallet, and every login and removal,
  must be newer (`StaleProof`). So a link or login made before a removal and
  not used by then does nothing after it, unless the removal was
  [dodged](#accepted-risks). `unlink` carries no login and keeps the time.
- A login at the entry leaves the time, so logins on two devices land in
  either order. An identity's very first login sets it: when two devices send
  one at once and the newer lands first, the older is refused, and that
  device logs in again.
- Link an identity before you ask for its login: the login must be the newer.
- To move an identity to another wallet, unlink it, then link it there with a
  fresh login. A genesis identity moves only between its own factory wallets.
- `WalletEntered(identity, wallet)` reports each change. A wallet emits
  nothing when its genesis identity moves away.
- No batch may call the registry (`RegistryCallRefused`), the try exec type
  and a `reset` batch included.

`isLinked` alone does not name an identity's wallet. The links and the entry
part in these cases:

- A factory wallet links its genesis identity from its creation. The entry
  may name no wallet yet, another salt after a move, or a wallet of someone
  else the identity was linked at. No login of the identity works at the
  first wallet then, except one that moves the entry there.
- An EIP-7702 account's `reset` drops its links and keeps the entries.
- An EIP-7702 account's key calls the registry itself: `check` with a link
  proof makes an entry with no link, and `forget` clears an entry and keeps
  the link.
- A `release` of an identity that an EIP-7702 account still links.

`release(platformId, verifierVersion, payload)` on the registry clears an
entry whose wallet cannot do it: an EIP-7702 account after `reset`, or a
contract that is no WebWallet. It takes a login of its own,
`libid.webwallet.release-identity`, with an empty key, that names the entry
as the wallet and the caller as the submitter. The caller is an EOA or a
relayer, since no wallet's batch calls the registry. A factory wallet's entry
is refused (`ReleaseRefused`): use `removeSessionsByLogin` there, which also
kills the sessions.

`check` refuses a release login (`UnknownOperationDomain`), so the contract
in the entry cannot spend it first. Put the release alone in its proof: the
contract could spend another entry of the same list, and with it the digest.

### A login that names no wallet

An `add-session` proof with a key and zero for both the wallet and the
submitter names the wallet `walletFor` gives. Only that wallet can submit it,
in its own batch. So an app can ask for the login before it knows who signs
in: a newcomer's login opens the wallet at salt 0, and a returning user's
login opens the wallet the identity is linked to. Any other form with a zero
address is refused.

One such login signs its batch alone only with an admin policy, at a wallet
whose threshold is 1. At a higher threshold admin keys on as many platforms
sign together: keys of logins at the head of the batch, or admin keys the
wallet already has (`ExecutionNotSigned` otherwise). With a limited policy
the wallet's other keys sign the batch. The login's own key cannot: a limited
session may not call the wallet, not even with its own login
(`ExecutionNotAllowed` at threshold 1, `ExecutionNotSigned` above it).

The proof still names one chain and one key. Read `walletFor` once the
identity is known. Go on only if it is the identity's own factory wallet at
salt 0, or a wallet the person recognises: a phished link can make it a
stranger's, and what the person sends there is the stranger's. Then let the
key sign the batch for that address.

### The handle in the same login

`IdentityRegistry` also takes an entry under
`keccak256("libid.bind-wallet")`. Its data is
`abi.encode(chainId, walletRegistry)`: "bind my handle to my wallet on this
chain". The bind goes to the wallet `walletRegistry.walletFor` gives there for
the proven identity, and only that wallet can send it.

- Put `addSessionByLogin` first in the batch and the bind after it. The login
  names the wallet and pays the Notary Fee; the bind then pays none.
- The entry binds an id nobody holds, or one the wallet already holds. It
  never moves an id from another address (`IdentityHeld`). To move one, log in
  with a `bind-identity` entry that names the new address.
- One proof binds on each chain it has an entry for, once there. On any other
  chain it is refused (`WrongChain`, or `NoOwnOperation` for a list).
- A login that moves a person to a new wallet carries `bind-identity`, never
  `bind-wallet` for the same chain. Until it lands, `walletFor` is still the
  old wallet, which could copy the proof and take the handle and its escrow.
- The same goes for a link: `bind-identity`, never `bind-wallet`. When the
  entry is another wallet, the link is refused, and that wallet could take the
  handle and its escrow. When there is no entry, so could anyone with an unused
  login of the identity: it opens the wallet at salt 0.
- A removal carries no bind for the wallet it names, under either domain. Until
  it lands, the sessions it ends could bind the handle and claim its escrow.
  Bind with a second login, once the removal has landed.
- The proof must name the registry `IdentityRegistry` is set to
  (`WrongWalletRegistry`). Before `setWalletRegistry` no such proof binds.
- A list carries one bind entry for a chain, under either domain, not both
  (`SeveralOwnOperations`). A `bind-identity` entry names no chain, so it
  counts on every one: beside a `bind-wallet` entry for another chain it binds
  here, and there the list is refused.

An app checks `walletFor` after the login as
[above](#a-login-that-names-no-wallet), on every chain the proof has an entry
for, before the payload leaves it for the first time: at a stranger's wallet
this entry also gives away the handle and its escrow. It then reads
`idBinding(idNode)` and `walletRegistry()`. When the id is held elsewhere, or
the chain has no wallet registry set, it leaves the bind and the escrow claim
out of the batch. Otherwise the whole batch reverts. None is set when
`walletRegistry()` is zero, or reverts: an `IdentityRegistry` that was not
upgraded has no such function.

### App lists

`setAppList(identity, apps)` is the wallet's own call. Each entry is
`keccak256(clientIdentifier)`. The list is per identity.

- An empty list, the default, admits any app.
- A list governs adds only: `addSessionByLogin`, and a removal with a key.
  A removal without a key is accepted from any app.
- A removal by login leaves the list.
- `appList(identity)` reads it.

Client identifiers are public. A list stops apps on other domains, not
someone holding the user's live browser login.

## Root operations

`queueRoot(data)` is the wallet's own call. It takes a closed set:

- `bump(uint64 version)`;
- `setThreshold(uint8)`;
- `setRootDelay(uint32)`;
- `unlink(bytes32 identity)`;
- `revokeSession(bytes key)`, needed for the last admin session.

Anything else reverts `RootOperationNotAllowed`. The id is
`keccak256(data)`. The operation is ready at
`now + max(rootDelay, 1)`, so it never matures in the second it was queued.
The root delay is 0 by default and at most 365 days. `setRootDelay` is
itself a root operation, so a change waits out the current delay. Raising
the delay does not delay operations already queued.

`executeRoot(id)` is open to anyone once the operation matured. It refuses
while the lock is held, so it never runs inside a batch. An operation is
void, `RootOperationVoid`, when the release moved or the root epoch moved
since it was queued. The root epoch moves when an admin session added before
this second is revoked, an identity is unlinked, its sessions are removed
by login, or the threshold changes. `rootReadyAt(id)` reads 0 for a void or unknown operation.
`cancelRoot(id)` is the wallet's own call.

Outside `executeRoot`, `bump`, `setThreshold`, `setRootDelay` and `unlink`
revert `RootOperationRequired`. The one exception is an EIP-7702 account's
key, in its own top-level transaction outside a batch, which runs them at
once.

### Bump

- `queueRoot(bump(v))` resolves `v == 0` to the factory's latest release,
  requires `v` above the current version (`ReleaseNotAbove`) and published
  (`ReleaseMismatch`), and stores the release's implementation in the queued
  operation. `rootOperation(id)` shows it for the whole delay.
- When it executes, the bump requires that `factory.release(current)` is
  still the current implementation, and that `factory.release(v)` is still
  the stored one, with code and `VERSION() == v`. Else `ReleaseMismatch`.
- It writes the release slot, blocks the EntryPoint's `execute` for the rest
  of the transaction, and calls the new release's `runDataSteps(from)`.
- Data steps run only inside a bump (`DataStepRefused` otherwise). A
  release's `runDataSteps(from)` runs the steps of every release after
  `from` up to its own, once, even across skipped versions. Release 1 has
  none. A data step never moves a factory wallet's epoch: the links would go
  and the registry's entries stay, and no login could free them.
- After a bump the domain's version changes, so signatures made before it
  are refused. Root operations queued before it are void.
- The key's direct `bump(v)` takes an explicit `v`; `bump(0)` reverts.

## A lost wallet

A factory wallet an attacker holds at quorum is lost. The way out is a new
wallet for the same genesis at a new salt. Anyone can create it, and only a
proof of the genesis identity can give it its first session. The client:

1. picks the lowest salt whose wallet never had a session: no code at
   `factory.walletAddress(platformId, idNode, salt)`, or `hadSession()` false;
2. onboards it with a login that names it, which moves the identity's entry;
3. removes each other identity from the lost wallet with
   `removeSessionsByLogin` and an empty key, links it at the new one with a
   second login made after the first, since an older or equal time is refused
   (`StaleProof`), and sets the app lists and the threshold;
4. binds each handle again with a fresh login: a bind gives the handle to the
   newest proof's holder, and `HandleEscrow` pays only the current one. The
   login of step 2 moves the genesis handle too when its list has a
   `bind-identity` entry that names the new wallet.

The old wallet then takes no link, no removal and no login of the genesis
identity, except a newer login that names it: that moves the entry back. Its
sessions stay, so its owner keeps what they still control there. Before step
2, remove the genesis identity's sessions there if they should go: afterwards
no login can.

Find a user's current wallet with `walletFor`, not by scanning salts. Funds
sent to the old address stay there; send by handle. `genesisIdentity()`
returns the salt beside the genesis.

An EIP-7702 account has no genesis and no new-salt counterpart.
`genesisIdentity()` returns zeros, and a removal by login can unlink every
identity. Its key starts over with `reset`. An identity it does not link
again leaves with `release`.

## EIP-7702 accounts

An EIP-7702 account keeps its address, balances, approvals and handles, and
gains identity links, sessions, AUTHORIZED batches and UserOperations. It
follows a bump like a factory wallet.

**The key keeps full control.** It can send any transaction, sign anything,
point the address at other code, or clear the delegation. In its own
top-level transaction it runs the default mode, `reset`, and `bump`,
`setThreshold`, `setRootDelay` and `unlink` with no delay. Quorum, the root
delay and session rules bind every signer except the key. Identity recovery
covers a lost key, not a stolen one. Keep the key offline after onboarding.

**Linking extends trust.** Once linked, the account's existing balance is
under the parties in [Trust](#trust) too. At threshold 1 with an empty app
list, a phished login from any app adds a session at quorum. Set
[app lists](#app-lists).

**`reset` disarms.** Delegating away and back without `reset` resumes every
session. To drop them, call `reset`, with an empty batch if there is nothing
to run. Revoking with the key is not enough: its `revokeSession` of the last
admin session reverts `RootOperationRequired`. A login proof issued before
the `reset` stays usable until it expires, once the identity is linked
again: set the app list in the `reset` batch, or wait before linking again.

**Send the authorization and `reset` together.** Until `reset` writes the
slot, the forwarder routes by whatever the slot holds, and code delegated to
earlier can have written it. Put the authorization and `reset` in one
transaction. A `reset` that reverts leaves the delegation in place: retry
it, or clear the delegation.

**Send `reset` privately.** The new epoch depends on the previous block hash
and the block time. Code that runs in the same block before `reset` can
predict it and plant state there. Private submission covers only the
mempool: whoever orders the block can still run an earlier untrusted
delegate, or an implementation it planted in the release slot, before
`reset`. After an untrusted delegate, moving the assets is what holds.

**Move assets after an untrusted delegate.** Code you delegated to earlier
can have left token approvals behind. `reset` drops the wallet's state, not
approvals the address gave. After delegating to code you do not trust, move
the assets to a fresh address.

**Sign authorizations narrowly.** Sign for this chain id and the key's
correct nonce, never chain id 0. When the key sends the type-4 transaction
itself, the transaction uses its current nonce, so the authorization takes
the next one.

**`FACTORY()` is the forwarder's.** On an EIP-7702 account `FACTORY()`
reads the forwarder's, which a bump checks releases against. An account
moved to another factory's forwarder without `reset` cannot bump
(`ReleaseMismatch`).

**Indexing.** The factory emits nothing for these accounts. Find them by
`IdentityLinked`, the session events and `EpochReset`, or by their
delegation code (`0xef0100 || walletForwarder`).

## Bundlers

- Validation reads only the account's own storage, never the factory, the
  registry, the clock or transient storage (ERC-7562). Below quorum the rule
  checks run in `SessionRules` through DELEGATECALL, so they touch the
  wallet's slots.
- At quorum, validation reads two slots per signer: the first slot of its
  session record (times, generation, flags, signers and the link's index)
  and its link record (generation and platform index). Below quorum it also
  reads the governing session's rules and charges its counters.
- `validateUserOp` measured about 64k at quorum with one ECDSA signer and
  133k for a below-quorum passkey with the P-256 precompile (EIP-7951 /
  RIP-7212). Without it, OpenZeppelin's P256 verifies in Solidity, at about
  477k for a below-quorum passkey. Set `verificationGasLimit` from a simulation
  with the real signature, or add about 35k over a bundler's estimate for one.
- Frame transactions (EIP-8141) wait for a frames release. It would approve
  in validation, charge allowances in execution, and name the key by its
  signature rather than by `tx.origin` at the three gates: `reset`, the
  forwarder's `reset` route and the root-only entries.
- `WalletFactory` cannot serve as `initCode`: ERC-7562 lets the deployment
  CREATE2 deploy only the sender, and `Create3` deploys an intermediate
  contract. Create wallets with a plain transaction. A UserOperation can be
  signed for the predicted address before the wallet exists.

## Trust

A wallet trusts the parties below, with no timelock.

- **The factory's owner** publishes releases and upgrades `WalletFactory`.
  The owner's releases become the code of every wallet created after them,
  funds already sent to its address included, and of every EIP-7702 account
  at its next `reset`. A wallet that exists moves to a new release only by
  its own `bump`, after its root delay.
- **The registry's owner** must be the factory's owner, a requirement on
  the deployment (see [Deployment](#deployment)). That owner can upgrade
  `WalletRegistry`, set its Proof Verifier, and set its factory once. An
  upgraded registry can return any `Checked`, so it can add admin sessions to
  any wallet that has a session, on every linked identity, with no delay, and
  give a factory wallet that never had one its first admin session, with what
  waits at its address.
- **The Proof Verifier's owner** already has that power. `WalletRegistry`
  trusts the `CeremonyProofVerifier` proxy, whose owner can `setVerifier`
  and upgrade it, and so route a platform to a verifier that accepts any
  proof. Each Platform Verifier's owner can upgrade it or change its trust
  roots (`setTrustRoots`, and `setJwtRoots` for OIDC platforms).
- **The owners of `WalletRegistry` and `WalletFactory`** also decide where a
  `bind-wallet` login lands, since `IdentityRegistry` asks `walletFor`. They
  can give a handle whose id nobody holds, and what waits in its escrow, to
  another address. An id that is held never moves this way, but a handle the
  platform has given to an id nobody holds does. `IdentityRegistry`'s owner
  chooses which registry it asks. Give all three the same owner: nothing
  checks it.
- **The notary is the trust root.** A notary signature makes a login proof
  valid on every platform: X and GitHub proofs carry notarized sessions, and
  the Google and Telegram keys come from notarized readings.
  `NotaryService`'s owner chooses the keys (`setNotary`) and can upgrade it.
  The owners of `GoogleJwtRoots` and `TelegramJwtRoots` choose which Notary
  Service their readings come from (`setNotaryService`), and can upgrade
  them.

Each of these can make a login proof valid, and so give a wallet a session
that signs from the next second, or the batch whose head sends the login.

## Accepted risks

- **One phished login.** At threshold 1 with no app list, a session added by
  login may carry an admin policy, so one phished login, from any app, takes
  the wallet. The owner's removal by login does not win it back: the
  attacker can set an app list on the owner's identity and keep a session
  of a second identity of their own. Set the app list in the onboarding
  batch, and raise the threshold.
- **A first session from any genesis proof.** Any app that receives a proof
  of the genesis identity naming its own key, from any OAuth client, can
  give a factory wallet that never had a session its first session.
- **A phished login moves the identity.** A login that names another salt of
  the same genesis moves the entry there. The app list and the threshold of
  the current wallet do not apply. The current wallet keeps its sessions and
  funds. A newer login that names it moves the entry back, and a handle bound
  to it stays bound.
- **A `bind-wallet` login after a phished link.** The entry gives the handle
  to the wallet `walletFor` names. If the identity was linked to a stranger's
  wallet by a phished login, a later login with this entry gives that wallet
  the handle and what waits in its escrow. No contract can tell, since the
  stranger's may be a genuine factory wallet. After the login an app goes on
  only if `walletFor` is the identity's own factory wallet at salt 0, or a
  wallet the person recognises.
- **That check can be raced.** Someone with an unused phished link login can
  enter it after the app's check and before the person's batch. The batch
  reverts, and its payload is public. The stranger's wallet then uses the
  `bind-wallet` entry to take a handle whose id nobody holds, and its escrow.
  Send such a batch privately, not through a public mempool.
- **A phished link to a contract.** A link gives an unlinked identity to any
  contract it names. The owner's next login is refused until they `release`
  the identity, or remove it by login at a factory wallet.
- **A dodged removal.** The contract or wallet in the entry can clear it just
  before the person's `release` or removal lands. That call then reverts and
  raises no time, so an older phished link held back can enter once more. The
  person's next login at their own wallet, while the entry is empty, ends it.
  If the link entered first, they remove it again.
- **Releasing an identity from a live EIP-7702 account.** The registry cannot
  tell such an account from a contract that is no wallet, and a hostile one
  would lie if asked. So a person can release their identity from an account
  that still links it. Its sessions there then work until the account's key
  unlinks it, and the account refuses its logins, a removal included, until
  it is linked there again. Use `removeSessionsByLogin` at the account. Offer
  `release` where `isLinked` is false or fails, or where a removal there left
  `walletFor` unchanged.
- **ERC-1271 below quorum is not charged.** A session's ERC-1271 signature
  for a listed app domain is not charged to its allowances. Do not list
  Permit2 or a token's permit domain for a limited session: the session
  could then sign away the approved balance. The same holds for other
  typed data that moves value, such as Seaport, CoW or 1inch orders.
- **Unparsed spending.** Below quorum, spending through a selector the
  allowances do not parse, such as a router pulling a standing approval, is
  bounded only by the scope.
- **A removal from an unlisted app.** A login removal without a key is
  accepted from any app. It kills the identity's sessions, unlinks a
  non-genesis identity, lowers the threshold and voids the queued root
  operations. The owner links it again and queues them again.
- **An unlink below the threshold.** An unlink or a removal by login lowers
  the threshold only to the platforms still linked, and can leave admin
  sessions on fewer platforms than the threshold. Keep the threshold at
  most the number of platforms minus 1.
- **At k of n**, the wallet stays the user's until k platforms are phished.
- **A matured bump mid-bundle.** Anyone can run a matured bump through
  `executeRoot`, from another sender's UserOperation in the middle of a
  bundle. The wallet's UserOperations already validated in that bundle then
  revert `EntryPointBlocked`, and the wallet pays their gas. Once per bump.
- **Revocation and the bundle.** A revocation does not stop a UserOperation
  validated earlier in the same bundle. Only a bump does.
- **Same-block epoch prediction** on EIP-7702 accounts: send `reset`
  privately, and move the assets after an untrusted delegate.
- **A login proof older than `reset`** stays usable until it expires: set
  the app list in the `reset` batch, or wait before linking again.
- **Several wallet entries in one list** for the same chain: only one runs.
- **A `reset` that reverts** leaves the delegation in place: send the
  authorization and `reset` in one transaction, and retry or clear the
  delegation after a revert.
- **Leftover approvals** from code delegated to earlier: move the assets
  after an untrusted delegate.
- **Re-adding a key with different rules** starts its counters fresh.
  Adding a session is an admin operation.
- **No pause.** The JWT roots cannot drop a leaked key at once, and
  `WalletRegistry` has no pause. During a leak anyone could add sessions to
  every wallet with a linked identity on that platform.
- **A fixed EntryPoint.** `entryPoint()` is v0.9. A later EntryPoint takes a
  new release and a bump per wallet.
- **Nonce key 0.** AUTHORIZED batches of every signer share nonce key 0. A
  limited session can submit its own in-scope batch at the current nonce
  and so void an admin's signed batch, again and again, at almost no cost:
  the AUTHORIZED path charges no gas. No funds or control are at risk. The
  admin can send a UserOperation under another nonce key, or revoke the
  session.
- **Stateful verifiers.** An ERC-7913 verifier used for a session key must
  not read state the wallet can write: an AUTHORIZED batch asks the verifier
  after its calls ran. OpenZeppelin's `ERC7913WebAuthnVerifier` is
  stateless.
- **Token paymasters.** A token paymaster the session lists takes its fee
  outside the allowances.
- **Approvals outlive sessions.** Approvals a session made outlive its
  revocation.
- **A root-epoch move retires every signature.** Pending co-signed
  batches, UserOperations in flight and ERC-1271 signatures such as permits
  all die with it. A removal by login from any one of the wallet's
  identities moves it, so a compromised identity can void pending
  signatures again and again, at a notary fee each time.
- **Root delay 0.** The root delay is 0 by default, so a root operation
  matures one second after `queueRoot`, too soon for any alert. A wallet
  that holds value should raise it with `setRootDelay`.
