# HandleEscrow

Send value to an X or GitHub handle or a Google account's email address before
its holder has proved it in `IdentityRegistry`. The address that proves the
handle claims it. Until then each sender can take its own contribution back
once its refund date has come. A handle somebody already holds is paid
straight through. Each function's behaviour and reverts are in the NatSpec of
`HandleEscrow.sol`.

```solidity
escrow.deposit{value: amount}(platformId, handleNode, escrow.NATIVE(), amount);
escrow.claim(handleNode, tokens, recipient);   // the handle's holder
escrow.refund(handleNode, token, recipient);   // the sender, from refundableAt, while unclaimed
```

## Source

`depositWithSource` and `depositToHandleWithSource` are `deposit` and
`depositToHandle` with two more arguments: `sourcePlatform`, the platform key
of the post the deposit pays for, and `sourceId`, the post's id. `Deposited`
and `Forwarded` log both as given; `deposit` and `depositToHandle` log
`(bytes32(0), bytes32(0))`, no source. The pair is both zero or both
non-zero: a zero platform with an id reverts
`SourceIdWithoutPlatform(sourceId)`, a platform with a zero id reverts
`SourceWithoutId(sourcePlatform)`. The escrow parses nothing else and stores
nothing.

`ILibIDEscrow` has no source functions, so deposits through `LibID` and the
referral splitter log no source.

A deposit with a source pays its source platform's fee,
`sourceFee(sourcePlatform)`, in the native token on top of its amount, so its
value is `amount + fee` for the native token and `fee` for an ERC-20. A value
that does not cover a set fee, or an ERC-20 deposit's value other than the
fee, reverts `WrongSourceFee(fee, msg.value)`. Past the fee, a value other
than the native amount (0 for an ERC-20) reverts
`ValueMismatch(expected, msg.value - fee)`, as it does with no fee. An
escrowed deposit pays the fee to `sourceFeeRecipient()` and logs it as
`Deposited`'s `fee`. A deposit paid through to a holder returns the fee to
`msg.sender` in the same call, so the sender always sends the same value; a
sender that refuses native value cannot make a fee-bearing deposit to a held
handle. Deposits without a source, `(0, 0)` included, and sources on a
platform without a fee pay nothing.

The owner sets the one recipient with `setSourceFeeRecipient(recipient)`,
which logs `SourceFeeRecipientSet`, and each platform's fee with
`setSourceFee(platform, fee)`, which logs `SourceFeeSet`. Fees start at 0,
and a non-zero fee reverts `BadRecipient(address(0))` until a recipient is
set. Platform 0 names no source, so `setSourceFee(0, fee)` reverts
`FeeWithoutPlatform`. The recipient must accept the native token: while it refuses, every
escrowed deposit that pays a fee reverts `NativeTransferFailed`. Keep a
platform's fee at 0 on a chain until the tip notifier posts for that platform
there.

The fee pays for an attempt to notify, not for a reply. It is not returned
when the tip notifier replies to nothing: for example, when the source is
not a readable X post, the recipient's handle is not in it, an earlier
deposit already got the reply, or the token is not one it lists.

```solidity
bytes32 post = bytes32(uint256(1866000000000000000));
escrow.depositWithSource{value: amount + escrow.sourceFee(PLATFORM_X)}(platformId, handleNode, escrow.NATIVE(), amount, PLATFORM_X, post);
```

`sourceId` holds one of two encodings:

- a numeric id, such as an X post's, is the big-endian unsigned integer in the
  32 bytes;
- a text id of up to 32 bytes, such as a YouTube video's, is left-aligned and
  zero-padded.

The libID spec will define, per platform, which encoding applies and the
link template. It does not yet, so readers render no source links until it
does. Then a reader builds the link from the platform's template only, and
shows none for a platform the spec does not define or an id that does not
match its platform's format.

A source is only what the sender claims the deposit is for. Anyone can log
any pair, in the native token too, so it proves neither that the post exists
nor that it relates to the handle:

- Anything deduplicated per source goes to the first deposit that names it,
  whoever sent it. The tip notifier replies once per post and recipient: the
  first deposit that pays the fee gets the reply, and a later one from another
  sender gets none.
- Before showing a source, require a minimum amount, a known sender, or both.

A source names its post, whose author and mentions are public, so it can
reveal whom a deposit by node pays.

## Logs before the source

Proxies upgraded from code without a source hold `Deposited` and `Forwarded`
in an earlier shape, under another topic0, which
`IHandleEscrowLegacyEvents.sol` declares. The escrows each network runs are
in [chain-configurations' network files](https://github.com/libid-org/chain-configurations/tree/main/networks).

`IHandleEscrowLegacyEvents` ships as
`IHandleEscrowLegacyEvents` in `libid_contracts::bindings::escrow` and as
`handleEscrowLegacyEventsAbi` in `@libid/contracts/abis`, so a reader decodes
both shapes from this repository:

```ts
import { handleEscrowAbi, handleEscrowLegacyEventsAbi } from '@libid/contracts/abis'

const abi = [...handleEscrowAbi, ...handleEscrowLegacyEventsAbi]
// decodeEventLog({ abi, data, topics }) decodes either shape.
```

Filter logs on both topic0s. Selecting an event by name, as viem's
`eventName` does, picks one shape and misses the other.

Roll the upgrade out in this order:

1. Ship every reader (the indexer, the site) decoding both shapes.
2. Then upgrade the proxy. A reader on one shape drops every deposit logged in
   the other.

Before upgrading a network's proxy, run `HandleEscrowUpgradeFork.t.sol`
against it once. It upgrades the live proxy on a fork and checks that the
books read back unchanged and both deposit shapes log as documented. CI skips
it, and it fails by design once the proxy runs the source code. It skips when
the forked registry takes no X bindings. From `solidity/`, with the network's
RPC and the `handle_escrow` of its chain-configurations network file:

```sh
FORK_RPC_URL=<rpc> FORK_HANDLE_ESCROW=<handle_escrow> \
forge test --match-path contracts/escrow/test/HandleEscrowUpgradeFork.t.sol
```

## Who owns a deposit

- A deposit belongs to `msg.sender`, the only address that can refund it, to
  any recipient it names. The paying account controls its refund.
- Deposits made through a contract anyone can call (Multicall3, a public
  router or forwarder) share that contract's contribution. Anyone who can
  make that contract call `refund` can take them, and anyone can keep them
  locked indefinitely with a small deposit through it before each
  `REFUND_GRACE` ends.
- A contract that pays for several users holds one contribution for all of
  them. It must track and pass on refunds itself, and one user's top-up
  re-locks the whole contribution.

## Refund dates

- A contribution is refundable from its `refundableAt`. A refund before then
  reverts `RefundLocked(handleNode, token, sender, refundableAt)`.
- Each deposit sets its sender's `refundableAt` to `REFUND_GRACE` (30 days)
  from now, for the sender's whole contribution to that handle and token. A
  top-up re-locks what the sender already has there.
- Only the sender's own deposits move its date, so a deposit stays claimable
  for at least `REFUND_GRACE`.
- `contribution(handleNode, token, sender)` returns the amount and
  `refundableAt`.
- A claim takes everything held and ends every sender's contribution to that
  handle and token. A later deposit starts afresh.

## By node or by text

- `deposit(platformId, handleNode, …)` keeps the handle out of the calldata
  and the logs. The calldata names the platform.
- `depositToHandle(platformId, handle, …)` puts the handle in the calldata,
  and `HandleRevealed`, the event every libid contract writes for handle
  text, logs it folded, whether or not the handle is held: paying a holder
  by text names its handle on chain. It credits the same node, so one
  claim takes both kinds. Text other than the handle as the platform sends it
  (`@alice`, a space) lands on a node nobody can prove; only its sender gets
  it back, from its `refundableAt` like any deposit. The same holds for a
  mistyped node and for one on a platform that stops binding.

## Integrating

- `NATIVE`, the EIP-7528 address `0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE`,
  names the chain's own coin in calls and events. Any other token without
  code reverts `BadToken`.
- `handleNode` is `SHA256(handle tag || folded handle)`, the node the
  platform's circuit binds. Compute it locally with `handleNode` from
  `@libid/contracts/platforms` or `handle_node` from `libid-identity`;
  `IdentityRegistry.handleNodeOf` over RPC sends the handle to the provider.
- A refund and a claim race once the refund date has passed: escrowed value
  is refundable until claimed, and refunds work whatever the platform's state.
- `Deposited`, `Claimed` and `Refunded` name their round. A claim closes its
  round, so a `Refunded` belongs to the `Deposited` of its round and a
  `Claimed` took what that round still held. Only `HandleRevealed` names a
  platform: otherwise join on the node with `IdentityRegistry.IdentityBound`.
- Pay-through goes to whoever holds the handle when the transaction lands,
  recycled handles included, and a forward cannot be refunded. A holder that
  rejects ETH cannot be paid in ETH; a holder contract can burn its payers'
  gas.
- Each token is one pool. After a negative rebase the last withdrawal in that
  token fails. A token that charges its sender on `transfer` deposits but
  never pays out: every claim and refund reverts `OverDebited` until an
  upgrade. A token that blocklists the escrow freezes its slots. Value sent
  outside `deposit` is never swept.
- Indexers should allow-list tokens: anyone can emit `Deposited` for a token
  they wrote.

## Deploying

- `initialize` reverts `RegistryNotNodeKeyed` unless the registry's
  `nodeKeyed()` returns true, and reverts on the call against a registry
  without it.
- The registry is fixed at `initialize`, with no setter. Deploy the escrow
  once the registry has its final address; only an upgrade moves it.

## Privacy and trust

A node keeps the handle text out of the sender's calldata, but it is an
unsalted tagged SHA-256, so anyone can test a guess against it. The bind's
attestation makes the id's and the handle's byte lengths public. GitHub ids
are sequential, so a GitHub id node is in effect public. A claim reveals
nothing more: the binding is keyed by the same node. A binding that publishes
no handle keeps it undisclosed, not unlinkable: every use of a node links to
every other.

Claims follow `handleBinding`, so every key that can change its answer can
take escrowed value through an ordinary binding: the owners of
`IdentityRegistry`, `CeremonyProofVerifier`, `NotaryService`, the Platform
Verifiers and `GoogleJwtRoots`, the trusted notary keys, and the platforms
themselves. The escrow's owner can upgrade it.
