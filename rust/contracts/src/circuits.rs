//! The ceremony circuits' UltraHonk verifiers: which circuit each platform
//! proves under, and the deploy of a circuit's verifier.
//!
//! bb derives each verifier from a circuit's verification key and the
//! `libid-circuits` release ships it. `scripts/vendor-circuit-verifiers.sh`
//! downloads the pinned release, checks it against the digests in
//! `solidity/contracts/circuits/circuits.json` and writes it under
//! `solidity/contracts/circuits`. `forge build` compiles it on the legacy
//! pipeline and `scripts/vendor-artifacts.sh` embeds it, so a consumer
//! deploys it from [`Artifacts::embedded`] without bb.
//!
//! The verifier is bb's optimized template: one contract, deployed in one
//! transaction by [`deploy_honk_verifier`]. A
//! [`platform_verifier::Initializer`](crate::platform_verifier::Initializer)
//! wires its address.

#[cfg(test)]
use std::collections::BTreeMap;

use alloy::{
    primitives::{
        keccak256,
        Address,
        B256,
    },
    providers::Provider,
};
use serde::Deserialize;

use crate::{
    artifacts::Artifacts,
    deploy::deploy_contract_from,
    error::{
        Error,
        Result,
    },
};

/// One ceremony circuit, and so one vendored Honk verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Circuit {
    /// The token exchange, identity read and account keys, for `x/v1` and
    /// `github/v1`; the Platform Verifier passes its platform's tags.
    BearerLink,
    /// The Google OIDC circuit, for `google/v1`.
    OidcGoogle,
    /// The Telegram OIDC circuit, for `telegram/v1`.
    OidcTelegram,
}

impl Circuit {
    /// Every circuit the launch platforms verify under.
    pub const ALL: [Self; 3] = [Self::BearerLink, Self::OidcGoogle, Self::OidcTelegram];

    /// The circuit's directory in the `libid-circuits` release, which is
    /// also its tarball's name and its key in `circuits.json`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BearerLink => "bearer-link",
            Self::OidcGoogle => "oidc-google",
            Self::OidcTelegram => "oidc-telegram",
        }
    }

    /// The vendored contract, which is also its `.sol` file and its entry
    /// in [`COVERED`](crate::artifacts::COVERED). `libid-circuits` renames
    /// bb's `HonkVerifier` so each circuit has its own artifact path.
    pub const fn contract(self) -> &'static str {
        match self {
            Self::BearerLink => "BearerLinkHonkVerifier",
            Self::OidcGoogle => "OidcGoogleHonkVerifier",
            Self::OidcTelegram => "OidcTelegramHonkVerifier",
        }
    }
}

impl Circuit {
    /// `keccak256` of the vendored runtime code: the `EXTCODEHASH` of every
    /// deployed copy, since bb's verifier has no immutables.
    pub fn runtime_codehash(self, artifacts: &Artifacts) -> Result<B256> {
        Ok(keccak256(artifacts.deployed_bytecode_named(
            self.contract(),
            self.contract(),
        )?))
    }

    /// Every circuit beside its [`runtime_codehash`](Self::runtime_codehash),
    /// in [`ALL`](Self::ALL)'s order.
    pub(crate) fn runtime_codehashes(artifacts: &Artifacts) -> Result<Vec<(Self, B256)>> {
        Self::ALL
            .into_iter()
            .map(|c| Ok((c, c.runtime_codehash(artifacts)?)))
            .collect()
    }

    /// The circuit `codehashes` pairs with `codehash`, if any.
    pub(crate) fn with_runtime_codehash(
        codehashes: &[(Self, B256)],
        codehash: B256,
    ) -> Option<Self> {
        codehashes
            .iter()
            .find(|(_, hash)| *hash == codehash)
            .map(|&(circuit, _)| circuit)
    }
}

/// `circuits.json`: the pinned release and, for the tests, each circuit's tarball.
#[derive(Deserialize)]
struct Pin {
    version: String,
    #[cfg(test)]
    circuits: BTreeMap<String, PinnedCircuit>,
}

#[cfg(test)]
#[derive(Deserialize)]
struct PinnedCircuit {
    contract: String,
    /// `None` until a release is pinned.
    sha256: Option<String>,
}

/// Whether `version` is `X.Y.Z` or the pre-release `X.Y.Z-rc.N`.
fn is_release_version(version: &str) -> bool {
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (release, rc) = match version.split_once("-rc.") {
        Some((release, n)) => (release, Some(n)),
        None => (version, None),
    };
    release.split('.').count() == 3
        && release.split('.').all(numeric)
        && rc.is_none_or(numeric)
}

/// [`Artifacts::circuits_version`] of `artifacts`.
pub fn version(artifacts: &Artifacts) -> Result<String> {
    artifacts.circuits_version()
}

impl Artifacts {
    fn circuits_pin(&self) -> Result<Pin> {
        self.read("circuits.json")
    }

    /// The `libid-circuits` release the vendored verifiers came from
    /// (`circuits.json`): `X.Y.Z`, or a release candidate `X.Y.Z-rc.N`.
    ///
    /// Errors for an [`Self::from_dir`] over a raw forge `out/`, which carries no pin.
    pub fn circuits_version(&self) -> Result<String> {
        let version = self.circuits_pin()?.version;
        if !is_release_version(&version) {
            return Err(Error::Artifact {
                detail: format!(
                    "circuits.json version '{version}' is not X.Y.Z or X.Y.Z-rc.N"
                ),
            });
        }
        Ok(version)
    }
}

/// Deploy `circuit`'s Honk verifier and return its address, which a
/// Platform Verifier initializer takes as `honk_verifier`.
///
/// `sender` opts into explicit nonce management (see
/// [`deploy_contract_from`]).
pub async fn deploy_honk_verifier<P: Provider>(
    provider: &P,
    artifacts: &Artifacts,
    circuit: Circuit,
    sender: Option<Address>,
) -> Result<Address> {
    deploy_contract_from(
        provider,
        artifacts.bytecode(circuit.contract())?,
        &format!("{} ({} circuit)", circuit.contract(), circuit.name()),
        sender,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::COVERED;

    /// Every circuit's verifier is one the crate vendors.
    #[test]
    fn every_verifier_is_covered() {
        for circuit in Circuit::ALL {
            let contract = circuit.contract();
            assert!(
                COVERED.contains(&(contract, contract)),
                "{contract} is not in COVERED"
            );
        }
    }

    /// Each platform's circuit is a distinct artifact.
    #[test]
    fn the_circuits_are_different_artifacts() {
        let artifacts = Artifacts::embedded();
        for (i, a) in Circuit::ALL.iter().enumerate() {
            for b in &Circuit::ALL[i + 1..] {
                assert_ne!(a.contract(), b.contract());
                assert_ne!(
                    artifacts.bytecode(a.contract()).unwrap(),
                    artifacts.bytecode(b.contract()).unwrap(),
                    "{a:?} and {b:?}"
                );
            }
        }
    }

    /// Each circuit's runtime code hash names it back, and no other.
    #[test]
    fn a_runtime_codehash_names_its_circuit() {
        let artifacts = Artifacts::embedded();
        let codehashes = Circuit::runtime_codehashes(&artifacts).unwrap();
        for circuit in Circuit::ALL {
            let codehash = circuit.runtime_codehash(&artifacts).unwrap();
            assert_eq!(
                Circuit::with_runtime_codehash(&codehashes, codehash),
                Some(circuit)
            );
        }
        assert_eq!(
            Circuit::with_runtime_codehash(&codehashes, B256::ZERO),
            None
        );
    }

    /// The enum and the pin name the same circuits under the same
    /// contracts; the pin is what the vendor script follows, the enum what
    /// a consumer deploys by.
    #[test]
    fn the_enum_matches_the_pin() {
        let pin = Artifacts::embedded().circuits_pin().unwrap();
        assert_eq!(pin.circuits.len(), Circuit::ALL.len());
        for circuit in Circuit::ALL {
            let entry = &pin.circuits[circuit.name()];
            assert_eq!(entry.contract, circuit.contract());
            let digest = entry.sha256.as_deref().expect("sha256 string");
            assert_eq!(digest.len(), 64, "{}: not a sha256", circuit.name());
        }
        assert!(
            is_release_version(&pin.version),
            "circuits.json version '{}' is not X.Y.Z or X.Y.Z-rc.N",
            pin.version
        );
    }

    #[test]
    fn a_release_version_may_be_a_release_candidate() {
        for good in ["0.6.0", "10.0.12", "0.7.0-rc.1", "1.2.3-rc.10"] {
            assert!(is_release_version(good), "{good}");
        }
        for bad in [
            "0.6",
            "0.6.0.1",
            "v0.6.0",
            "0.6.0-rc",
            "0.6.0-rc.",
            "0.6.0-beta.1",
            "0.x.0",
        ] {
            assert!(!is_release_version(bad), "{bad}");
        }
    }
}
