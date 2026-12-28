// The build script includes this file too.

/// Every deployable contract the crate covers, as `(file, contract)`, read
/// from `<file>.sol/<contract>.json`.
pub const COVERED: &[(&str, &str)] = &[
    // ceremony
    ("NotaryService", "NotaryService"),
    ("CeremonyProofVerifier", "CeremonyProofVerifier"),
    ("ERC1967Proxy", "ERC1967Proxy"),
    ("GoogleJwtRoots", "GoogleJwtRoots"),
    ("TelegramJwtRoots", "TelegramJwtRoots"),
    // ceremony: the launch Platform Verifiers (one per profile)
    ("XPlatformVerifier", "XPlatformVerifier"),
    ("GitHubPlatformVerifier", "GitHubPlatformVerifier"),
    ("GooglePlatformVerifier", "GooglePlatformVerifier"),
    ("TelegramPlatformVerifier", "TelegramPlatformVerifier"),
    // circuits: the UltraHonk verifiers the Platform Verifiers pin, vendored
    // from the libid-circuits release
    ("BearerLinkHonkVerifier", "BearerLinkHonkVerifier"),
    ("OidcGoogleHonkVerifier", "OidcGoogleHonkVerifier"),
    ("OidcTelegramHonkVerifier", "OidcTelegramHonkVerifier"),
    // identity
    ("IdentityRegistry", "IdentityRegistry"),
    // ens (deployed once per network, not CREATE3-canonical)
    ("HandleResolver", "HandleResolver"),
    // escrow
    ("HandleEscrow", "HandleEscrow"),
    // referral
    ("ReferralSplitter", "ReferralSplitter"),
    ("ReferralSplitterV2", "ReferralSplitterV2"),
    // factory
    ("LibidFactory", "LibidFactory"),
    ("WTIA9", "WTIA9"),
];

/// The stand-ins for tests, which the feature `testing` embeds, as in
/// [`COVERED`].
#[cfg_attr(not(feature = "testing"), allow(dead_code))]
pub const TESTING_COVERED: &[(&str, &str)] =
    &[("StubPlatformVerifier", "StubPlatformVerifier")];
