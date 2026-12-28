//! Makes the files that the crate embeds, below `OUT_DIR`: `artifacts/`, `artifacts-testing/` and `abi/`.
//!
//! In a checkout of the repository forge compiles `solidity/` for them, in a copy below `OUT_DIR`. The script fills
//! `solidity/lib` where a library is missing and changes nothing else there; the circuits' verifiers go into the copy,
//! from the pinned release. The published crate holds the three folders ready, and they are copied.

use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    env,
    error::Error,
    fmt::{
        self,
        Display,
        Formatter,
    },
    fs,
    io,
    path::{
        Path,
        PathBuf,
    },
    process::{
        self,
        Command,
        Output,
    },
    result,
};

use serde::{
    Deserialize,
    Serialize,
};
use sha2::{
    Digest,
    Sha256,
};

type Result<T> = result::Result<T, Box<dyn Error>>;

include!("src/covered.rs");

/// The ABIs that `src/bindings` reads, each as `(file, contract)`.
const ABIS: &[(&str, &str)] = &[
    ("NotaryService", "NotaryService"),
    ("CeremonyProofVerifier", "CeremonyProofVerifier"),
    ("JwtRootsBase", "JwtRootsBase"),
    ("IPlatformVerifier", "IPlatformVerifier"),
    ("PlatformVerifierBase", "PlatformVerifierBase"),
    ("XPlatformVerifier", "XPlatformVerifier"),
    ("GitHubPlatformVerifier", "GitHubPlatformVerifier"),
    ("GooglePlatformVerifier", "GooglePlatformVerifier"),
    ("TelegramPlatformVerifier", "TelegramPlatformVerifier"),
    ("ICeremonyPayloads", "ICeremonyPayloads"),
    // bb's verifiers share the IVerifier interface the vendor script requires.
    ("BearerLinkHonkVerifier", "IVerifier"),
    ("IHonkVerifierErrors", "IHonkVerifierErrors"),
    ("IdentityRegistry", "IdentityRegistry"),
    ("HandleResolver", "HandleResolver"),
    ("HandleEscrow", "HandleEscrow"),
    ("IHandleEscrowLegacyEvents", "IHandleEscrowLegacyEvents"),
    ("ReferralSplitter", "ReferralSplitter"),
    ("ReferralSplitterV2", "ReferralSplitterV2"),
    ("LibidFactory", "LibidFactory"),
    ("ERC1967Proxy", "ERC1967Proxy"),
    ("UUPSUpgradeable", "UUPSUpgradeable"),
    ("StubPlatformVerifier", "StubPlatformVerifier"),
];

/// Names the folder of the circuits' releases, each file under its own name; without it one below `OUT_DIR` serves.
const CIRCUITS_FOLDER: &str = "LIBID_CIRCUITS_FOLDER";
const RELEASES: &str = "https://github.com/libid-org/libID-circuits/releases/download";
/// What forge and git keep beside the contracts.
const NOT_LAID: [&str; 4] = ["out", "cache", "broadcast", ".git"];
/// The files that decide on more than one contract: forge's settings, a library's too, and the pin of the circuits.
const SETTINGS: [&str; 3] = ["foundry.toml", "remappings.txt", "circuits.json"];
/// The pin of the circuits' release, below `solidity/`. This repository alone has it: a vendored crate can stand beside
/// a `solidity/` of its user.
const PIN: &str = "contracts/circuits/circuits.json";
/// What the crate embeds.
const EMBEDDED: [&str; 3] = ["artifacts", "artifacts-testing", "abi"];

fn main() {
    if let Err(error) = Build::of_env().and_then(|build| build.run()) {
        // Cargo shows one line.
        println!("cargo::error={}", error.to_string().replace('\n', " "));
    }
}

/// What a machine lacks, and the command that brings it.
#[derive(Debug)]
struct Missing {
    what: String,
    command: String,
}

impl Display for Missing {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{} is missing. Run `{}`", self.what, self.command)
    }
}

impl Error for Missing {}

/// The pin of the circuits' release.
#[derive(Deserialize)]
struct Pin {
    version: String,
    circuits: BTreeMap<String, Circuit>,
}

#[derive(Deserialize)]
struct Circuit {
    contract: String,
    /// None until a release is pinned.
    sha256: Option<String>,
}

struct Build {
    /// The crate's folder.
    package: PathBuf,
    out: PathBuf,
}

impl Build {
    fn of_env() -> Result<Build> {
        let folder = |name: &str| {
            env::var_os(name)
                .map(PathBuf::from)
                .ok_or_else(|| format!("cargo gives no {name}"))
        };
        Ok(Build {
            package: folder("CARGO_MANIFEST_DIR")?,
            out: folder("OUT_DIR")?,
        })
    }

    fn run(&self) -> Result<()> {
        println!("cargo::rerun-if-changed=build.rs");
        println!("cargo::rerun-if-env-changed={CIRCUITS_FOLDER}");
        // `tests/build_script.rs` starts it by this path.
        println!(
            "cargo::rustc-env=BUILD_SCRIPT={}",
            env::current_exe()?.display()
        );
        for folder in EMBEDDED {
            remove(&self.out.join(folder))?;
        }
        let solidity = self.package.join("../../solidity");
        if solidity.join(PIN).is_file() {
            self.compile(&solidity.canonicalize()?)
        } else {
            self.copy_ready()
        }
    }

    fn copy_ready(&self) -> Result<()> {
        for folder in EMBEDDED {
            let ready = self.package.join(folder);
            println!("cargo::rerun-if-changed={}", ready.display());
            copy(&ready, &self.out.join(folder), &[])?;
        }
        Ok(())
    }

    fn compile(&self, solidity: &Path) -> Result<()> {
        self.bring_libraries(solidity)?;
        for source in ["contracts", "lib", "foundry.toml", "remappings.txt"] {
            println!(
                "cargo::rerun-if-changed={}",
                solidity.join(source).display()
            );
        }
        let pin = fs::read(solidity.join(PIN))?;
        let circuits: Pin = serde_json::from_slice(&pin)?;
        let work = self.lay(solidity, &circuits)?;
        self.bring_verifiers(&work.join("contracts/circuits"), &circuits)?;
        forge(&work)?;
        let made = Made::by_forge(&work)?;
        for (folder, contracts) in [
            ("artifacts", COVERED),
            ("artifacts-testing", TESTING_COVERED),
        ] {
            for (file, contract) in contracts {
                let to = format!("{folder}/{file}.sol/{contract}.json");
                let deployable =
                    Deployable::from((*contract, made.artifact(file, contract)?));
                write(&self.out.join(to), &deployable)?;
            }
        }
        fs::write(self.out.join("artifacts/circuits.json"), pin)?;
        for (file, contract) in ABIS {
            let to = self.out.join(format!("abi/{contract}.json"));
            write(&to, &made.artifact(file, contract)?.abi)?;
        }
        Ok(())
    }

    /// Lays `solidity` below `OUT_DIR`. Forge goes on there from what it made before, and compiles what changed alone. A
    /// build that ships begins from none, and so does one after a change of `SETTINGS` or without a file of before.
    fn lay(&self, solidity: &Path, pin: &Pin) -> Result<PathBuf> {
        let work = self.out.join("solidity");
        let ships = env::var("PROFILE")? == "release";
        // The verifiers lie there too, brought by an earlier build.
        let verifiers = pin.circuits.values();
        let mut theirs: Vec<_> =
            verifiers.map(|of| format!("{}.sol", of.contract)).collect();
        theirs.extend(NOT_LAID.map(str::to_owned));
        if ships || !work.is_dir() || !mirror(solidity, &work, &theirs)? {
            remove(&work)?;
            copy(solidity, &work, &NOT_LAID)?;
        }
        Ok(work)
    }

    /// Checks out the submodules where one is empty, as a plain `git clone` leaves them.
    fn bring_libraries(&self, solidity: &Path) -> Result<()> {
        let mut empty = false;
        for library in fs::read_dir(solidity.join("lib"))? {
            empty |= fs::read_dir(library?.path())?.next().is_none();
        }
        if !empty {
            warn_of_other_commits(solidity);
            return Ok(());
        }
        let update = ["submodule", "update", "--init", "--", "lib"];
        let brought = Command::new("git")
            .args(update)
            .current_dir(solidity)
            .output();
        match brought {
            Ok(done) if done.status.success() => Ok(()),
            _ => Err(Missing {
                what: "a Solidity library below `solidity/lib`".to_owned(),
                command: "git submodule update --init".to_owned(),
            }
            .into()),
        }
    }

    /// Lays the verifier of each circuit into `circuits`, where the checkout has none of the pinned release.
    fn bring_verifiers(&self, circuits: &Path, pin: &Pin) -> Result<()> {
        let folder = env::var_os(CIRCUITS_FOLDER)
            .map_or_else(|| self.out.join("circuits"), PathBuf::from);
        for (circuit, Circuit { contract, sha256 }) in &pin.circuits {
            let verifier = circuits.join(format!("{contract}.sol"));
            if let Ok(text) = fs::read_to_string(&verifier) {
                let release = format!("libid-circuits v{} ", pin.version);
                if text.contains(&release) || text.contains("// UNRELEASED: ") {
                    continue;
                }
            }
            let Some(sha256) = sha256 else {
                return Err(format!("circuits.json pins no release of {circuit}").into());
            };
            let name = format!("libid-circuits-{}-{circuit}.tar.gz", pin.version);
            let packed = folder.join(&name);
            if !packed.is_file() {
                download(&format!("{RELEASES}/v{}/{name}", pin.version), &packed)?;
            }
            let found = format!("{:x}", Sha256::digest(fs::read(&packed)?));
            if found != *sha256 {
                let packed = packed.display();
                return Err(format!(
                    "{packed} has the sha256 {found}, and circuits.json pins {sha256}"
                )
                .into());
            }
            let unpacked = self.out.join("unpacked");
            remove(&unpacked)?;
            fs::create_dir_all(&unpacked)?;
            let mut tar = Command::new("tar");
            tar.arg("xzf").arg(&packed).arg("-C").arg(&unpacked);
            tell(tar.output()?, "tar")?;
            fs::copy(unpacked.join(format!("{contract}.sol")), &verifier)?;
            remove(&unpacked)?;
        }
        Ok(())
    }
}

/// Names each library that stands at another commit than the checkout pins, as after a pull that moved its pin: its
/// contracts compile to other bytecode. Without git nothing can tell.
fn warn_of_other_commits(solidity: &Path) {
    let status = Command::new("git")
        .args(["submodule", "status", "--", "lib"])
        .current_dir(solidity)
        .output();
    let said = status.map(|done| done.stdout).unwrap_or_default();
    for line in String::from_utf8_lossy(&said).lines() {
        let library = line.strip_prefix('+').and_then(|at| at.split(' ').nth(1));
        if let Some(library) = library {
            println!(
                "cargo::warning={library} is not at the commit that the checkout pins. Run `git submodule update`"
            );
        }
    }
}

/// Downloads `address` to `to`, which stands there whole or not at all.
fn download(address: &str, to: &Path) -> Result<()> {
    fs::create_dir_all(to.parent().ok_or("no folder")?)?;
    let part = to.with_extension(format!("{}.part", process::id()));
    let got = Command::new("curl")
        .args(["-fsSL", "--retry", "2", "--connect-timeout", "20", "-o"])
        .arg(&part)
        .arg(address)
        .output();
    if got.is_ok_and(|done| done.status.success()) {
        return Ok(fs::rename(&part, to)?);
    }
    remove(&part)?;
    Err(Missing {
        what: format!("`{}`, a release of the circuits,", to.display()),
        command: format!("curl -fsSL --create-dirs -o '{}' {address}", to.display()),
    }
    .into())
}

/// Compiles the contracts in `folder` by the default profile, whatever the caller's settings. The Solidity tests and
/// scripts, which take forge most of its time, stay out: each contract's bytecode is the same without them.
fn forge(folder: &Path) -> Result<()> {
    let mut build = Command::new("forge");
    build
        .args(["build", "--color", "never"])
        .args(["--skip", "*.t.sol", "--skip", "*.s.sol"])
        .current_dir(folder);
    for (name, _) in env::vars_os() {
        let of_forge = name.to_string_lossy();
        if of_forge.starts_with("FOUNDRY_") || of_forge.starts_with("DAPP_") {
            build.env_remove(&name);
        }
    }
    match build.output() {
        Ok(done) => tell(done, "forge build"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(Missing {
            what: "`forge`".to_owned(),
            command: "curl -L https://foundry.paradigm.xyz | bash && foundryup"
                .to_owned(),
        }
        .into()),
        Err(error) => Err(error.into()),
    }
}

/// Fails with the first error of `done`, a run of `program`, and the place that solc names below it.
fn tell(done: Output, program: &str) -> Result<()> {
    if done.status.success() {
        return Ok(());
    }
    let said = [done.stderr, done.stdout].concat();
    let said = String::from_utf8_lossy(&said);
    let lines = said.lines().map(str::trim).filter(|line| !line.is_empty());
    let lines: Vec<_> = lines.collect();
    // Solc's own begin so. Forge says before them only that there are some.
    let solc = lines.iter().position(|line| line.starts_with("Error ("));
    let first = solc.or_else(|| lines.iter().position(|line| line.contains("rror")));
    let first = first.unwrap_or_default();
    let error = lines.get(first).unwrap_or(&"it said nothing");
    let place = lines.get(first + 1).filter(|line| line.starts_with("--> "));
    let place = place.map(|place| format!(" {place}")).unwrap_or_default();
    Err(format!("`{program}` failed: {error}{place}").into())
}

/// What forge made of the contracts as they are now.
struct Made {
    out: PathBuf,
    /// The path of each artifact below `out`. An earlier one of a contract that is gone lies there too, and is not named.
    named: BTreeSet<PathBuf>,
}

/// Forge's own record of what it compiled.
#[derive(Deserialize)]
struct Cache {
    files: BTreeMap<PathBuf, Compiled>,
}

type ByProfile = BTreeMap<String, Stored>;

#[derive(Deserialize)]
struct Compiled {
    /// By contract, version of solc and profile.
    artifacts: BTreeMap<String, BTreeMap<String, ByProfile>>,
}

#[derive(Deserialize)]
struct Stored {
    path: PathBuf,
}

/// What the crate needs of forge's file for one contract.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    abi: Vec<Item>,
    bytecode: Code,
    deployed_bytecode: Code,
}

/// A function, event or error of an ABI, its fields in forge's order.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Item {
    r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inputs: Option<Vec<Parameter>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outputs: Option<Vec<Parameter>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_mutability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anonymous: Option<bool>,
}

/// What such an item takes or gives, its fields in forge's order.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Parameter {
    name: String,
    r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    indexed: Option<bool>,
    internal_type: String,
    /// The fields of a struct.
    #[serde(skip_serializing_if = "Option::is_none")]
    components: Option<Vec<Parameter>>,
}

#[derive(Deserialize, Serialize)]
struct Code {
    object: String,
}

/// What the crate embeds to deploy a contract.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Deployable {
    bytecode: Code,
    /// Of a circuit's verifier alone: the hash of a deployed copy is checked against it.
    #[serde(skip_serializing_if = "Option::is_none")]
    deployed_bytecode: Option<Code>,
}

impl Made {
    fn by_forge(work: &Path) -> Result<Made> {
        let cache = fs::read(work.join("cache/solidity-files-cache.json"))
            .map_err(|error| format!("forge's cache: {error}"))?;
        let cache: Cache = serde_json::from_slice(&cache)
            .map_err(|error| format!("forge's cache: {error}"))?;
        let contracts = cache
            .files
            .into_values()
            .flat_map(|file| file.artifacts.into_values());
        let stored = contracts
            .flat_map(BTreeMap::into_values)
            .flat_map(BTreeMap::into_values);
        Ok(Made {
            out: work.join("out"),
            named: stored.map(|artifact| artifact.path).collect(),
        })
    }

    fn artifact(&self, file: &str, contract: &str) -> Result<Artifact> {
        let path = PathBuf::from(format!("{file}.sol/{contract}.json"));
        if !self.named.contains(&path) {
            return Err(format!("{file}.sol holds no {contract}").into());
        }
        let text = fs::read(self.out.join(path))
            .map_err(|error| format!("{file}.sol: {error}"))?;
        Ok(serde_json::from_slice(&text)?)
    }
}

impl From<(&str, Artifact)> for Deployable {
    fn from((contract, artifact): (&str, Artifact)) -> Deployable {
        let is_verifier = contract.ends_with("HonkVerifier");
        Deployable {
            bytecode: artifact.bytecode,
            deployed_bytecode: is_verifier.then_some(artifact.deployed_bytecode),
        }
    }
}

fn write(path: &Path, document: &impl Serialize) -> Result<()> {
    fs::create_dir_all(path.parent().ok_or("no folder")?)?;
    let text = serde_json::to_string_pretty(document)?;
    Ok(fs::write(path, text + "\n")?)
}

fn remove(path: &Path) -> io::Result<()> {
    let gone = match path.is_dir() {
        true => fs::remove_dir_all(path),
        false => fs::remove_file(path),
    };
    match gone {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Brings the files in `to` to those in `from`, and writes only what differs. False where one of `SETTINGS` differs, or a
/// file is gone from `from` that `theirs` doesn't name: `to` is then of no use.
fn mirror(from: &Path, to: &Path, theirs: &[String]) -> Result<bool> {
    for entry in fs::read_dir(to)? {
        let name = entry?.file_name();
        if !from.join(&name).exists() && !theirs.iter().any(|one| name == **one) {
            return Ok(false);
        }
    }
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let (from, to) = (entry.path(), to.join(&name));
        if NOT_LAID.iter().any(|one| name == *one) || !from.exists() {
            continue;
        }
        if from.is_dir() {
            if !to.is_dir() || !mirror(&from, &to, theirs)? {
                return Ok(false);
            }
            continue;
        }
        let text = fs::read(&from)?;
        if fs::read(&to).is_ok_and(|laid| laid == text) {
            continue;
        }
        if SETTINGS.iter().any(|one| name == *one) {
            return Ok(false);
        }
        fs::write(&to, text)?;
    }
    Ok(true)
}

/// Copies the folder `from`, without what `but` names in any folder.
fn copy(from: &Path, to: &Path, but: &[&str]) -> Result<()> {
    let entries =
        fs::read_dir(from).map_err(|error| format!("{}: {error}", from.display()))?;
    fs::create_dir_all(to)?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if but.iter().any(|one| name == *one) {
            continue;
        }
        let (from, to) = (entry.path(), to.join(&name));
        if from.is_dir() {
            copy(&from, &to, but)?;
        } else if from.exists() {
            fs::copy(from, to)?;
        }
    }
    Ok(())
}
