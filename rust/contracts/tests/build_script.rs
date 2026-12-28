//! Runs the compiled `build.rs` on small packages: what it says where the machine lacks something, and what makes
//! cargo run it again. None of them needs forge or a network.

use std::{
    env,
    fs::{
        self,
        Permissions,
    },
    os::unix::fs::PermissionsExt as _,
    path::{
        Path,
        PathBuf,
    },
    process::Command,
};

const PIN: &str = r#"{
    "version": "1.2.3",
    "circuits": { "one": { "contract": "OneHonkVerifier", "sha256": "00" } }
}"#;
const PACKED: &str = "libid-circuits-1.2.3-one.tar.gz";

/// A package of its own, with the folders that the build script takes and writes.
struct Package {
    root: PathBuf,
}

impl Package {
    fn new(name: &str) -> Package {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        for folder in ["rust/contracts", "out", "programs"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        Package { root }
    }

    /// One in a checkout that has its library and the pinned verifier.
    fn in_a_checkout(name: &str) -> Package {
        Package::new(name)
            .with("solidity/foundry.toml", "")
            .with("solidity/remappings.txt", "")
            .with("solidity/lib/library/Library.sol", "")
            .with("solidity/contracts/circuits/circuits.json", PIN)
            .with(
                "solidity/contracts/circuits/OneHonkVerifier.sol",
                "// libid-circuits v1.2.3 one",
            )
    }

    fn with(self, file: &str, text: &str) -> Package {
        let file = self.root.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
        self
    }

    /// With `script` as its forge.
    fn with_forge(self, script: &str) -> Package {
        let package = self.with("programs/forge", &format!("#!/bin/sh\n{script}\n"));
        let forge = package.root.join("programs/forge");
        fs::set_permissions(forge, Permissions::from_mode(0o755)).unwrap();
        package
    }

    fn without(self, file: &str) -> Package {
        fs::remove_file(self.root.join(file)).unwrap();
        self
    }

    /// The lines that the build script gives cargo, with no program on its path.
    fn build(&self) -> Vec<String> {
        let done = Command::new(env!("BUILD_SCRIPT"))
            .env("CARGO_MANIFEST_DIR", self.root.join("rust/contracts"))
            .env("OUT_DIR", self.root.join("out"))
            .env("LIBID_CIRCUITS_FOLDER", self.root.join("circuits"))
            .env("PATH", self.root.join("programs"))
            .env("FOUNDRY_PROFILE", "gas")
            .env("DAPP_REMAPPINGS", "a=b")
            .output()
            .unwrap();
        assert!(done.status.success(), "{done:?}");
        let said = String::from_utf8(done.stdout).unwrap();
        said.lines().map(str::to_owned).collect()
    }

    /// The one error that the build script ends with.
    fn error(&self) -> String {
        let said = self.build();
        let mut errors = said
            .iter()
            .filter_map(|line| line.strip_prefix("cargo::error="));
        let error = errors.next().expect("an error").to_owned();
        assert_eq!(errors.next(), None);
        error
    }
}

#[test]
fn a_packed_crate_embeds_the_files_beside_it_and_no_others() {
    let package = Package::new("packed")
        // A project of the crate's user, where the crate is vendored.
        .with("solidity/foundry.toml", "")
        .with("solidity/lib/library/Library.sol", "")
        // What an earlier build laid and the crate no longer holds.
        .with("out/artifacts/Gone.sol/Gone.json", "gone")
        .with("out/artifacts-testing/Gone.sol/Gone.json", "gone")
        .with("out/abi/Gone.json", "gone")
        .with("rust/contracts/artifacts/A.sol/A.json", "a")
        .with("rust/contracts/artifacts-testing/B.sol/B.json", "b")
        .with("rust/contracts/abi/C.json", "c");
    let said = package.build();
    assert!(
        !said.iter().any(|line| line.starts_with("cargo::error")),
        "{said:?}"
    );
    for (file, text) in [
        ("artifacts/A.sol/A.json", "a"),
        ("artifacts-testing/B.sol/B.json", "b"),
        ("abi/C.json", "c"),
    ] {
        let embedded = fs::read_to_string(package.root.join("out").join(file));
        assert_eq!(embedded.unwrap(), text);
    }
    for gone in [
        "artifacts/Gone.sol",
        "artifacts-testing/Gone.sol",
        "abi/Gone.json",
    ] {
        assert!(!package.root.join("out").join(gone).exists(), "{gone}");
    }
}

#[test]
fn without_forge_the_error_says_how_to_install_it() {
    assert_eq!(
        Package::in_a_checkout("no-forge").error(),
        "`forge` is missing. Run `curl -L https://foundry.paradigm.xyz | bash && foundryup`"
    );
}

#[test]
fn a_contract_that_does_not_compile_is_named_with_its_place() {
    let said = "Error: Compiler run failed:
Error (7576): Undeclared identifier.
 --> contracts/A.sol:3:68:
  |
3 | contract A { function a() external { b(); } }";
    let package = Package::in_a_checkout("no-compile")
        .with_forge(&format!("echo '{said}' >&2\nexit 1"));
    assert_eq!(
        package.error(),
        "`forge build` failed: Error (7576): Undeclared identifier. --> contracts/A.sol:3:68:"
    );
}

#[test]
fn forge_gets_none_of_the_callers_settings_and_leaves_the_tests_out() {
    let package = Package::in_a_checkout("settings").with_forge(
        "echo \"error: ${FOUNDRY_PROFILE-none} ${DAPP_REMAPPINGS-none} $*\" >&2\nexit 1",
    );
    assert_eq!(
        package.error(),
        "`forge build` failed: error: none none build --color never --skip *.t.sol --skip *.s.sol"
    );
}

#[test]
fn an_empty_library_that_git_does_not_bring_is_named() {
    let package =
        Package::in_a_checkout("no-library").without("solidity/lib/library/Library.sol");
    assert_eq!(
        package.error(),
        "a Solidity library below `solidity/lib` is missing. Run `git submodule update --init`"
    );
}

#[test]
fn a_release_that_cannot_be_downloaded_is_named_with_its_address() {
    let package = Package::in_a_checkout("no-release")
        .without("solidity/contracts/circuits/OneHonkVerifier.sol");
    let to = package.root.join("circuits").join(PACKED);
    let to = to.display();
    let address = format!(
        "https://github.com/libid-org/libID-circuits/releases/download/v1.2.3/{PACKED}"
    );
    assert_eq!(
        package.error(),
        format!(
            "`{to}`, a release of the circuits, is missing. Run `curl -fsSL --create-dirs -o '{to}' {address}`"
        )
    );
}

#[test]
fn a_verifier_of_another_release_is_not_taken() {
    for version in ["1.2.2", "1.2.30", "1.2.3-rc.1"] {
        let package = Package::in_a_checkout("another-verifier").with(
            "solidity/contracts/circuits/OneHonkVerifier.sol",
            &format!("// libid-circuits v{version} one"),
        );
        assert!(package.error().contains(PACKED), "{version}");
    }
}

#[test]
fn a_verifier_of_a_local_circuit_is_compiled_in_place_of_the_release() {
    let verifier = "contracts/circuits/OneHonkVerifier.sol";
    let package = Package::in_a_checkout("local-verifier")
        .with(&format!("solidity/{verifier}"), "// UNRELEASED: one")
        .with_forge(&format!(
            "read -r line < {verifier}\necho \"error: $line\" >&2\nexit 1"
        ));
    assert_eq!(
        package.error(),
        "`forge build` failed: error: // UNRELEASED: one"
    );
}

#[test]
fn a_release_with_another_digest_is_refused() {
    let package = Package::in_a_checkout("wrong-digest")
        .without("solidity/contracts/circuits/OneHonkVerifier.sol")
        .with(&format!("circuits/{PACKED}"), "another");
    let error = package.error();
    assert!(
        error.ends_with("and circuits.json pins 00") && error.contains(PACKED),
        "{error}"
    );
}

#[test]
fn only_the_contracts_forge_s_settings_and_the_script_make_it_run_again() {
    let package = Package::in_a_checkout("again");
    let solidity = package.root.join("solidity").canonicalize().unwrap();
    let watched =
        |file| format!("cargo::rerun-if-changed={}", solidity.join(file).display());
    let mut said = package.build();
    said.retain(|line| line.starts_with("cargo::rerun"));
    assert_eq!(
        said,
        [
            "cargo::rerun-if-changed=build.rs".to_owned(),
            "cargo::rerun-if-env-changed=LIBID_CIRCUITS_FOLDER".to_owned(),
            watched("contracts"),
            watched("lib"),
            watched("foundry.toml"),
            watched("remappings.txt"),
        ]
    );
}
