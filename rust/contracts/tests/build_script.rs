//! Runs the compiled `build.rs` on small packages: what it says where the machine lacks something, and what makes
//! cargo run it again. Those need neither forge nor a network. One compiles this repository's contracts by forge.

use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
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

    /// One with this repository's contracts, as this crate's own build laid them.
    fn of_this_repository(name: &str) -> Package {
        let package = Package::new(name);
        let laid = Path::new(env!("OUT_DIR")).join("solidity");
        let solidity = package.root.join("solidity");
        fs::create_dir(&solidity).unwrap();
        for part in [
            "contracts",
            "lib",
            "script",
            "foundry.toml",
            "remappings.txt",
        ] {
            let mut copy = Command::new("cp");
            let copied = copy.arg("-R").arg(laid.join(part)).arg(&solidity).status();
            assert!(copied.unwrap().success());
        }
        package
    }

    /// Gives the contract in `file` one more function.
    fn grow(&self, file: &str) {
        let file = self.root.join("solidity/contracts").join(file);
        let text = fs::read_to_string(&file).unwrap();
        let text = text.trim_end().strip_suffix('}').unwrap();
        let more = "function grown() external pure returns (uint256) { return 7; }";
        fs::write(file, format!("{text}\n{more}\n}}\n")).unwrap();
    }

    /// What the crate embeds of the build in `out`, each file with its text.
    fn embedded(&self, out: &str) -> BTreeMap<PathBuf, String> {
        let out = self.root.join(out);
        let mut folders = ["artifacts", "artifacts-testing", "abi"]
            .map(|one| out.join(one))
            .to_vec();
        let mut files = BTreeMap::new();
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let name = path.strip_prefix(&out).unwrap().to_owned();
                    files.insert(name, fs::read_to_string(path).unwrap());
                }
            }
        }
        files
    }

    fn with(self, file: &str, text: &str) -> Package {
        let file = self.root.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
        self
    }

    /// With `script` as its forge.
    fn with_forge(self, script: &str) -> Package {
        self.with_program("forge", script)
    }

    fn with_program(self, name: &str, script: &str) -> Package {
        let program = format!("programs/{name}");
        let package = self.with(&program, &format!("#!/bin/sh\n{script}\n"));
        let program = package.root.join(program);
        fs::set_permissions(program, Permissions::from_mode(0o755)).unwrap();
        package
    }

    fn without(self, file: &str) -> Package {
        fs::remove_file(self.root.join(file)).unwrap();
        self
    }

    /// The lines that the build script gives cargo, with no program on its path.
    fn build(&self) -> Vec<String> {
        self.build_as("debug")
    }

    /// The same for the cargo profile `profile`.
    fn build_as(&self, profile: &str) -> Vec<String> {
        let programs = self.root.join("programs");
        self.build_into("out", (programs.as_os_str(), profile))
    }

    /// The same for the folder `out`, with the programs of `path`.
    fn build_into(&self, out: &str, (path, profile): (&OsStr, &str)) -> Vec<String> {
        let out = self.root.join(out);
        fs::create_dir_all(&out).unwrap();
        let done = Command::new(env!("BUILD_SCRIPT"))
            .env("CARGO_MANIFEST_DIR", self.root.join("rust/contracts"))
            .env("OUT_DIR", out)
            .env("LIBID_CIRCUITS_FOLDER", self.root.join("circuits"))
            .env("PATH", path)
            .env("PROFILE", profile)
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
fn a_library_at_another_commit_than_the_pinned_one_is_named() {
    let said = Package::in_a_checkout("moved-library")
        .with_program(
            "git",
            "[ \"$*\" = 'submodule status -- lib' ] || exit 1
echo '+0a1b lib/moved (v5.0.0)'
echo ' 2c3d lib/pinned (v1.9.0)'
echo '-4e5f lib/unknown'",
        )
        .build();
    let warnings: Vec<_> = said
        .iter()
        .filter_map(|line| line.strip_prefix("cargo::warning="))
        .collect();
    assert_eq!(
        warnings,
        [
            "lib/moved is not at the commit that the checkout pins. Run `git submodule update`"
        ]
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
fn a_verifier_that_left_the_checkout_is_not_built_from_the_earlier_copy() {
    let verifier = "solidity/contracts/circuits/OneHonkVerifier.sol";
    let package = Package::in_a_checkout("left-verifier")
        .with(verifier, "// UNRELEASED: one")
        .with_forge("echo 'error: forge ran' >&2\nexit 1");
    assert_eq!(package.error(), "`forge build` failed: error: forge ran");
    let error = package.without(verifier).error();
    assert!(error.contains(PACKED), "{error}");
}

#[test]
fn forge_goes_on_with_the_verifiers_of_the_release() {
    // The digest of "released".
    let pin = PIN.replace(
        "\"00\"",
        "\"d29eae1372c396247daf62745d10c3513eb46f9f232b4527e0f5298e5dca5cd0\"",
    );
    let package = Package::in_a_checkout("released")
        .without("solidity/contracts/circuits/OneHonkVerifier.sol")
        .with("solidity/contracts/circuits/circuits.json", &pin)
        .with(&format!("circuits/{PACKED}"), "released")
        .with_program(
            "tar",
            "echo '// of the release' > \"$4/OneHonkVerifier.sol\"",
        )
        .with_forge(
            "read -r line < contracts/circuits/OneHonkVerifier.sol
[ -e cache ] && said='goes on' || said='from none'
: > cache
echo \"error: $said $line\" >&2
exit 1",
        );
    assert_eq!(
        package.error(),
        "`forge build` failed: error: from none // of the release"
    );
    let package = package.with("solidity/contracts/A.sol", "contract A {}");
    assert_eq!(
        package.error(),
        "`forge build` failed: error: goes on // of the release"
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

#[test]
fn forge_goes_on_unless_a_build_ships_or_its_settings_changed() {
    // It says whether a run before it left its cache there.
    let package = Package::in_a_checkout("begins").with_forge(
        "[ -e cache ] && said='it goes on' || said='from none'\n: > cache\necho \"error: $said\" >&2\nexit 1",
    );
    let goes_on = |package: &Package| match package.error().as_str() {
        "`forge build` failed: error: it goes on" => true,
        "`forge build` failed: error: from none" => false,
        other => panic!("{other}"),
    };
    assert!(!goes_on(&package), "the first build");
    assert!(goes_on(&package), "nothing changed");
    let mut package = package.with("solidity/contracts/A.sol", "contract A {}");
    assert!(goes_on(&package), "a contract more");
    package = package.with("solidity/contracts/A.sol", "contract A { }");
    assert!(goes_on(&package), "a contract changed");
    let laid = package.root.join("out/solidity/contracts/A.sol");
    assert_eq!(fs::read_to_string(&laid).unwrap(), "contract A { }");
    package = package
        .without("solidity/contracts/A.sol")
        .with("solidity/contracts/A.sol/B.sol", "contract B {}");
    assert!(goes_on(&package), "a folder in the place of a file");
    package = package.without("solidity/contracts/A.sol/B.sol");
    assert!(goes_on(&package), "a contract is gone");
    assert!(!laid.join("B.sol").exists());
    for (file, text) in [
        ("solidity/foundry.toml", "[profile.default]"),
        ("solidity/remappings.txt", "a/=lib/a/"),
        ("solidity/lib/library/foundry.toml", "[profile.default]"),
    ] {
        package = package.with(file, text);
        assert!(!goes_on(&package), "{file}");
        assert!(goes_on(&package), "{file} again");
    }
    let shipped = package.build_as("release");
    assert!(
        shipped.iter().any(|line| line.ends_with("from none")),
        "{shipped:?}"
    );
}

#[test]
fn a_build_that_goes_on_gives_the_bytes_of_one_from_none() {
    let path = env::var_os("PATH").unwrap();
    let programs = (path.as_os_str(), "debug");
    let package = Package::of_this_repository("goes-on");
    package.build_into("kept", programs);
    let before = package.embedded("kept");
    let made = |contract| {
        let file = format!("kept/solidity/out/{contract}.sol/{contract}.json");
        let file = package.root.join(file).metadata().unwrap();
        file.modified().unwrap()
    };
    let untouched = made("HandleEscrow");
    package.grow("identity/IdentityRegistry.sol");
    package.build_into("kept", programs);
    let kept = package.embedded("kept");
    assert_eq!(made("HandleEscrow"), untouched, "forge compiled it again");
    package.build_into("fresh", programs);
    let fresh = package.embedded("fresh");
    let differ = |other: &BTreeMap<PathBuf, String>| -> Vec<_> {
        let differing = fresh
            .iter()
            .filter(|(name, text)| other.get(*name) != Some(*text));
        differing
            .map(|(name, _)| name.display().to_string())
            .collect()
    };
    assert_eq!(differ(&kept), Vec::<String>::new());
    assert_eq!(
        differ(&before),
        [
            "abi/IdentityRegistry.json",
            "artifacts/IdentityRegistry.sol/IdentityRegistry.json"
        ]
    );

    // The build before made an artifact of the contract that is gone now.
    let file = package
        .root
        .join("solidity/contracts/ens/HandleResolver.sol");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(
        file,
        text.replace("contract HandleResolver ", "contract Renamed "),
    )
    .unwrap();
    let gone = "cargo::error=HandleResolver.sol holds no HandleResolver";
    let said = package.build_into("kept", programs);
    assert!(said.iter().any(|line| line == gone), "{said:?}");
    // And so with its file.
    let package = package.without("solidity/contracts/ens/HandleResolver.sol");
    let said = package.build_into("kept", programs);
    assert!(said.iter().any(|line| line == gone), "{said:?}");
}
