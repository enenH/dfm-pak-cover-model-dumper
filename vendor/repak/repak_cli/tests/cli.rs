use assert_cmd::cargo::cargo_bin_cmd;
use indoc::{formatdoc, indoc};

const PAK: &str = "../repak/tests/packs/pack_v11.pak";
const ENCRYPTED_INDEX_PAK: &str = "../repak/tests/packs/pack_v11_encryptindex.pak";

fn fixture_key_hex() -> String {
    use base64::{engine::general_purpose, Engine as _};

    let crypto = std::fs::read_to_string("../repak/tests/crypto.json").unwrap();
    let encoded = crypto
        .split_once("\"Key\":\"")
        .and_then(|(_, value)| value.split_once('"'))
        .map(|(value, _)| value)
        .expect("fixture encryption key");
    hex::encode(general_purpose::STANDARD.decode(encoded).unwrap())
}

#[test]
fn test_cli_aes_key_stdin() {
    let key = fixture_key_hex();
    let assert = cargo_bin_cmd!("repak")
        .arg("--aes-key-stdin")
        .arg("info")
        .arg(ENCRYPTED_INDEX_PAK)
        .write_stdin(format!("{key}\n"))
        .assert()
        .success();

    let output = assert.get_output();
    assert!(String::from_utf8_lossy(&output.stdout).contains("encrypted index: true"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&key));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&key));
}

#[test]
fn test_cli_aes_key_stdin_rejects_non_hex_without_echoing_input() {
    let invalid_key = "not-a-valid-key";
    let assert = cargo_bin_cmd!("repak")
        .arg("--aes-key-stdin")
        .arg("info")
        .arg(PAK)
        .write_stdin(format!("{invalid_key}\n"))
        .assert()
        .failure();

    let output = assert.get_output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("expect 256 bit AES key"));
    assert!(!stderr.contains(invalid_key));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(invalid_key));
}

#[test]
fn test_cli_aes_key_options_conflict() {
    let key = "00".repeat(32);
    let assert = cargo_bin_cmd!("repak")
        .arg("--aes-key")
        .arg(&key)
        .arg("--aes-key-stdin")
        .arg("info")
        .arg(PAK)
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("cannot be used with"));
    assert!(stderr.contains("--aes-key"));
    assert!(stderr.contains("--aes-key-stdin"));
}

#[test]
fn test_cli_info() {
    let assert = cargo_bin_cmd!("repak").arg("info").arg(PAK).assert();
    assert.success().stdout(indoc! {"
        mount point: ../mount/point/root/
        version: V11
        version major: Fnv64BugFix
        encrypted index: false
        encrytion guid: Some(00000000000000000000000000000000)
        compression: None
        path hash seed: Some(205C5A7D)
        4 file entries
    "});
}

#[test]
fn test_cli_list() {
    let assert = cargo_bin_cmd!("repak")
        .arg("list")
        .arg("-s")
        .arg("")
        .arg(PAK)
        .assert();
    assert.success().stdout(indoc! {r#"
        ../mount/point/root/directory/nested.txt
        ../mount/point/root/test.png
        ../mount/point/root/test.txt
        ../mount/point/root/zeros.bin
    "#});

    let assert = cargo_bin_cmd!("repak")
        .arg("list")
        .arg("-s")
        .arg("../mount")
        .arg(PAK)
        .assert();
    assert.success().stdout(indoc! {r#"
        point/root/directory/nested.txt
        point/root/test.png
        point/root/test.txt
        point/root/zeros.bin
    "#});

    let assert = cargo_bin_cmd!("repak")
        .arg("list")
        .arg("-s")
        .arg("../mount/root/asdf")
        .arg(PAK)
        .assert();
    assert.failure().stderr(indoc! {r#"
        Error: Prefix "../mount/root/asdf" does not match path "../mount/point/root/directory/nested.txt"
    "#});
}

#[test]
fn test_cli_get() {
    let assert = cargo_bin_cmd!("repak")
        .arg("get")
        .arg("-s")
        .arg("../mount/point")
        .arg(PAK)
        .arg("root/test.txt")
        .assert();
    assert.success().stdout(indoc! {r#"
        Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.
    "#});

    let assert = cargo_bin_cmd!("repak")
        .arg("get")
        .arg("-s")
        .arg("../mount/point")
        .arg(PAK)
        .arg("root/doesnotexist.txt")
        .assert();
    assert.failure().stderr(indoc! {r#"
        Error: No entry found at doesnotexist.txt
    "#});
}

#[test]
fn test_cli_pack() {
    let dir = tempfile::tempdir().unwrap();

    let out_pak = dir.path().join("output.pak");
    let out_dir = dir.path().join("output");

    let assert = cargo_bin_cmd!("repak")
        .arg("pack")
        .arg("../repak/tests/pack/")
        .arg("-m")
        .arg("../mount/point/root")
        .arg("--version")
        .arg("V11")
        .arg(&out_pak)
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Packed 4 files to {}
    "#, out_pak.to_string_lossy()});

    // TODO test packing to non-empty file

    let assert = cargo_bin_cmd!("repak")
        .arg("unpack")
        .arg(&out_pak)
        .arg("-s")
        .arg("../mount/point/root")
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Unpacked 4 files to {} from {}
    "#, out_dir.to_string_lossy(), out_pak.to_string_lossy()});
    assert!(!dir_diff::is_different("../repak/tests/pack/", out_dir).unwrap());
}

#[test]
fn test_cli_unpack() {
    let dir = tempfile::tempdir().unwrap();

    let assert = cargo_bin_cmd!("repak")
        .arg("unpack")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .arg("-o")
        .arg(dir.path())
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Unpacked 4 files to {} from ../repak/tests/packs/pack_v11.pak
    "#, &dir.path().to_string_lossy()});
    assert!(!dir_diff::is_different("../repak/tests/pack/", dir.path().join("point")).unwrap());

    // TODO test unpacking to non-empty directory
}

#[test]
fn test_cli_unpack_include() {
    let dir = tempfile::tempdir().unwrap();

    let assert = cargo_bin_cmd!("repak")
        .arg("unpack")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .arg("-i")
        .arg("point/**/*.txt")
        .arg("-o")
        .arg(dir.path())
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Unpacked 2 files to {} from ../repak/tests/packs/pack_v11.pak
    "#, &dir.path().to_string_lossy()});
}

#[test]
fn test_cli_hashlist() {
    let assert = cargo_bin_cmd!("repak")
        .arg("hash-list")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .assert();
    assert.success().stdout(formatdoc! {r#"
        246c88de650fb20d63abaeb7c1bd8556d0ea260bf4579beafe0b2597e00270a5 point/root/directory/nested.txt
        d7d3e1c21a5b98621add61a4244a413abf5ad6413b0d25ba09bfd5536c75e3b1 point/root/test.png
        56293a80e0394d252e995f2debccea8223e4b5b2b150bee212729b3b39ac4d46 point/root/test.txt
        e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad point/root/zeros.bin
    "#});
}
