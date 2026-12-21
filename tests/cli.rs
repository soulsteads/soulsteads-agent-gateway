use std::process::{Command, Output};

fn gateway(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soulsteads-agent-gateway"))
        .args(args)
        .env_clear()
        .output()
        .expect("run Gateway")
}

#[test]
fn help_and_version_exit_early_without_configuration() {
    let usage = "usage: soulsteads-agent-gateway <config.json>";
    for flag in ["-h", "--help"] {
        let output = gateway(&[flag]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.starts_with(usage), "{stdout}");
        assert!(stdout.contains("--version"), "{stdout}");
    }

    let output = gateway(&["--version"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        concat!("soulsteads-agent-gateway ", env!("CARGO_PKG_VERSION"), "\n")
    );

    let output = gateway(&[]);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        std::str::from_utf8(&output.stderr).unwrap().contains(usage),
        "{output:?}"
    );
}

#[test]
fn a_positional_path_is_read_even_when_it_looks_like_an_option() {
    let path = concat!("./--help-gateway-cli-test-", env!("CARGO_PKG_VERSION"));
    let output = gateway(&[path, "--help"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("NotFound"),
        "{output:?}"
    );
}
