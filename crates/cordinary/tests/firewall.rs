//! Hard dependency & zero-I/O firewall assertions for `crates/cordinary`.
//!
//! `crates/cordinary` MUST remain a pure cryptographic protocol kernel:
//! zero dependency on `cordinary-client`, `tokio`, sockets, filesystem crates,
//! or `Lico`, and zero `std::fs` / `std::net` usage in production sources.

use std::fs;
use std::path::Path;

#[test]
fn cordinary_manifest_forbids_prohibited_dependencies() {
    let manifest = include_str!("../Cargo.toml");
    let prohibited = [
        "cordinary-client",
        "tokio",
        "tokio-rustls",
        "tokio-tungstenite",
        "rustls",
        "mio",
        "socket2",
        "reqwest",
        "ureq",
        "hyper",
        "rusqlite",
        "sqlx",
        "lico",
        "orditela",
    ];
    for dep in prohibited {
        assert!(
            !manifest.lines().any(|line| {
                let trimmed = line.trim_start();
                !trimmed.starts_with('#')
                    && (trimmed.starts_with(&format!("{dep} "))
                        || trimmed.starts_with(&format!("{dep}="))
                        || trimmed.contains(&format!("\"{dep}\"")))
            }),
            "prohibited dependency `{dep}` detected in crates/cordinary/Cargo.toml"
        );
    }
    assert!(manifest.contains("[lints]\nworkspace = true"));
    let workspace = include_str!("../../../Cargo.toml");
    assert!(workspace.contains("[workspace.lints.rust]\nunsafe_code = \"forbid\""));
}

#[test]
fn cordinary_production_sources_contain_zero_io_or_product_imports() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_dir];
    let forbidden_tokens = [
        "std::fs",
        "std::net",
        "std::process",
        "TcpStream",
        "UdpSocket",
        "UnixStream",
        "tokio::",
        "cordinary_client",
    ];

    let mut inspected = 0_usize;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read src dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                inspected += 1;
                let source = fs::read_to_string(&path).expect("read source file");
                // Only inspect non-test production code (before `#[cfg(test)]`).
                let prod_slice = source.split("#[cfg(test)]").next().unwrap_or(&source);
                for token in forbidden_tokens {
                    assert!(
                        !prod_slice.contains(token),
                        "prohibited I/O or layering token `{token}` found in {}",
                        path.display()
                    );
                }
            }
        }
    }
    assert!(
        inspected >= 15,
        "expected to inspect all cordinary src files"
    );
}
