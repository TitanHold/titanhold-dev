use std::fs;
use std::path::{Path, PathBuf};

fn collect_repo_files(root: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(root).expect("read_dir must succeed");
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(name_str.as_ref(), ".git" | "target") {
                continue;
            }
            collect_repo_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn repo_contains_no_private_identifiers_internal_hosts_or_stale_alpha_banner() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();

    let mut files = Vec::new();
    collect_repo_files(&repo_root, &mut files);
    assert!(!files.is_empty(), "expected tracked files in workspace");

    let forbidden_path_tokens = [
        concat!("tar", "tarus"),
        concat!("titanhold", "-", "intel", "-sync"),
        concat!("titanhold", "-", "intel", "-contract"),
    ];

    let forbidden_exact = [
        concat!("TitanHold", "-", "Intel"),
        concat!("DOCS", "_DB"),
        concat!("Builder", "Watchdog", "DO"),
    ];

    let forbidden_ci = [
        concat!("ops.", "titanhold.", "ca"),
        concat!("titanhold", "-", "intel", "-", "protected"),
        concat!("1ng.", "cloudflareaccess.", "com"),
        concat!("tar", "tarus"),
        concat!("guap", "-ai"),
        concat!("Mne", "mosyne"),
        concat!("Phoe", "be"),
        concat!("Py", "Wind"),
        concat!("Not Ready ", "for Public Use"),
        concat!("C:\\Users\\", "andre"),
        concat!("/home/", "andre"),
    ];

    let mut violations = Vec::new();

    for path in files {
        let rel = path
            .strip_prefix(&repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let rel_lower = rel.to_ascii_lowercase();

        for tok in &forbidden_path_tokens {
            if rel_lower.contains(tok) {
                violations.push(format!("{rel}: prohibited path token '{tok}'"));
            }
        }

        let bytes = fs::read(&path).expect("file must be readable");
        if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            violations.push(format!("{rel}: UTF-8 BOM is prohibited"));
        }

        let Ok(content) = std::str::from_utf8(&bytes) else {
            continue;
        };

        for tok in &forbidden_exact {
            if content.contains(tok) {
                violations.push(format!("{rel}: prohibited exact identifier '{tok}'"));
            }
        }

        let stripped_crate_ids = content
            .replace(concat!("titanhold", "-", "intel", "-proto"), "")
            .replace(concat!("titanhold", "_", "intel", "_proto"), "")
            .replace(concat!("titanhold", "-", "intel", ".ops-hub.v1"), "");
        let stripped_lower = stripped_crate_ids.to_ascii_lowercase();

        if stripped_lower.contains(concat!("titanhold", "-", "intel")) {
            violations.push(format!(
                "{rel}: prohibited private repo/service reference outside crate/protocol IDs"
            ));
        }

        let lower = content.to_ascii_lowercase();
        for tok in &forbidden_ci {
            let tok_lower = tok.to_ascii_lowercase();
            if lower.contains(&tok_lower) {
                violations.push(format!(
                    "{rel}: prohibited private/internal token '{tok_lower}'"
                ));
            }
        }

        if lower.contains(concat!("pao", "lucci")) && lower.contains(concat!("eng", "ineer")) {
            violations.push(format!(
                "{rel}: protected-title violation (prohibited title alongside attribution)"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Public hygiene violations detected:\n{}",
        violations.join("\n")
    );
}
