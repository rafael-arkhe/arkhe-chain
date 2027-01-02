use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("ler diretório src/") {
        let entry = entry.expect("entrada de diretório válida");
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Remove blocos `#[cfg(test)]` / `#[cfg(all(test, ...))]` e comentários de linha
/// para auditar apenas chamadas de produção.
fn production_lines_without_cfg_test(source: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut in_cfg_attr = false;
    let mut cfg_attr_buf = String::new();
    let mut pending_test_block = false;
    let mut skip_brace_depth: usize = 0;

    for (idx, raw_line) in source.lines().enumerate() {
        let code_line = raw_line.split("//").next().unwrap_or("");
        let trimmed = code_line.trim();

        if skip_brace_depth > 0 {
            for ch in code_line.chars() {
                if ch == '{' {
                    skip_brace_depth += 1;
                } else if ch == '}' {
                    skip_brace_depth = skip_brace_depth.saturating_sub(1);
                }
            }
            continue;
        }

        if pending_test_block {
            let mut saw_open = false;
            for ch in code_line.chars() {
                if ch == '{' {
                    skip_brace_depth += 1;
                    saw_open = true;
                } else if ch == '}' && skip_brace_depth > 0 {
                    skip_brace_depth -= 1;
                }
            }
            if saw_open {
                pending_test_block = false;
            }
            continue;
        }

        if in_cfg_attr {
            cfg_attr_buf.push_str(trimmed);
            if trimmed.contains(")]") {
                in_cfg_attr = false;
                let compact: String = cfg_attr_buf
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if compact.contains("cfg(test)")
                    || compact.contains("cfg(all(test,")
                    || compact.contains(",test)")
                    || compact.contains(",test,")
                {
                    pending_test_block = true;
                }
                cfg_attr_buf.clear();
            }
            continue;
        }

        if trimmed.starts_with("#[cfg(") {
            if trimmed.contains(")]") {
                let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("cfg(test)")
                    || compact.contains("cfg(all(test,")
                    || compact.contains(",test)")
                    || compact.contains(",test,")
                {
                    pending_test_block = true;
                    continue;
                }
            } else {
                in_cfg_attr = true;
                cfg_attr_buf.clear();
                cfg_attr_buf.push_str(trimmed);
                continue;
            }
        }

        out.push((idx + 1, code_line));
    }
    out
}

#[test]
fn f01_audit_no_unallowlisted_serde_json_from_slice_or_from_str_in_src() {
    // Única exceção auditada: `aid/jcs.rs` usa o `Visitor` customizado `Strict`
    // (RFC 8785 / AID v1.0-rc5) que já rejeita chaves duplicadas, floats e inteiros fora de faixa.
    const ALLOWLISTED_REL_PATHS: &[&str] = &["aid/jcs.rs"];

    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();

    let mut violations = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&src_dir)
            .expect("caminho sob src/")
            .to_string_lossy()
            .replace('\\', "/");
        if ALLOWLISTED_REL_PATHS.contains(&rel.as_str()) {
            continue;
        }
        let content = std::fs::read_to_string(&file).expect("ler arquivo .rs");
        for (line_no, line) in production_lines_without_cfg_test(&content) {
            if line.contains("serde_json::from_slice") || line.contains("serde_json::from_str") {
                violations.push(format!("{rel}:{line_no}: {}", line.trim()));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Chamadas de produção a serde_json::from_slice/from_str violam AACA-F0.1 (use crate::from_json_*_strict):\n{}",
        violations.join("\n")
    );
}
