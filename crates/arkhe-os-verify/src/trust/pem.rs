#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PemType {
    Certificate,
    PublicKey,
    PrivateKey,
    RsaPrivateKey,
    EcPrivateKey,
}

#[derive(Debug, Clone)]
pub struct PemBlock {
    pub block_type: PemType,
    pub contents: Vec<u8>,
}

pub fn parse_pem(input: &str) -> Result<Vec<PemBlock>, String> {
    let mut blocks = Vec::new();
    let mut lines = input.lines();

    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") && line.ends_with("-----") {
            let label = &line[11..line.len() - 5];
            let block_type = match label {
                "CERTIFICATE" => PemType::Certificate,
                "PUBLIC KEY" => PemType::PublicKey,
                "PRIVATE KEY" => PemType::PrivateKey,
                "RSA PRIVATE KEY" => PemType::RsaPrivateKey,
                "EC PRIVATE KEY" => PemType::EcPrivateKey,
                _ => return Err(format!("Unsupported PEM label: {}", label)),
            };

            let mut base64_buf = String::new();
            let end_marker = format!("-----END {}-----", label);
            let mut found_end = false;

            for next_line in lines.by_ref() {
                let trimmed = next_line.trim();
                if trimmed == end_marker {
                    found_end = true;
                    break;
                }
                base64_buf.push_str(trimmed);
            }

            if !found_end {
                return Err(format!("Unterminated PEM block for {}", label));
            }

            let contents = simple_base64_decode(&base64_buf)?;
            blocks.push(PemBlock {
                block_type,
                contents,
            });
        }
    }

    if blocks.is_empty() {
        Err("No valid PEM blocks found".into())
    } else {
        Ok(blocks)
    }
}

fn simple_base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;

    for &b in input.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return Err(format!("Invalid base64 char: {}", b as char)),
        };

        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }

    Ok(out)
}
