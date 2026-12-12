#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerElement {
    pub tag: u8,
    pub payload: Vec<u8>,
}

pub fn parse_der(input: &[u8]) -> Result<Vec<DerElement>, String> {
    let mut elements = Vec::new();
    let mut offset = 0;

    while offset < input.len() {
        if offset + 2 > input.len() {
            return Err("Unexpected EOF reading DER tag/length".into());
        }

        let tag = input[offset];
        offset += 1;

        let len_byte = input[offset];
        offset += 1;

        let length = if len_byte & 0x80 == 0 {
            len_byte as usize
        } else {
            let num_bytes = (len_byte & 0x7F) as usize;
            if num_bytes == 0 || num_bytes > 4 || offset + num_bytes > input.len() {
                return Err("Invalid DER length encoding".into());
            }
            let mut l = 0usize;
            for _ in 0..num_bytes {
                l = (l << 8) | (input[offset] as usize);
                offset += 1;
            }
            l
        };

        if offset + length > input.len() {
            return Err("DER element payload overflows input length".into());
        }

        let payload = input[offset..offset + length].to_vec();
        offset += length;

        elements.push(DerElement { tag, payload });
    }

    if elements.is_empty() {
        Err("Empty DER buffer".into())
    } else {
        Ok(elements)
    }
}
