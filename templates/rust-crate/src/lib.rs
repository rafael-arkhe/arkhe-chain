//! {{description}}

/// Nome canônico do crate gerado pelo template `cargo-generate` do Arkhe Chain.
pub const CRATE_NAME: &str = "{{project-name}}";

/// Verificação básica determinística do crate.
pub fn healthcheck() -> &'static str {
    CRATE_NAME
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthcheck_retorna_nome_do_crate() {
        assert_eq!(healthcheck(), CRATE_NAME);
    }
}
