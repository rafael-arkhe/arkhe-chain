//! Camada de localização compartilhada do ecossistema Arkhe.
//!
//! - Idioma padrão: `pt-BR`.
//! - Idioma opcional suportado: `en-US`.
//! - Precedência de resolução: `ARKHE_LANG` -> `LANG` -> `pt-BR`.
//! - Catálogos embutidos em tempo de compilação (zero I/O em runtime, 100% offline).
//! - Sem dependência de `thiserror` ou bibliotecas externas.

use std::env;
use std::fmt;

/// Idiomas suportados pelos catálogos embutidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    PtBr,
    EnUs,
}

impl Locale {
    /// Identificador BCP-47 canônico do idioma.
    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::PtBr => "pt-BR",
            Locale::EnUs => "en-US",
        }
    }

    /// Normaliza uma tag de idioma (ex.: `en-US`, `en_US.UTF-8`, `pt-BR`, `pt_BR.UTF-8`).
    ///
    /// Tags neutras como `C`, `POSIX` ou strings vazias retornam `None` para que o
    /// resolvedor avance na cadeia de precedência (`ARKHE_LANG` -> `LANG` -> `pt-BR`).
    pub fn from_tag(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let base = trimmed
            .split(['.', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .replace('_', "-")
            .to_ascii_lowercase();

        if base.is_empty() || base == "c" || base == "posix" {
            return None;
        }
        if base == "en" || base.starts_with("en-") {
            return Some(Locale::EnUs);
        }
        if base == "pt" || base.starts_with("pt-") {
            return Some(Locale::PtBr);
        }
        None
    }

    /// Resolve o idioma a partir de valores explícitos de `ARKHE_LANG` e `LANG`.
    pub fn from_env_vars(arkhe_lang: Option<&str>, lang: Option<&str>) -> Self {
        if let Some(locale) = arkhe_lang.and_then(Self::from_tag) {
            return locale;
        }
        if let Some(locale) = lang.and_then(Self::from_tag) {
            return locale;
        }
        Locale::PtBr
    }

    /// Resolve o idioma ativo no processo: `ARKHE_LANG` -> `LANG` -> `pt-BR`.
    pub fn active() -> Self {
        let arkhe_lang = env::var("ARKHE_LANG").ok();
        let lang = env::var("LANG").ok();
        Self::from_env_vars(arkhe_lang.as_deref(), lang.as_deref())
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

mod generated {
    use super::Locale;
    include!(concat!(env!("OUT_DIR"), "/catalog_gen.rs"));
}

/// Lista ordenada de todas as chaves presentes nos catálogos embutidos.
pub fn keys() -> &'static [&'static str] {
    generated::KEYS
}

/// Verifica se uma chave existe nos catálogos embutidos.
pub fn contains_key(key: &str) -> bool {
    generated::lookup(Locale::PtBr, key).is_some()
}

/// Resolve uma chave no idioma informado, com fallback garantido para `pt-BR`.
pub fn t_for<'a>(locale: Locale, key: &'a str) -> &'a str {
    generated::lookup(locale, key)
        .or_else(|| generated::lookup(Locale::PtBr, key))
        .unwrap_or(key)
}

/// Resolve uma chave no idioma ativo (`ARKHE_LANG` -> `LANG` -> `pt-BR`).
pub fn t(key: &str) -> &str {
    t_for(Locale::active(), key)
}

/// Resolve uma chave no idioma informado e substitui placeholders `{nome}`.
pub fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut rendered = t_for(locale, key).to_string();
    for (name, value) in args {
        let placeholder = format!("{{{name}}}");
        rendered = rendered.replace(&placeholder, value);
    }
    rendered
}

/// Resolve uma chave no idioma ativo e substitui placeholders `{nome}`.
pub fn t_fmt(key: &str, args: &[(&str, &str)]) -> String {
    t_fmt_for(Locale::active(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_arkhe_lang_over_lang_over_default_pt_br() {
        assert_eq!(Locale::from_env_vars(None, None), Locale::PtBr);
        assert_eq!(Locale::from_env_vars(None, Some("C.UTF-8")), Locale::PtBr);
        assert_eq!(Locale::from_env_vars(None, Some("POSIX")), Locale::PtBr);
        assert_eq!(
            Locale::from_env_vars(None, Some("en_US.UTF-8")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_env_vars(Some("pt-BR"), Some("en_US.UTF-8")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_env_vars(Some("en-US"), Some("pt_BR.UTF-8")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_env_vars(Some(""), Some("en_US.UTF-8")),
            Locale::EnUs
        );
    }

    #[test]
    fn all_keys_resolve_in_both_locales_and_are_non_empty() {
        assert!(!keys().is_empty());
        for &k in keys() {
            assert!(contains_key(k));
            let pt = t_for(Locale::PtBr, k);
            let en = t_for(Locale::EnUs, k);
            assert!(!pt.is_empty(), "empty pt-BR value for {k}");
            assert!(!en.is_empty(), "empty en-US value for {k}");
        }
    }
}
