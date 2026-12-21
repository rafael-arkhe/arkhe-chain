//! Shared BCB Pix API v2.10.0 immediate charge (`POST /cob`) request and response models.
//!
//! These wire types are authoritative for both the key-free delegated client (`arkhe-pix-bcb`)
//! and the native ICP-Brasil / mTLS PSP adapter (`arkhe-pix-bcb-native`).
//!
//! Per `docs/adr/ADR-011-receipt-not-settlement.md`, PSP charge responses (`CobResponse`) remain
//! strictly distinct from synthetic Ed25519 receipts (`arkhe-pix-receipt`) and do not by
//! themselves constitute final settlement proofs.

use crate::BcbError;
use serde::{Deserialize, Serialize};

/// BCB Pix API v2.10.0 `calendario` object for immediate charge requests (`CobSolicitada`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobCalendario {
    /// Lifetime of the charge in seconds from creation.
    pub expiracao: u32,
}

/// BCB Pix API v2.10.0 `devedor` object (CPF or CNPJ, mutually exclusive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobDevedor {
    pub nome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnpj: Option<String>,
}

/// BCB Pix API v2.10.0 `valor` object (`\d{1,10}\.\d{2}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobValor {
    pub original: String,
}

impl CobValor {
    /// Formats a non-zero cent amount into the BCB Pix API `original` decimal string.
    pub fn from_cents(amount_cents: u64) -> Result<Self, BcbError> {
        if amount_cents == 0 || amount_cents > 999_999_999_999 {
            return Err(BcbError::InvalidRequest(
                "cob amount_cents must be between 1 and 999_999_999_999",
            ));
        }
        Ok(Self {
            original: format!("{}.{:02}", amount_cents / 100, amount_cents % 100),
        })
    }

    pub fn validate(&self) -> Result<(), BcbError> {
        let Some((reais, centavos)) = self.original.split_once('.') else {
            return Err(BcbError::InvalidRequest(
                "cob valor.original must match \\d{1,10}\\.\\d{2}",
            ));
        };
        if reais.is_empty()
            || reais.len() > 10
            || centavos.len() != 2
            || !reais.bytes().all(|b| b.is_ascii_digit())
            || !centavos.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BcbError::InvalidRequest(
                "cob valor.original must match \\d{1,10}\\.\\d{2}",
            ));
        }
        let all_zero = reais.bytes().all(|b| b == b'0') && centavos.bytes().all(|b| b == b'0');
        if all_zero {
            return Err(BcbError::InvalidRequest(
                "cob valor.original must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// BCB Pix API v2.10.0 `infoAdicionais` key-value entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobInfoAdicional {
    pub nome: String,
    pub valor: String,
}

/// BCB Pix API v2.10.0 `POST /cob` immediate charge request (`CobSolicitada`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub calendario: CobCalendario,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devedor: Option<CobDevedor>,
    pub valor: CobValor,
    pub chave: String,
    #[serde(rename = "solicitacaoPagador", skip_serializing_if = "Option::is_none")]
    pub solicitacao_pagador: Option<String>,
    #[serde(rename = "infoAdicionais", skip_serializing_if = "Option::is_none")]
    pub info_adicionais: Option<Vec<CobInfoAdicional>>,
}

impl CobRequest {
    pub fn validate(&self) -> Result<(), BcbError> {
        if let Some(txid) = &self.txid {
            if !(26..=35).contains(&txid.len()) || !txid.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(BcbError::InvalidRequest(
                    "cob txid must be 26..=35 ASCII alphanumeric characters",
                ));
            }
        }
        if self.calendario.expiracao == 0 {
            return Err(BcbError::InvalidRequest(
                "cob calendario.expiracao must be greater than zero",
            ));
        }
        self.valor.validate()?;
        if self.chave.trim().is_empty() || self.chave.len() > 77 {
            return Err(BcbError::InvalidRequest(
                "cob chave must be 1..=77 characters",
            ));
        }
        if let Some(devedor) = &self.devedor {
            if devedor.nome.trim().is_empty() || devedor.nome.len() > 200 {
                return Err(BcbError::InvalidRequest(
                    "cob devedor.nome must be 1..=200 characters",
                ));
            }
            match (&devedor.cpf, &devedor.cnpj) {
                (Some(cpf), None) => {
                    if cpf.len() != 11 || !cpf.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(BcbError::InvalidRequest(
                            "cob devedor.cpf must be exactly 11 digits",
                        ));
                    }
                }
                (None, Some(cnpj)) => {
                    if cnpj.len() != 14 || !cnpj.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(BcbError::InvalidRequest(
                            "cob devedor.cnpj must be exactly 14 digits",
                        ));
                    }
                }
                _ => {
                    return Err(BcbError::InvalidRequest(
                        "cob devedor must specify exactly one of cpf or cnpj",
                    ));
                }
            }
        }
        if let Some(msg) = &self.solicitacao_pagador {
            if msg.len() > 140 {
                return Err(BcbError::InvalidRequest(
                    "cob solicitacaoPagador must be at most 140 characters",
                ));
            }
        }
        if let Some(info) = &self.info_adicionais {
            if info.len() > 50 {
                return Err(BcbError::InvalidRequest(
                    "cob infoAdicionais must contain at most 50 entries",
                ));
            }
            for item in info {
                if item.nome.is_empty()
                    || item.nome.len() > 50
                    || item.valor.is_empty()
                    || item.valor.len() > 200
                {
                    return Err(BcbError::InvalidRequest(
                        "cob infoAdicionais entry exceeds BCB Pix length bounds",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// BCB Pix API v2.10.0 `calendario` object in `CobGerada` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobCalendarioResponse {
    pub criacao: String,
    pub expiracao: u32,
}

/// BCB Pix API v2.10.0 immediate charge status (`CobGerada.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CobStatus {
    #[serde(rename = "ATIVA")]
    Ativa,
    #[serde(rename = "CONCLUIDA")]
    Concluida,
    #[serde(rename = "REMOVIDA_PELO_USUARIO_RECEBEDOR")]
    RemovidaPeloUsuarioRecebedor,
    #[serde(rename = "REMOVIDA_PELO_PSP")]
    RemovidaPeloPsp,
}

/// BCB Pix API v2.10.0 `POST /cob` charge creation response (`CobGerada`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobResponse {
    pub txid: String,
    pub revisao: u32,
    pub status: CobStatus,
    pub calendario: CobCalendarioResponse,
    pub valor: CobValor,
    pub chave: String,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(rename = "pixCopiaECola", default)]
    pub pix_copia_e_cola: Option<String>,
    #[serde(rename = "solicitacaoPagador", default)]
    pub solicitacao_pagador: Option<String>,
}

impl CobResponse {
    pub fn validate(&self) -> Result<(), BcbError> {
        if !(26..=35).contains(&self.txid.len())
            || !self.txid.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(BcbError::InvalidGatewayResponse(
                "txid must be 26..=35 ASCII alphanumeric characters".into(),
            ));
        }
        if self.calendario.criacao.trim().is_empty() {
            return Err(BcbError::InvalidGatewayResponse(
                "calendario.criacao must not be empty".into(),
            ));
        }
        self.valor
            .validate()
            .map_err(|err| BcbError::InvalidGatewayResponse(err.to_string()))?;
        if self.chave.trim().is_empty() {
            return Err(BcbError::InvalidGatewayResponse(
                "chave must not be empty".into(),
            ));
        }
        Ok(())
    }
}
