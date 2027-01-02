//! Shared BCB Pix API v2.10.0 settlement (`GET /pix/{e2eid}`) models and validators.
//!
//! Per `docs/adr/ADR-011-receipt-not-settlement.md`, `PixSettlementResponse` represents a
//! PSP-confirmed settlement record fetched via `GET /pix/{e2eid}` over mTLS and is
//! strictly distinct from synthetic Ed25519 receipts (`arkhe-pix-receipt`).

use crate::cob::CobValor;
use crate::BcbError;
use serde::{Deserialize, Serialize};

/// Validates a BCB Pix `txid` (26..=35 ASCII alphanumeric characters).
pub fn validate_txid(txid: &str) -> Result<(), BcbError> {
    if !(26..=35).contains(&txid.len()) || !txid.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(BcbError::InvalidRequest(
            "pix txid must be 26..=35 ASCII alphanumeric characters",
        ));
    }
    Ok(())
}

/// Validates a BCB Pix `endToEndId` (32 ASCII alphanumeric characters starting with `E`).
pub fn validate_e2eid(e2eid: &str) -> Result<(), BcbError> {
    if e2eid.len() != 32
        || !e2eid.starts_with('E')
        || !e2eid.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(BcbError::InvalidRequest(
            "pix endToEndId must be 32 ASCII alphanumeric characters starting with 'E'",
        ));
    }
    Ok(())
}

/// BCB Pix API v2.10.0 `devolucao.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixDevolucaoStatus {
    #[serde(rename = "EM_PROCESSAMENTO")]
    EmProcessamento,
    #[serde(rename = "DEVOLVIDO")]
    Devolvido,
    #[serde(rename = "NAO_REALIZADO")]
    NaoRealizado,
}

/// BCB Pix API v2.10.0 `devolucao.horario`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixDevolucaoHorario {
    pub solicitacao: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liquidacao: Option<String>,
}

/// BCB Pix API v2.10.0 refund entry (`devolucoes[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixDevolucao {
    pub id: String,
    #[serde(rename = "rtrId")]
    pub rtr_id: String,
    pub valor: String,
    pub horario: PixDevolucaoHorario,
    pub status: PixDevolucaoStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
}

/// BCB Pix API v2.10.0 `GET /pix/{e2eid}` settlement record returned by the receiving PSP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixSettlementResponse {
    #[serde(rename = "endToEndId")]
    pub end_to_end_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub valor: String,
    pub horario: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chave: Option<String>,
    #[serde(
        rename = "infoPagador",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub info_pagador: Option<String>,
    #[serde(default)]
    pub devolucoes: Vec<PixDevolucao>,
}

impl PixSettlementResponse {
    pub fn validate(&self) -> Result<(), BcbError> {
        validate_e2eid(&self.end_to_end_id).map_err(|_| {
            BcbError::InvalidGatewayResponse(
                "endToEndId must be 32 ASCII alphanumeric characters starting with 'E'".into(),
            )
        })?;
        if let Some(txid) = &self.txid {
            validate_txid(txid).map_err(|_| {
                BcbError::InvalidGatewayResponse(
                    "txid must be 26..=35 ASCII alphanumeric characters".into(),
                )
            })?;
        }
        let val = CobValor {
            original: self.valor.clone(),
        };
        val.validate()
            .map_err(|err| BcbError::InvalidGatewayResponse(err.to_string()))?;
        if self.horario.trim().is_empty() {
            return Err(BcbError::InvalidGatewayResponse(
                "pix horario must not be empty".into(),
            ));
        }
        for dev in &self.devolucoes {
            if dev.id.trim().is_empty() || dev.rtr_id.trim().is_empty() {
                return Err(BcbError::InvalidGatewayResponse(
                    "pix devolucao id and rtrId must not be empty".into(),
                ));
            }
            let dev_val = CobValor {
                original: dev.valor.clone(),
            };
            dev_val
                .validate()
                .map_err(|err| BcbError::InvalidGatewayResponse(err.to_string()))?;
        }
        Ok(())
    }
}
