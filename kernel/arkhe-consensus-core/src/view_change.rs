//! Motorista de troca de visão (`ViewChangeDriver`) para recuperação automática
//! de divisões de rodada (round-0 splits) via timeouts exponenciais.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::quorum_cert::ConsensusCoreError;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewChangeConfig {
    pub base_timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub max_round: u32,
}

impl Default for ViewChangeConfig {
    fn default() -> Self {
        Self {
            base_timeout_ms: 500,
            max_timeout_ms: 16_000,
            max_round: 64,
        }
    }
}

/// Controla o avanço determinístico de `(height, round)` quando uma rodada não
/// atinge quórum dentro do timeout configurado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewChangeDriver {
    height: u64,
    current_round: u32,
    config: ViewChangeConfig,
}

impl ViewChangeDriver {
    pub fn new(height: u64, config: ViewChangeConfig) -> Self {
        Self {
            height,
            current_round: 0,
            config,
        }
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn current_round(&self) -> u32 {
        self.current_round
    }

    pub fn config(&self) -> &ViewChangeConfig {
        &self.config
    }

    /// Calcula o timeout da rodada atual com backoff exponencial limitado.
    pub fn current_timeout(&self) -> Duration {
        self.timeout_for_round(self.current_round)
    }

    pub fn timeout_for_round(&self, round: u32) -> Duration {
        let shift = round.min(20);
        let factor = 1u64 << shift;
        let ms = self
            .config
            .base_timeout_ms
            .saturating_mul(factor)
            .min(self.config.max_timeout_ms.max(self.config.base_timeout_ms));
        Duration::from_millis(ms.max(1))
    }

    /// Avança para a próxima rodada após expiração de timeout na altura atual.
    pub fn on_round_timeout(&mut self) -> Result<u32, ConsensusCoreError> {
        if self.current_round >= self.config.max_round {
            return Err(ConsensusCoreError::MaxRoundExceeded {
                height: self.height,
                max_round: self.config.max_round,
            });
        }
        self.current_round = self.current_round.saturating_add(1);
        Ok(self.current_round)
    }

    /// Avança rapidamente para uma rodada superior observada na mesma altura.
    pub fn on_higher_round_observed(&mut self, height: u64, round: u32) -> bool {
        if height == self.height && round > self.current_round && round <= self.config.max_round {
            self.current_round = round;
            true
        } else {
            false
        }
    }

    /// Reinicia o driver para a próxima altura após um commit finalizado.
    pub fn on_height_committed(&mut self, committed_height: u64) {
        if committed_height >= self.height {
            self.height = committed_height.saturating_add(1);
            self.current_round = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_change_driver_advances_rounds_and_resets_on_commit() {
        let mut driver = ViewChangeDriver::new(
            1,
            ViewChangeConfig {
                base_timeout_ms: 100,
                max_timeout_ms: 400,
                max_round: 3,
            },
        );
        assert_eq!(driver.height(), 1);
        assert_eq!(driver.current_round(), 0);
        assert_eq!(driver.current_timeout(), Duration::from_millis(100));

        assert_eq!(driver.on_round_timeout().unwrap(), 1);
        assert_eq!(driver.current_timeout(), Duration::from_millis(200));

        assert_eq!(driver.on_round_timeout().unwrap(), 2);
        assert_eq!(driver.current_timeout(), Duration::from_millis(400));

        assert_eq!(driver.on_round_timeout().unwrap(), 3);
        assert_eq!(driver.current_timeout(), Duration::from_millis(400));

        assert!(matches!(
            driver.on_round_timeout(),
            Err(ConsensusCoreError::MaxRoundExceeded {
                height: 1,
                max_round: 3
            })
        ));

        driver.on_height_committed(1);
        assert_eq!(driver.height(), 2);
        assert_eq!(driver.current_round(), 0);
    }
}
