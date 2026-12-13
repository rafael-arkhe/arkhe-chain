# Raízes ICP-Brasil (AC-Raiz / ITI)

Este diretório contém os certificados públicos oficiais da Autoridade Certificadora Raiz Brasileira (AC-Raiz) publicados pelo Instituto Nacional de Tecnologia da Informação (ITI) em `https://www.gov.br/iti/pt-br/assuntos/repositorio/repositorio-ac-raiz`.

| Arquivo | CN | Validade (UTC) | SHA-256 |
|---|---|---|---|
| `ICP-Brasilv5.pem` | Autoridade Certificadora Raiz Brasileira v5 | 2016-03-02 a 2029-03-02 | `CA:A5:3F:C6:09:1C:69:51:88:7C:97:6E:37:8F:6E:F8:9A:A6:37:7C:55:D9:7B:64:75:42:2B:71:ED:7E:9B:17` |
| `ICP-Brasilv10.pem` | Autoridade Certificadora Raiz Brasileira v10 | 2019-07-01 a 2032-07-01 | `6E:0B:FF:06:9A:26:99:4C:15:DE:2C:48:88:CC:54:AF:84:88:2E:54:95:B7:FB:F6:6B:E9:CC:FF:EC:74:89:F6` |
| `ICP-Brasilv11.pem` | Autoridade Certificadora Raiz Brasileira v11 | 2019-07-01 a 2032-07-01 | `14:06:71:00:58:18:0F:A4:08:1A:AB:3F:24:6F:17:02:42:9C:55:2A:11:FA:31:43:B8:4C:88:CB:3A:B8:E5:E7` |
| `ICP-Brasilv12.pem` | Autoridade Certificadora Raiz Brasileira v12 | 2024-10-22 a 2037-10-22 | `D8:47:8E:37:CE:19:C6:90:CF:65:73:81:E6:8F:E6:00:E4:E1:A0:42:53:68:30:F0:68:47:E0:3E:55:4C:4B:01` |

Operadores podem rotacionar ou sobrescrever as âncoras de confiança em tempo de execução via `TrustAnchorStore::from_override_path` ou `--root-ca-override` sem recompilar o binário.
