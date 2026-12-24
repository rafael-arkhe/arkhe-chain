# Arkhe Melodic Pipeline v11
### Bancada de Musicologia Forense e Similaridade Melódica
**Estudo de Caso de Benchmark: Jorge Ben ("Taj Mahal", 1972) × Rod Stewart ("Da Ya Think I'm Sexy?", 1978)**

---

## 1. Visão Geral

**Arkhe Melodic Pipeline** é um pipeline de musicologia forense e laboratório web interativo para quantificar derivação melódica e violação de direitos autorais. Ele combina proveniência de identidade, fingerprinting de áudio, embeddings profundos de áudio, extração monofônica de skyline, alinhamento de sequências Smith-Waterman invariante a transposição e calibração conforme livre de distribuição.

### O Precedente Histórico
- **Obra A**: Jorge Ben (Jorge Ben Jor) — *"Taj Mahal"* (originalmente gravada em 1972 em *Ben*, regravada em 1976 em *África Brasil*).
  - Motivo principal: o marcante gancho vocal scat do refrão (*"Te-te-retete, te-te-retete, te-te-retete..."*).
- **Obra B**: Rod Stewart — *"Da Ya Think I'm Sexy?"* (1978, *Blondes Have More Fun*).
  - Gancho principal de sintetizador e refrão vocal (*"If you want my body and you think I'm sexy..."*).
- **Veredito Histórico**: Após ações de direitos autorais no Brasil e nos Estados Unidos, Rod Stewart reconheceu em sua autobiografia de 2012 que havia absorvido a melodia durante o Carnaval no Rio de Janeiro, resultando em "plágio subconsciente" não intencional. As partes firmaram acordo extrajudicial, redirecionando 100% dos royalties de composição de Stewart da canção para a UNICEF perpetuamente.

---

## 2. Arquitetura Forense em Cinco Estágios

```
Audio Files (Target A & B)
   │
   ├─► Stage 1: MusicBrainz Provenance (MBID, Works, Artists, Composers, ISRCs, ISWCs)
   ├─► Stage 2: Deezer Cross-Referencing (ISRC Streaming Catalog Validation)
   ├─► Stage 3: AcoustID Gate (Chromaprint Fingerprinting, score ≥ 0.90 threshold)
   ├─► Stage 4: ACRCloud Identification (OpenAPI JWT Bearer Token / HMAC)
   ├─► Stage 4b: CLAP Audio Embeddings (512-dimensional multimodal latent cosine similarity)
   └─► Stage 5: Melodic Extraction & Alignment
          │
          ├─► Demucs Lead Vocal Stem Isolation (`--two-stems=vocals`)
          ├─► Basic-Pitch Neural MIDI Transcription
          ├─► Monophonic Skyline Filter (`extract_skyline`, `overlap_ratio=0.5`)
          ├─► Transposition-Invariant Relative Intervals (`pitch[i+1] - pitch[i]`)
          ├─► Smith-Waterman Local Sequence Alignment (±1 semitone tolerance)
          └─► Conformal Prediction Null Calibration (Guaranteed False Positive Rate ≤ α)
```

---

## 3. Fundamentos Matemáticos

### 3.1 Extração de Linha Principal por Skyline
O contorno skyline monofônico isola a voz musical mais aguda ao longo do tempo:
$$\text{skyline}(t) = \max \{ p \mid (t_{\text{start}}, t_{\text{end}}, p) \in \text{Events}(t) \}$$
Notas sustentadas só ocultam novos ataques se sua duração restante exceder `overlap_ratio` (0,5).

### 3.2 Intervalos Relativos Invariantes a Transposição
$$\Delta_i = p_{i+1} - p_{i}$$
Independentemente de uma melodia ser cantada em ré menor ou transposta para fá maior ou lá menor, a série de intervalos relativos permanece 100% congruente, impedindo que a transposição de tonalidade burle a detecção.

### 3.3 Alinhamento Local Smith-Waterman
$$H[i, j] = \max \begin{cases} 0 \\ H[i-1, j-1] + s(\Delta^A_i, \Delta^B_j) \\ H[i-1, j] + g \\ H[i, j-1] + g \end{cases}$$
onde:
$$s(\Delta^A_i, \Delta^B_j) = \begin{cases} +2 & \text{if } |\Delta^A_i - \Delta^B_j| \le \text{tolerance} \\ -1 & \text{otherwise} \end{cases}, \quad g = -1$$

Pontuação normalizada de cobertura:
$$\text{Score}_{\text{norm}} = \frac{\max(H)}{\text{match} \times \min(m, n)}$$

### 3.4 Calibração Conforme Negativa
Para evitar cortes arbitrários, um conjunto curado de pares negativos empíricos (obras não relacionadas de séculos e gêneros musicais distintos) define a distribuição nula. O limiar de decisão $\tau$ é escolhido como a $k$-ésima estatística de ordem:
$$k = \left\lceil (n_{\text{cal}} + 1)(1 - \alpha) \right\rceil$$
Sob permutabilidade, isso fornece garantia de amostra finita de que a Taxa de Falsos Positivos (FPR) é limitada por $\alpha$ (ex.: 5%) sem presumir normalidade gaussiana.

---

## 4. Executando o Pipeline via CLI

### Execução Básica
```bash
python3 arkhe_melodic_pipeline.py \
  --audio-a "data/audio/taj_mahal_1972.wav" \
  --audio-b "data/audio/da_ya_think_1978.wav" \
  --midi-a "data/midi/taj_mahal.mid" \
  --midi-b "data/midi/da_ya_think.mid" \
  --calibration-pairs "calibration_pairs.json" \
  --alpha 0.05 \
  --out "arkhe_report.json"
```

### Opções
- `--config <path>`: Carrega a configuração de um arquivo JSON (ex.: `arkhe_config.json`).
- `--skip-identity`: Ignora os estágios de identidade em rede (MusicBrainz, Deezer, AcoustID, ACRCloud).
- `--skip-melody`: Ignora o Estágio 5 de extração melódica.
- `--no-separation`: Ignora a separação de stems Demucs; transcreve a mixagem completa de áudio.
- `--calibration-pairs <path>`: Arquivo JSON especificando pares positivos e negativos de benchmark.
- `--alpha <float>`: Limite alvo de taxa de falsos positivos (padrão: 0.05).

---

## 5. Recursos do Estúdio Web

- **Mapa de Calor Interativo de Programação Dinâmica**: Inspeção completa da matriz 2D com rastreamento de recorrência por célula e controles deslizantes de parâmetros (Tolerância, Match, Mismatch, Gap).
- **Sintetizador Melódico Web Audio**: Reprodução solo ou alinhamento estéreo duplo (Esquerda: Ben Jor, Direita: Stewart) para ouvir a congruência do gancho em tempo real.
- **Piano Roll Visual Duplo**: Iluminação dinâmica de notas sincronizada com a reprodução do sintetizador em tempo real.
- **Laboratório de Calibração Conforme**: Visualizador interativo de distribuição nula com métricas ROC ao vivo (Limiar, Recall, FPR, Precisão, F1-Score).
- **Relatório Criptográfico**: Geração de JSON canônico RFC 8785 e encadeamento de hashes SHA-256.

---

## 6. Credenciais e Configuração

- **AcoustID**: Configure via variável de ambiente `ACOUSTID_API_KEY` (consulte `.env.example`). Não versione chaves reais em `arkhe_config.json`, `arkhe_report.json` ou `README.md`.
- **ACRCloud**: Configure via variáveis de ambiente `ACRCLOUD_TOKEN` (OpenAPI JWT Bearer Token) ou `ACRCLOUD_ACCESS_KEY` e `ACRCLOUD_ACCESS_SECRET` (HMAC), além de `ACRCLOUD_HOST` (consulte `.env.example`).

### Rotação Obrigatória de Credenciais Expostas

Credenciais previamente versionadas no histórico Git do repositório devem ser consideradas comprometidas:

1. **AcoustID**: Revogue a chave de API anteriormente exposta no console do AcoustID, gere uma nova chave e injete-a exclusivamente via `ACOUSTID_API_KEY` no ambiente de execução ou cofre de segredos.
2. **ACRCloud**: Revogue o OpenAPI JWT Bearer Token anteriormente exposto no console do ACRCloud, emita um novo token com escopo mínimo necessário (princípio do menor privilégio) e injete-o exclusivamente via `ACRCLOUD_TOKEN` (ou `ACRCLOUD_ACCESS_KEY`/`ACRCLOUD_ACCESS_SECRET`).
3. **Verificação anti-regressão**: Execute `pytest -q apps/melodic-lab/tests/test_melodic_pipeline_governance.py` para garantir que nenhum segredo volte a ser versionado em `arkhe_config.json`, `arkhe_report.json` ou `README.md`.
