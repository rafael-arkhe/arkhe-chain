/**
 * Dictionary-backed NLP pt-BR linguistic validator using `nspell`,
 * `dictionary-pt` (Brazilian Portuguese), `dictionary-en`, and the canonical
 * `ptbr-glossary.json` (`preservedTechnicalTerms`, `forbiddenPtPtTerms`,
 * `forbiddenLiteralTranslations`, `unaccentedPtWords`, `forbiddenEnglishUiLabels`).
 *
 * Keys marked with `kind === "code"` in catalog schema v2.0.0 bypass English
 * UI phrase detection so CLI commands, Rust/Python/C code snippets, and raw
 * logs produce zero false positives.
 */

import dictionaryEn from "dictionary-en";
import dictionaryPt from "dictionary-pt";
import nspell from "nspell";

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

let cachedValidator = null;

/**
 * Common English function words and UI verbs/nouns that strongly indicate
 * untranslated English UI text when found in pt-BR catalogs or `page_title`.
 */
const STRONG_ENGLISH_UI_WORDS = new Set([
  "the", "and", "with", "from", "that", "this", "for", "your", "into", "about",
  "loading", "active", "inactive", "enabled", "disabled", "failed", "failure",
  "verified", "unverified", "pending", "warning", "error", "success", "completed",
  "detected", "rejected", "approved", "revoked", "expired", "locked", "unlocked",
  "lockout", "wizard", "setup", "settings", "management", "overview", "summary",
  "details", "history", "search", "filter", "export", "import", "download",
  "upload", "copy", "paste", "delete", "remove", "cancel", "close", "open",
  "save", "apply", "reset", "refresh", "retry", "submit", "confirm", "continue",
  "back", "next", "finish", "start", "stop", "pause", "resume", "view", "show",
  "hide", "edit", "create", "update", "inspect", "inspector", "verify",
  "verification", "binary", "server", "servers", "client", "clients", "agent",
  "agents", "policy", "policies", "rule", "rules", "alert", "alerts", "proof",
  "proofs", "receipt", "receipts", "signature", "signatures", "certificate",
  "certificates", "key", "keys", "vault", "vaults", "chain", "tree", "leaf",
  "leaves", "root", "roots", "layer", "layers", "stratum", "strata", "matrix",
  "harness", "suite", "vector", "vectors", "attack", "breach", "tamper",
  "injection", "quarantine", "purge", "rotation", "anchor", "trust", "security",
  "safety", "memory", "static", "typing", "header", "specification", "contract",
  "projection", "statement", "combinator", "verdict", "logic", "invariant",
  "invariants", "source", "cross", "language", "global", "master", "reference",
  "generator", "negative", "integration", "deterministic", "canonical",
  "architecture", "console", "palette", "command", "commands", "emergency",
  "scheduled", "calendar", "gallery", "artifacts", "artifact", "screen",
  "unlock", "approval", "execution", "mandate", "issuance", "result", "results",
  "passport", "registry", "transaction", "sibling", "comparative", "attestation",
  "forensic", "internal", "file", "files", "mismatch", "divergence", "boundary",
  "observer", "public", "transparency", "consensus", "distributed", "sealed",
  "hardware", "software", "system", "health", "state", "audit", "trail",
  "inclusion", "containment", "fidelity", "constitutional", "clipboard", "full",
  "immutable", "progress", "running", "ready", "waiting", "checking", "valid",
  "invalid", "unknown", "missing", "found", "none", "empty", "all", "only",
  "required", "optional", "default", "custom", "manual", "automatic", "auto",
  "mode", "type", "name", "value", "size", "time", "date", "count", "total",
  "average", "latency", "throughput", "uptime", "bandwidth", "usage", "limit",
  "threshold", "score", "level", "priority", "severity", "critical", "high",
  "medium", "low", "info", "passed", "pass", "fail", "skip", "skipped",
  "blocked", "allowed", "denied", "granted", "signed", "unsigned", "trusted",
  "untrusted", "healthy", "degraded", "offline", "connected", "disconnected",
  "syncing", "synced", "sealed", "unsealed", "mounted", "unmounted",
  "readonly", "writable", "immutable", "mutable", "strict", "relaxed",
  "enforced", "enforcing", "advisory", "simulation", "simulated", "target",
  "targets", "output", "input", "path", "directory", "folder", "bundle",
  "package", "module", "library", "plugin", "extension", "adapter", "bridge",
  "gateway", "router", "proxy", "worker", "process", "thread", "queue",
  "stream", "channel", "session", "account", "profile", "identity", "role",
  "permission", "permissions", "scope", "scopes", "access", "control",
  "governance", "authority", "delegate", "delegated", "quorum", "witness",
  "beacon", "epoch", "checkpoint", "snapshot", "backup", "restore", "archive",
  "record", "records", "entry", "entries", "event", "events", "report",
  "reports", "metric", "metrics", "chart", "graph", "table", "list", "grid",
  "card", "panel", "modal", "dialog", "banner", "toast", "tooltip", "button",
  "toggle", "switch", "checkbox", "radio", "dropdown", "menu", "sidebar",
  "navbar", "header", "footer", "breadcrumb", "pagination", "tabs", "tab",
  "step", "steps", "stage", "stages", "phase", "phases", "check", "checks",
  "test", "tests", "spec", "specs", "docs", "help", "support", "feedback",
  "version", "build", "release", "channel", "environment", "production",
  "staging", "development", "local", "remote", "cloud", "edge", "cluster",
  "region", "zone", "instance", "host", "port", "address", "network", "protocol",
  "transport", "cipher", "algorithm", "digest", "fingerprint", "entropy",
  "random", "zeroization", "wipe", "shred", "scrub", "isolated", "isolation",
  "sandboxed", "enclave", "attest", "measured", "boot", "secure", "unsecure",
  "compromised", "tampered", "corrupted", "forged", "spoofed", "replay",
  "split", "equivocation", "fork", "conflict", "mismatch", "drift",
  "violation", "violations", "anomaly", "anomalies", "incident", "incidents",
  "threat", "threats", "risk", "risks", "compliance", "conformance", "policy",
  "executive", "consolidated", "workspace", "deep", "dive", "persistence",
  "causal", "raw", "claim", "manifest", "vulnerability", "vulnerabilities",
  "profiles", "fundamental", "types", "types", "bindings", "stubs", "golden",
]);

/**
 * Portuguese words or accepted pt-BR technical loanwords that might not be in
 * the Hunspell dictionary (e.g. inflected forms, neologisms, brand terms).
 */
const ACCEPTED_PTBR_WORDS = new Set([
  "arkhe", "wormgraph", "catedral", "chladni", "sophia", "rekor", "cosign",
  "fulcio", "sigstore", "nostr", "radicle", "hashtree", "blossom", "diffoscope",
  "monorepo", "cockpit", "govtech", "intra", "bacen", "pix", "lgpd", "icp",
  "brasil", "spdm", "cbor", "gguf", "slsa", "wasm", "rust", "python", "ctypes",
  "mypy", "sqlx", "tailwind", "linux", "docker", "github", "nix", "enclave",
  "enclaves", "sandbox", "ledger", "pipeline", "pipelines", "checkpoint",
  "checkpoints", "hash", "hashes", "token", "tokens", "log", "logs", "commit",
  "commits", "branch", "build", "builds", "release", "releases", "deploy",
  "diff", "drift", "nonce", "salt", "seed", "byte", "bytes", "bit", "bits",
  "buffer", "offset", "cache", "cluster", "node", "nodes", "peer", "peers",
  "shard", "shards", "epoch", "slot", "stub", "stubs", "binding", "bindings",
  "gate", "gates", "beacon", "trigger", "triggers", "status", "online",
  "offline", "live", "runtime", "container", "containers", "payload", "schema",
  "webhook", "endpoint", "crate", "crates", "workspace", "maintainer",
  "maintainers", "merkle", "attest", "verificador", "verificável", "auditável",
  "criptográfico", "criptográfica", "criptográficos", "criptográficas",
  "determinístico", "determinística", "determinísticos", "determinísticas",
  "imutável", "imutáveis", "reprodutível", "reprodutíveis", "reprodutibilidade",
  "zeramento", "quarentena", "ancoragem", "atestação", "atestações", "mandato",
  "mandatos", "passaporte", "revogação", "revogações", "invariante", "invariantes",
  "triangulação", "equivocação", "adulteração", "persistência", "conformidade",
  "rastreabilidade", "observabilidade", "telemetria", "latência", "soberano",
  "soberana", "soberania", "fiduciário", "fiduciária", "pericial", "laudo",
  "minuta", "certidão", "dossiê", "dossiês", "quórum", "custódia", "carimbo",
  "portátil", "departamental", "reconciliação", "colaborador", "desbloqueio",
  "emergência", "agendadas", "calendário", "galeria", "artefato", "artefatos",
  "inspetor", "execução", "execuções", "aprovação", "emissão", "verificação",
  "transação", "recibo", "divergência", "forense", "auditor", "governança",
  "autoridade", "delegado", "inspeção", "alcançada", "distribuição", "distribuída",
  "observador", "público", "pública", "transparência", "visão", "console",
  "parada", "tela", "telas", "registro", "registros", "arquivo", "arquivos",
  "usuário", "usuários", "seção", "seções", "ação", "ações", "atualização",
  "atualizações", "atualizar", "canônico", "canônica", "canônicos", "canônicas",
  "monotônico", "monotônica", "controle", "controles", "registrado", "registrada",
  "registrados", "registradas", "baixar", "baixado", "baixada", "gerenciado",
  "gerenciada", "gerenciados", "gerenciadas", "servidores", "servidor",
  "assistente", "configuração", "configurações", "políticas", "política",
  "agentes", "agente", "sistema", "sistemas", "painel", "painéis", "resumo",
  "visão", "geral", "ativo", "ativa", "ativos", "ativas", "inativo", "inativa",
  "falha", "falhas", "sucesso", "erro", "erros", "alerta", "alertas", "aviso",
  "avisos", "crítico", "crítica", "críticos", "críticas", "métricas", "métrica",
  "coerência", "padrão", "padrões", "superfície", "íntegro", "íntegra",
  "disponível", "rolável", "mínimo", "máximo", "gráfico", "gráficos", "túnel",
  "combinador", "veredito", "projeção", "especificação", "contrato", "contratos",
  "tipagem", "estática", "cabeçalho", "arquitetura", "matriz", "referência",
  "gerador", "vetores", "vetor", "negativa", "integração", "suíte", "suítes",
  "ataque", "simulação", "violação", "violações", "rotação", "âncora", "confiança",
  "irmãos", "cadeia", "folha", "folhas", "raiz", "raízes", "camada", "camadas",
  "estrato", "estratos", "fronteira", "externa", "consenso", "selado", "selados",
  "cofre", "cofres", "bloqueio", "desbloqueado", "bloqueado", "paleta", "comandos",
  "comando", "memória", "segurança", "multi", "linguagem", "cruzada", "bruto",
  "bruta", "exportação", "importação", "relatório", "relatórios", "executivo",
  "executiva", "consolidado", "consolidada", "vulnerabilidades", "perfis",
  "perfil", "fundamentais", "tipos", "tipo", "aprofundada", "análise", "técnica",
  "técnico", "modal", "botão", "fechar", "cancelar", "salvar", "confirmar",
  "copiar", "exportar", "importar", "filtrar", "buscar", "pesquisar", "limpar",
  "reiniciar", "recarregar", "continuar", "voltar", "avançar", "concluir",
  "iniciar", "parar", "pausar", "retomar", "inspecionar", "verificar", "assinar",
  "revogar", "expurgar", "isolar", "rotacionar", "comparar", "validar", "gerar",
  "executar", "simular", "auditar", "monitorar", "gerenciar", "configurar",
  "habilitado", "desabilitado", "habilitada", "desabilitada", "conectado",
  "desconectado", "sincronizado", "sincronizando", "aguardando", "processando",
  "verificando", "concluído", "concluída", "pendente", "aprovado", "aprovada",
  "rejeitado", "rejeitada", "revogado", "revogada", "expirado", "expirada",
  "detectado", "detectada", "interceptado", "interceptada", "bloqueado",
  "bloqueada", "permitido", "permitida", "negado", "negada", "assinado",
  "assinada", "válido", "válida", "inválido", "inválida", "desconhecido",
  "ausente", "vazio", "vazia", "obrigatório", "opcional", "personalizado",
  "manual", "automático", "automática", "estrito", "estrita", "forçado",
  "aplicado", "aplicada", "isolado", "isolada", "adulterado", "adulterada",
  "corrompido", "corrompida", "comprometido", "comprometida", "íntegros",
  "saudável", "degradado", "indisponível", "pronto", "pronta", "em", "andamento",
  "para", "via", "zero", "use", "usar", "sob", "com", "sem", "por", "entre",
  "sobre", "contra", "desde", "após", "como", "mais", "menos", "muito",
  "todo", "toda", "todos", "todas", "outro", "outra", "outros", "outras",
  "cada", "qual", "quais", "quem", "onde", "quando", "quanto", "porque",
  "pois", "logo", "assim", "então", "agora", "sempre", "nunca", "ainda",
  "apenas", "também", "mesmo", "este", "esta", "estes", "estas", "esse",
  "essa", "esses", "essas", "aquele", "aquela", "isto", "isso", "aquilo",
  "pelo", "pela", "pelos", "pelas", "uma", "uns", "umas", "dos", "das",
  "nos", "nas", "aos", "não", "sim", "ser", "estar", "ter", "fazer",
  "poder", "dever", "ver", "dar", "são", "estão", "foram", "será", "serão",
  "pode", "podem", "deve", "devem", "está", "foi", "sido", "tendo", "sendo",
  "item", "itens", "base", "total", "local", "final", "real", "normal",
  "legal", "fatal", "global", "visual", "digital", "virtual", "central",
  "original", "terminal", "material", "oficial", "inicial", "parcial",
  "especial", "principal", "operacional", "constitucional", "institucional",
  "adicional", "funcional", "estrutural", "temporal", "causal", "motor",
  "fluxo", "modo", "zona", "nota", "data", "hora", "mapa", "guia", "rede",
  "rota", "porta", "chave", "prova", "regra", "lista", "grade", "bloco",
  "ciclo", "grafo", "trilha", "linha", "caixa", "barra", "faixa", "limite",
  "escopo", "índice", "código", "núcleo", "módulo", "pacote", "modelo",
  "método", "evento", "estado", "origem", "destino", "entrada", "saída",
  "leitura", "escrita", "acesso", "trava", "selo", "auditoria", "garantia",
  "lógica", "lógico", "única", "único", "básica", "básico", "física", "físico",
  "jurídica", "jurídico",
]);

/**
 * Strips non-linguistic technical tokens (URLs, paths, hashes, UUIDs, CLI flags,
 * code identifiers, numbers/units, and glossary `preservedTechnicalTerms`) before
 * dictionary-based English/Portuguese classification.
 */
function stripTechnicalTokens(text, preservedCombinedRe) {
  let cleaned = String(text);

  // If the entire trimmed string is a single kebab-case or dotted technical identifier
  // (e.g. sec-audit-mcp, agent-rag-router, witness-node-02.eu-central)
  if (/^[a-z0-9]+(?:[-.][a-z0-9]+)+$/i.test(cleaned.trim()) && /[-.]/.test(cleaned.trim())) {
    return "";
  }

  // Remove runtime interpolation placeholders like {index}, {total}, {name}
  cleaned = cleaned.replace(/\{[a-zA-Z0-9_.-]+\}/g, " ");

  // Remove URLs, custom URI schemes (e.g. NODE://ISOLATED-04), DIDs, URNs, and emails BEFORE preserved terms
  cleaned = cleaned.replace(/\b[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s,;)"']+/g, " ");
  cleaned = cleaned.replace(/\bdid:[a-z0-9]+:[^\s,;)"']+/gi, " ");
  cleaned = cleaned.replace(/\burn:[a-z0-9-]+:[^\s,;)"']+/gi, " ");
  cleaned = cleaned.replace(/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g, " ");

  // Remove hostnames / FQDNs (e.g. airgap-internal-cache.arkhe.local, rekor.sigstore.dev)
  cleaned = cleaned.replace(/\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*){2,}\b/gi, " ");

  // Remove keyboard shortcut badges like [Tab], [Esc], [Enter], [Ctrl+K]
  cleaned = cleaned.replace(/\[(?:Tab|Esc|Enter|Ctrl|Cmd|Alt|Shift|Space|Up|Down|Left|Right)(?:\+[A-Za-z0-9]+)*\]/gi, " ");

  // Remove file paths and full filenames with technical extensions
  cleaned = cleaned.replace(/(?:^|\s)[./~]?[\w-]+(?:\/[\w.-]+)+/g, " ");
  cleaned = cleaned.replace(
    /\b[a-zA-Z0-9_.-]+\.(?:json|yaml|yml|toml|rs|py|pyi|h|c|cpp|ts|tsx|js|mjs|html|css|svg|md|txt|log|tar|gz|zst|zip|pdf|png|jpg|wasm|cbor|gguf|sig|pem|der|arkhe|spdm|attest|nix|sh|sql|env|lock|bin|so|dylib|dll)\b/gi,
    " "
  );
  cleaned = cleaned.replace(/\.[a-z0-9]{1,8}(?:\.[a-z0-9]{1,6})?\b/gi, " ");

  // Remove preserved technical terms (single combined regex, longest-first)
  if (preservedCombinedRe) {
    cleaned = cleaned.replace(preservedCombinedRe, " ");
  }

  // Remove CLI flags (--foo-bar, -v)
  cleaned = cleaned.replace(/(?:^|\s)--?[a-z0-9][a-z0-9_-]*/gi, " ");

  // Remove hex literals, hashes, UUIDs, version strings, and numbers with units
  cleaned = cleaned.replace(/\b0x[0-9a-f]+\b/gi, " ");
  cleaned = cleaned.replace(/\b[0-9a-f]{8,}\b/gi, " ");
  cleaned = cleaned.replace(/\bv?\d+(?:\.\d+)+(?:-[a-z0-9.]+)?\b/gi, " ");
  cleaned = cleaned.replace(
    /\b\d+(?:[.,]\d+)?\s*(?:ms|us|ns|s|m|h|d|kb|mb|gb|tb|kib|mib|gib|hz|khz|mhz|ghz|fps|bps|kbps|mbps|px|rem|em|vw|vh|%)\b/gi,
    " "
  );

  // Remove snake_case, SCREAMING_SNAKE, and kebab-case technical identifiers containing digits/underscores
  cleaned = cleaned.replace(/\b[a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]+\b/g, " ");
  cleaned = cleaned.replace(/\b[a-z]+-[a-z0-9]+(?:-[a-z0-9]+)*\b/g, (m) => {
    const parts = m.split("-");
    if (parts.some((p) => /\d/.test(p))) return " ";
    if (parts[0] === "arkhe" || parts[0] === "lib" || parts[0] === "cargo") return " ";
    return m;
  });

  // Remove camelCase identifiers (e.g. verifyProof, getElementById)
  cleaned = cleaned.replace(/\b[a-z]+[A-Z][a-zA-Z0-9]*\b/g, " ");

  // Remove all-caps acronyms (2-6 letters like PCR, TEE, MMR, FFI, ABI, KYA, SDR, AKG, CPU, GPU, RAM, USB, ID)
  cleaned = cleaned.replace(/\b[A-Z]{2,6}\d*\b/g, " ");

  // Remove alphanumeric IDs like L0, L1, L9, G3, M19, M24, E02, INV-03, SDR-001
  cleaned = cleaned.replace(/\b[A-Z]{1,4}-?\d+[A-Z0-9-]*\b/g, " ");

  return cleaned;
}

function buildCombinedWordRe(terms, flags = "giu", disallowHyphen = false) {
  if (!terms || terms.length === 0) return null;
  const sorted = [...terms].sort((a, b) => b.length - a.length).map(escapeRegex);
  const boundary = disallowHyphen ? "[\\p{L}\\p{N}_-]" : "[\\p{L}\\p{N}_]";
  return new RegExp(`(?<!${boundary})(?:${sorted.join("|")})(?!${boundary})`, flags);
}

let cachedPtSet = null;
let cachedSpellEn = null;

function loadPtDictionarySet() {
  if (cachedPtSet) return cachedPtSet;
  const ptSet = new Set();
  const text = dictionaryPt.dic.toString("utf8");
  const lines = text.split(/\r?\n/);
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const slash = line.indexOf("/");
    const word = (slash === -1 ? line : line.slice(0, slash)).trim();
    if (word) ptSet.add(word.toLowerCase());
  }
  cachedPtSet = ptSet;
  return ptSet;
}

function loadEnSpell() {
  if (cachedSpellEn) return cachedSpellEn;
  cachedSpellEn = nspell(dictionaryEn);
  return cachedSpellEn;
}

function matchesPortugueseMorphology(lower, ptSet) {
  if (ptSet.has(lower)) return true;
  if (lower.length < 4) return false;

  // Common Portuguese plural & feminine/adverbial inflections
  if (lower.endsWith("ções") && ptSet.has(`${lower.slice(0, -4)}ção`)) return true;
  if (lower.endsWith("sões") && ptSet.has(`${lower.slice(0, -4)}são`)) return true;
  if (lower.endsWith("ões") && ptSet.has(`${lower.slice(0, -3)}ão`)) return true;
  if (lower.endsWith("ães") && ptSet.has(`${lower.slice(0, -3)}ão`)) return true;
  if (lower.endsWith("ais") && ptSet.has(`${lower.slice(0, -3)}al`)) return true;
  if (lower.endsWith("eis") && ptSet.has(`${lower.slice(0, -3)}el`)) return true;
  if (lower.endsWith("éis") && ptSet.has(`${lower.slice(0, -3)}el`)) return true;
  if (lower.endsWith("óis") && ptSet.has(`${lower.slice(0, -3)}ol`)) return true;
  if (lower.endsWith("is") && ptSet.has(`${lower.slice(0, -2)}il`)) return true;
  if (lower.endsWith("ns") && ptSet.has(`${lower.slice(0, -2)}m`)) return true;
  if (lower.endsWith("es") && ptSet.has(lower.slice(0, -2))) return true;
  if (lower.endsWith("s") && ptSet.has(lower.slice(0, -1))) return true;
  if (lower.endsWith("as") && ptSet.has(`${lower.slice(0, -2)}o`)) return true;
  if (lower.endsWith("a") && ptSet.has(`${lower.slice(0, -1)}o`)) return true;
  if (lower.endsWith("mente") && (ptSet.has(lower.slice(0, -5)) || ptSet.has(`${lower.slice(0, -5)}o`))) {
    return true;
  }
  // Common Portuguese verb inflections (-ando, -endo, -indo, -ado, -ido, -ada, -ida, -ados, -idos, -adas, -idas)
  if (lower.endsWith("ando") && ptSet.has(`${lower.slice(0, -4)}ar`)) return true;
  if (lower.endsWith("endo") && ptSet.has(`${lower.slice(0, -4)}er`)) return true;
  if (lower.endsWith("indo") && ptSet.has(`${lower.slice(0, -4)}ir`)) return true;
  if ((lower.endsWith("ados") || lower.endsWith("adas")) && ptSet.has(`${lower.slice(0, -4)}ar`)) return true;
  if ((lower.endsWith("ado") || lower.endsWith("ada")) && ptSet.has(`${lower.slice(0, -3)}ar`)) return true;
  if ((lower.endsWith("idos") || lower.endsWith("idas")) && (ptSet.has(`${lower.slice(0, -4)}ir`) || ptSet.has(`${lower.slice(0, -4)}er`))) return true;
  if ((lower.endsWith("ido") || lower.endsWith("ida")) && (ptSet.has(`${lower.slice(0, -3)}ir`) || ptSet.has(`${lower.slice(0, -3)}er`))) return true;

  return false;
}

export function createLinguisticValidator(glossary) {
  if (cachedValidator && cachedValidator.glossary === glossary) {
    return cachedValidator;
  }

  const ptSet = loadPtDictionarySet();
  const spellEn = loadEnSpell();

  const preservedTerms = [...(glossary.preservedTechnicalTerms || [])].sort(
    (a, b) => b.length - a.length
  );
  const preservedCombinedRe = buildCombinedWordRe(preservedTerms, "giu");
  const preservedLower = new Set(preservedTerms.map((t) => t.toLowerCase()));

  const ptPtEntries = Object.entries(glossary.forbiddenPtPtTerms || {});
  const ptPtMap = new Map(ptPtEntries.map(([k, v]) => [k.toLowerCase(), v]));
  const ptPtRe = buildCombinedWordRe(ptPtEntries.map(([k]) => k), "giu");

  const literalEntries = Object.entries(glossary.forbiddenLiteralTranslations || {});
  const literalMap = new Map(literalEntries.map(([k, v]) => [k.toLowerCase(), v]));
  const literalRe = buildCombinedWordRe(literalEntries.map(([k]) => k), "giu");

  const unaccentedEntries = Object.entries(glossary.unaccentedPtWords || {});
  const unaccentedMap = new Map(unaccentedEntries.map(([k, v]) => [k.toLowerCase(), v]));
  const unaccentedRe = buildCombinedWordRe(unaccentedEntries.map(([k]) => k), "giu", true);

  const enLabels = glossary.forbiddenEnglishUiLabels || [];
  const enLabelsRe = buildCombinedWordRe(enLabels, "gu");

  // Memoize dictionary lookups (huge speedup across thousands of keys)
  const ptMemo = new Map();
  const enMemo = new Map();

  function isPortugueseWord(word) {
    const lower = word.toLowerCase();
    if (ptMemo.has(lower)) return ptMemo.get(lower);
    const ok =
      ACCEPTED_PTBR_WORDS.has(lower) ||
      preservedLower.has(lower) ||
      matchesPortugueseMorphology(lower, ptSet);
    ptMemo.set(lower, ok);
    return ok;
  }

  function isEnglishOnlyWord(word) {
    const lower = word.toLowerCase();
    if (lower.length < 3) return false;
    if (enMemo.has(lower)) return enMemo.get(lower);
    let ok = false;
    if (!ACCEPTED_PTBR_WORDS.has(lower) && !preservedLower.has(lower) && !isPortugueseWord(word)) {
      ok = spellEn.correct(lower) || spellEn.correct(word);
    }
    enMemo.set(lower, ok);
    return ok;
  }

  /**
   * Checks a single string against glossary rules and (when `checkEnglishNlp`
   * is true and `kind !== "code"`) against the dictionary-backed NLP English
   * detector.
   */
  function validateText(text, contextLabel, options = {}) {
    const {
      kind = "ui",
      isTitle = false,
      checkEnglishNlp = true,
    } = options;

    const violations = [];
    if (kind === "code") return violations;

    const str = String(text);

    // 1. Forbidden pt-PT terms
    if (ptPtRe) {
      ptPtRe.lastIndex = 0;
      const seen = new Set();
      let match;
      while ((match = ptPtRe.exec(str)) !== null) {
        const key = match[0].toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        violations.push(
          `${contextLabel}: forbidden pt-PT term "${match[0]}" (use "${ptPtMap.get(key)}")`
        );
      }
    }

    // 2. Forbidden literal translations (e.g. Zero-Copiar -> Zero-Copy)
    if (literalRe) {
      literalRe.lastIndex = 0;
      const seen = new Set();
      let match;
      while ((match = literalRe.exec(str)) !== null) {
        const key = match[0].toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        violations.push(
          `${contextLabel}: forbidden literal translation "${match[0]}" (use "${literalMap.get(key)}")`
        );
      }
    }

    // 3. Unaccented Portuguese words
    if (unaccentedRe) {
      unaccentedRe.lastIndex = 0;
      const seen = new Set();
      let match;
      while ((match = unaccentedRe.exec(str)) !== null) {
        const key = match[0].toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        violations.push(
          `${contextLabel}: unaccented Portuguese word "${match[0]}" (use "${unaccentedMap.get(key)}")`
        );
      }
    }

    // 4. Explicit forbidden English UI labels
    if (enLabelsRe) {
      enLabelsRe.lastIndex = 0;
      const seen = new Set();
      let match;
      while ((match = enLabelsRe.exec(str)) !== null) {
        if (seen.has(match[0])) continue;
        seen.add(match[0]);
        violations.push(`${contextLabel}: untranslated English UI label "${match[0]}"`);
      }
    }

    // 5. Dictionary-backed NLP English detection for UI keys and page_title
    if (checkEnglishNlp) {
      const cleaned = stripTechnicalTokens(str, preservedCombinedRe);
      const tokens = cleaned.match(/\p{L}+/gu) || [];

      const englishOnlyTokens = [];
      let ptCount = 0;

      for (const tok of tokens) {
        if (tok.length < 3) continue;
        if (isPortugueseWord(tok)) {
          ptCount++;
        } else if (isEnglishOnlyWord(tok)) {
          englishOnlyTokens.push(tok);
        }
      }

      const strongHits = englishOnlyTokens.filter((t) =>
        STRONG_ENGLISH_UI_WORDS.has(t.toLowerCase())
      );

      const isEnglishPhrase =
        (isTitle && (strongHits.length >= 1 || englishOnlyTokens.length >= 2)) ||
        strongHits.length >= 2 ||
        (strongHits.length >= 1 && englishOnlyTokens.length >= 2) ||
        (strongHits.length >= 1 && ptCount === 0) ||
        (englishOnlyTokens.length >= 3 && englishOnlyTokens.length > ptCount);

      if (isEnglishPhrase) {
        const sample = [...new Set(englishOnlyTokens)].slice(0, 5).join(", ");
        violations.push(
          `${contextLabel}: untranslated English ${isTitle ? "page_title" : "UI text"} detected [${sample}] in "${str.slice(0, 90)}"`
        );
      }
    }

    return violations;
  }

  cachedValidator = {
    glossary,
    validateText,
    isPortugueseWord,
    isEnglishOnlyWord,
  };
  return cachedValidator;
}
