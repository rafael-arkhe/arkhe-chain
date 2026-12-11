// Glossário canônico pt-BR do ecossistema Arkhe e regras anti-regressão pt-PT.

export interface GlossaryEntry {
  readonly canonical: string;
  readonly avoid: readonly string[];
  readonly context: string;
}

export const GLOSSARY: Readonly<Record<string, GlossaryEntry>> = Object.freeze({
  file: {
    canonical: "arquivo",
    avoid: ["ficheiro", "ficheiros"],
    context: "Arquivos locais, JSONs, recibos e anexos",
  },
  artifact: {
    canonical: "artefato",
    avoid: ["artefacto", "artefactos"],
    context: "Artefatos criptográficos, pacotes de evidência e builds",
  },
  user: {
    canonical: "usuário",
    avoid: ["utilizador", "utilizadores"],
    context: "Operadores, membros e contas",
  },
  screen: {
    canonical: "tela",
    avoid: ["ecrã", "ecrãs"],
    context: "Interface visual, compartilhamento de tela",
  },
  team: {
    canonical: "equipe",
    avoid: ["equipa", "equipas"],
    context: "Equipes e grupos de agentes/usuários",
  },
  download: {
    canonical: "baixar",
    avoid: ["descarregar", "descarregamento"],
    context: "Download de relatórios, laudos e pacotes",
  },
  browser: {
    canonical: "navegador",
    avoid: ["corre no seu browser", "no browser"],
    context: "Execução client-side no navegador",
  },
  run: {
    canonical: "executar",
    avoid: ["correr no seu", "a correr"],
    context: "Execução de verificadores, scripts e pipelines",
  },
  site: {
    canonical: "local",
    avoid: ["sítio", "sítios"],
    context: "Lugar, página ou endereço",
  },
  save: {
    canonical: "salvar",
    avoid: ["guardar alterações", "guardar ficheiro"],
    context: "Persistência de configurações e relatórios",
  },
  record: {
    canonical: "registro",
    avoid: ["registo", "registos"],
    context: "Registros de auditoria, logs e cadastros",
  },
  update: {
    canonical: "atualização",
    avoid: ["actualização", "actualizar"],
    context: "Atualizações de software e status",
  },
  active: {
    canonical: "ativo",
    avoid: ["activo", "activos", "activa"],
    context: "Estado operacional de serviços e sessões",
  },
  action: {
    canonical: "ação",
    avoid: ["acção", "acções"],
    context: "Ações de aprovação e comandos",
  },
});

export interface PtPtRule {
  readonly id: string;
  readonly pattern: RegExp;
  readonly preferred: string;
}

/** Regras determinísticas para bloquear termos pt-PT em todos os catálogos pt-BR. */
export const PT_PT_FORBIDDEN_RULES: readonly PtPtRule[] = Object.freeze([
  { id: "ficheiro", pattern: /(?<![\p{L}\p{N}_])ficheiros?(?![\p{L}\p{N}_])/iu, preferred: "arquivo(s)" },
  { id: "artefacto", pattern: /(?<![\p{L}\p{N}_])artefactos?(?![\p{L}\p{N}_])/iu, preferred: "artefato(s)" },
  { id: "utilizador", pattern: /(?<![\p{L}\p{N}_])utilizador(?:es)?(?![\p{L}\p{N}_])/iu, preferred: "usuário(s)" },
  { id: "ecra", pattern: /(?<![\p{L}\p{N}_])ecr[aã]s?(?![\p{L}\p{N}_])/iu, preferred: "tela(s)" },
  { id: "equipa", pattern: /(?<![\p{L}\p{N}_])equipas?(?![\p{L}\p{N}_])/iu, preferred: "equipe(s)" },
  { id: "descarregar", pattern: /(?<![\p{L}\p{N}_])descarreg(?:ar|ado|ada|ados|adas|amento|ando|ue|uem)(?![\p{L}\p{N}_])/iu, preferred: "baixar" },
  { id: "sitio", pattern: /(?<![\p{L}\p{N}_])s[ií]tios?(?![\p{L}\p{N}_])/iu, preferred: "local / site" },
  { id: "registo", pattern: /(?<![\p{L}\p{N}_])registos?(?![\p{L}\p{N}_])/iu, preferred: "registro(s)" },
  { id: "actualizacao", pattern: /(?<![\p{L}\p{N}_])actualiz(?:a[cç][aã]o|a[cç][oõ]es|ar|ado|ada)(?![\p{L}\p{N}_])/iu, preferred: "atualização / atualizar" },
  { id: "activo", pattern: /(?<![\p{L}\p{N}_])activ[oa]s?(?![\p{L}\p{N}_])/iu, preferred: "ativo(a)" },
  { id: "accao", pattern: /(?<![\p{L}\p{N}_])ac[cç](?:[aã]o|[oõ]es)(?![\p{L}\p{N}_])/iu, preferred: "ação / ações" },
  { id: "correr-browser", pattern: /(?<![\p{L}\p{N}_])(?:corre|a correr)\s+no\s+(?:seu\s+)?(?:browser|navegador)(?![\p{L}\p{N}_])/iu, preferred: "executa no seu navegador" },
  { id: "guardar-arquivo", pattern: /(?<![\p{L}\p{N}_])guardar\s+(?:altera[cç][oõ]es|ficheiro|arquivo)(?![\p{L}\p{N}_])/iu, preferred: "salvar" },
  { id: "a-carregar", pattern: /(?<![\p{L}\p{N}_])a\s+carregar(?![\p{L}\p{N}_])/iu, preferred: "carregando" },
  { id: "a-verificar", pattern: /(?<![\p{L}\p{N}_])a\s+verificar(?![\p{L}\p{N}_])/iu, preferred: "verificando" },
  { id: "a-guardar", pattern: /(?<![\p{L}\p{N}_])a\s+guardar(?![\p{L}\p{N}_])/iu, preferred: "salvando" },
  { id: "a-executar", pattern: /(?<![\p{L}\p{N}_])a\s+executar(?![\p{L}\p{N}_])/iu, preferred: "executando" },
  { id: "definicoes", pattern: /(?<![\p{L}\p{N}_])defini[cç][oõ]es(?![\p{L}\p{N}_])/iu, preferred: "configurações" },
  { id: "palavra-passe", pattern: /(?<![\p{L}\p{N}_])palavra-passe(?![\p{L}\p{N}_])/iu, preferred: "senha" },
  { id: "terminar-sessao", pattern: /(?<![\p{L}\p{N}_])terminar\s+sess[aã]o(?![\p{L}\p{N}_])/iu, preferred: "sair / encerrar sessão" },
]);

export interface GlossaryViolation {
  readonly key: string;
  readonly ruleId: string;
  readonly match: string;
  readonly preferred: string;
}

export function findPtPtViolations(catalog: Readonly<Record<string, string>>): GlossaryViolation[] {
  const violations: GlossaryViolation[] = [];
  for (const [key, value] of Object.entries(catalog)) {
    for (const rule of PT_PT_FORBIDDEN_RULES) {
      const match = rule.pattern.exec(value);
      if (match) {
        violations.push({
          key,
          ruleId: rule.id,
          match: match[0],
          preferred: rule.preferred,
        });
      }
    }
  }
  return violations;
}
