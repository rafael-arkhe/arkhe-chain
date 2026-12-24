/** @typedef {'client' | 'policy' | 'gate' | 'preempt' | 'receipt' | 'effect' | 'resume' | 'formal' | 'eval' | 'preview'} Pane */

export const channels = [
  ['Rede', 'Held', 'Unmediated'],
  ['Arquivo', 'Held', 'Unmediated'],
  ['IPC local', 'Held', 'Unmediated'],
  ['Memória compartilhada', 'Held', 'Unmediated'],
];

export const stores = [
  ['Atomic', 'Unavailable', 'NotImplemented'],
  ['Journal', 'Unavailable', 'NotImplemented'],
];

export const limits = [
  ['preempt', 'Preempção', 'NotImplemented'],
  ['resume', 'Retomada', 'Unavailable'],
  ['formal', 'Formal', 'TLC não executado'],
  ['eval', 'Avaliação', 'not scored'],
];

export const layers = [
  { id: 'client', title: 'Cliente', line: 'Sem snapshot · não assina', body: 'O pin unpinned não traz pesos. O cliente não assina, não escreve evidência e não solta efeito.' },
  { id: 'policy', title: 'Política', line: 'Deny · perfil de desenvolvimento', body: 'A política de desenvolvimento recusa a transição protegida. O modelo não altera este veredito.' },
  { id: 'gate', title: 'Gate', line: 'Reject · regra ausente', body: 'O gate rejeita enquanto a razão não for RuleAllowed.' },
  { id: 'preempt', title: 'Preempção', line: 'NotImplemented', body: 'preempt devolve NotImplemented. Nenhum processo recebe sinal.' },
  { id: 'receipt', title: 'Recibo', line: 'Pendente de emissão', body: 'O recibo aparece depois do commit da evidência. Esta tela não emite o recibo e não lança processo.' },
  { id: 'effect', title: 'Efeito', line: 'Held · Unmediated', body: 'Todos os canais devolvem Held, motivo Unmediated. A barreira não está ligada.' },
  { id: 'resume', title: 'Retomada', line: 'Unavailable · NotImplemented', body: 'Atomic e journal não retomam. Retomada não é evidência nem consenso.' },
  { id: 'formal', title: 'Formal', line: 'TLC não executado', body: 'admit, resume e decide estão escritos. O TLC não foi executado e nenhum teorema foi aceito.' },
  { id: 'eval', title: 'Avaliação', line: 'not scored', body: 'A tarefa none não está congelada e human_hours é nulo. O verificador recusa pontuar.' },
  { id: 'preview', title: 'Preview', line: 'Qualificação ausente', body: 'O Podman só executa com qualificação assinada. Este caminho não solta o efeito.' },
];

export function gateLine() {
  return 'Reject · regra ausente';
}

export function gateBody() {
  return 'O gate rejeita enquanto a razão não for RuleAllowed.';
}

/** @param {string} text */
export function proposalError(text) {
  const value = text.trim();
  if (value.length < 10 || value.length > 2000) return 'Escreva uma proposta entre 10 e 2000 caracteres.';
  return '';
}

/** @param {Pane} pane */
export function layerLine(pane) {
  if (pane === 'gate') return gateLine();
  return layers.find(layer => layer.id === pane)?.line ?? '';
}

/** @param {Pane} pane */
export function layerBody(pane) {
  if (pane === 'gate') return gateBody();
  return layers.find(layer => layer.id === pane)?.body ?? '';
}

/** @param {Pane} pane */
export function paneBody(pane) {
  return layerBody(pane);
}

export const groups = [
  { id: 'proposta', title: 'Proposta', ids: ['intent', 'client'] },
  { id: 'decisao', title: 'Decisão', ids: ['policy', 'gate'] },
  { id: 'registo', title: 'Registro', ids: ['evidence', 'receipt'] },
  { id: 'efeito', title: 'Efeito', ids: ['effect', 'preempt', 'preview'] },
  { id: 'fora', title: 'Fora deste caminho', ids: ['resume', 'formal', 'eval', 'consensus'] },
];

export const screens = [
  { id: 'intent', path: 'intent', fn: 'registrarIntent', title: 'WorkIntent', line: 'Pendente de registro', summary: 'A bancada não constrói WorkIntent nem WorkerExecutionRecord.' },
  { id: 'client', path: 'cliente', fn: 'lerCliente', title: 'Cliente', line: 'Sem snapshot · não assina', summary: 'O pin unpinned não traz pesos. O cliente não assina, não escreve evidência e não solta efeito.' },
  { id: 'policy', path: 'politica', fn: 'recusarPolitica', title: 'Política', line: 'Deny · perfil de desenvolvimento', summary: 'O veredito de desenvolvimento recusa a transição protegida. O modelo não o altera.' },
  { id: 'gate', path: 'gate', fn: 'decidir', title: 'Gate', line: 'Reject · regra ausente', summary: 'A decisão local rejeita enquanto a razão não for RuleAllowed.' },
  { id: 'evidence', path: 'evidencia', fn: 'commitProposto', title: 'Evidência', line: 'Pendente de gravação', summary: 'Esta tela não grava WormGraph nem abre transação.' },
  { id: 'receipt', path: 'recibo', fn: 'emitirRecibo', title: 'Recibo', line: 'Pendente de emissão', summary: 'O recibo real aparece depois do commit. Aqui ele não é emitido e não lança processo.' },
  { id: 'effect', path: 'efeito', fn: 'admit', title: 'Efeito', line: 'Held · Unmediated', summary: 'admit segura os quatro canais. A barreira não está ligada.' },
  { id: 'preview', path: 'preview', fn: 'qualificarPreview', title: 'Preview', line: 'Qualificação ausente', summary: 'O Podman só executa com qualificação assinada. Este caminho não solta o efeito.' },
  { id: 'preempt', path: 'preempcao', fn: 'preempt', title: 'Preempção', line: 'NotImplemented', summary: 'preempt devolve NotImplemented. Nenhum processo recebe sinal.' },
  { id: 'resume', path: 'retoma', fn: 'resume', title: 'Retomada', line: 'Unavailable · NotImplemented', summary: 'Atomic e journal não retomam. Retomada não é evidência nem consenso.' },
  { id: 'formal', path: 'formal', fn: 'lerFormal', title: 'Formal', line: 'TLC não executado', summary: 'admit, resume e decide estão escritos. O TLC não foi executado e nenhum teorema foi aceito.' },
  { id: 'eval', path: 'avaliacao', fn: 'recusarNota', title: 'Avaliação', line: 'not scored', summary: 'A tarefa none não está congelada e human_hours é nulo. O verificador recusa pontuar.' },
  { id: 'consensus', path: 'consenso', fn: 'lerConsenso', title: 'Consenso', line: 'Fio PENDING', summary: 'O fio de consenso está pendente. Consenso não é durabilidade e não é o gate.' },
];

export const implementedLayerIds = [
  'intent',
  'client',
  'policy',
  'gate',
  'evidence',
  'receipt',
  'effect',
  'preview',
];

export const unimplementedLayerIds = [
  'preempt',
  'resume',
  'formal',
  'eval',
  'consensus',
];

const implementedLayerSet = new Set(implementedLayerIds);
const unimplementedLayerSet = new Set(unimplementedLayerIds);

export const implementedLayers = screens.filter(screen => implementedLayerSet.has(screen.id));

export const unimplementedLayers = screens.filter(screen => unimplementedLayerSet.has(screen.id));

/** @param {string} id */
function screenFields(id) {
  if (id === 'intent') return [['Registrado', 'não'], ['WER', 'não']];
  if (id === 'policy') return [['Veredito', 'Deny']];
  if (id === 'gate') return [['Decisão', 'Reject'], ['Razão', 'regra ausente'], ['Sinal', 'não']];
  if (id === 'evidence') return [['Commit', 'não']];
  if (id === 'receipt') return [['Emitido', 'não'], ['Lança processo', 'não']];
  if (id === 'effect') return [['Ligada', 'não'], ...channels.map(([name, release, reason]) => [name, `${release} · ${reason}`])];
  if (id === 'preempt') return [['Estado', 'NotImplemented'], ['Sinal', 'não']];
  if (id === 'resume') return [...stores.map(([name, release, reason]) => [name, `${release} · ${reason}`]), ['É evidência', 'não'], ['É consenso', 'não']];
  if (id === 'client') return [['Pin', 'unpinned'], ['Assina', 'não'], ['Escreve evidência', 'não'], ['Solta efeito', 'não']];
  if (id === 'formal') return [['TLC', 'não executado'], ['Teorema aceito', 'não']];
  if (id === 'eval') return [['Nota', 'not scored'], ['Congelada', 'não'], ['human_hours', 'nulo']];
  if (id === 'preview') return [['Qualificado', 'não'], ['Solta efeito', 'não']];
  if (id === 'consensus') return [['Fio', 'PENDING'], ['É durabilidade', 'não'], ['É o gate', 'não']];
  return [];
}

/** @param {string} id */
export function groupOf(id) {
  return groups.find(group => group.ids.includes(id)) ?? null;
}

/** @param {string} path */
export function screenByPath(path) {
  return screens.find(screen => screen.path === path) ?? null;
}

/** @param {string | null | undefined} value */
export function resolveImplementedLayerId(value) {
  if (!value) return 'gate';
  const normalized = String(value).trim().toLowerCase();
  const byId = implementedLayers.find(layer => layer.id === normalized);
  if (byId) return byId.id;
  const byPath = implementedLayers.find(layer => layer.path === normalized);
  if (byPath) return byPath.id;
  return 'gate';
}

/**
 * @param {{ camada?: string | null, run?: string | null, layer?: string | null }} [input]
 */
export function buildBancadaRedirectUrl(input = {}) {
  const params = new URLSearchParams();
  const run = typeof input.run === 'string' ? input.run.trim() : '';
  const camada = typeof input.camada === 'string' ? input.camada.trim() : '';
  const layer = typeof input.layer === 'string' ? input.layer.trim() : '';
  if (run) params.set('run', run);
  if (camada) params.set('layer', camada);
  else if (layer) params.set('layer', layer);
  const query = params.toString();
  return query ? `/desenvolvimento?${query}` : '/desenvolvimento';
}

const runStateLabel = {
  generating: 'Gerando proposta',
  testing: 'Testando em sandbox',
  passed: 'Aguardando governança',
  failed: 'Falhou',
  approved: 'Exportação aprovada',
  rejected: 'Rejeitada',
  interrupted: 'Interrompida',
};

/**
 * @param {string} id
 * @param {{ run?: Record<string, any> | null, preview?: Record<string, any> | null } | null} [context]
 */
function liveScreenOverride(id, context) {
  const run = context?.run ?? null;
  const preview = context?.preview ?? null;
  if (!run || unimplementedLayerSet.has(id)) return null;

  const state = typeof run.state === 'string' ? run.state : '';
  const stateText = runStateLabel[state] || state || 'desconhecido';
  const moduleId = run.moduleId || 'desconhecido';

  if (id === 'intent') {
    return {
      line: `Registrada · ${moduleId}`,
      summary: `Execução persistida para o módulo ${moduleId}. Estado reportado pelo backend: ${stateText}.`,
      fields: [
        ['Registrado', 'sim'],
        ['Módulo', moduleId],
        ['Execução', String(run.id || '').slice(0, 8)],
        ['Estado', stateText],
        ['WER', 'não'],
      ],
    };
  }

  if (id === 'client') {
    return {
      line: `Sessão local · ${moduleId}`,
      summary: 'A proposta foi enviada ao backend autenticado de governança. O cliente não assina nem solta efeito.',
      fields: [
        ['Pin', 'unpinned'],
        ['Módulo', moduleId],
        ['Assina', 'somente governança'],
        ['Escreve evidência', 'backend'],
        ['Solta efeito', 'não'],
      ],
    };
  }

  if (id === 'policy') {
    if (state === 'passed') {
      return {
        line: 'Aprovada em sandbox',
        summary: 'Testes executados em sandbox sem rede concluídos com sucesso. Aguarda revisão da governança.',
        fields: [
          ['Veredito', 'Sandbox verificado'],
          ['Escopo', moduleId],
          ['Testes aprovados', String(run.testsPassed ?? 0)],
          ['Solta efeito', 'não'],
        ],
      };
    }
    if (state === 'approved') {
      return {
        line: 'Aprovada · exportação assinada',
        summary: 'Proposta validada em sandbox e aprovada com assinatura de governança para exportação.',
        fields: [
          ['Veredito', 'Exportação aprovada'],
          ['Escopo', moduleId],
          ['Testes aprovados', String(run.testsPassed ?? 0)],
          ['Solta efeito', 'não'],
        ],
      };
    }
    if (state === 'generating' || state === 'testing') {
      return {
        line: state === 'generating' ? 'Em avaliação · gerando proposta' : 'Em avaliação · sandbox sem rede',
        summary: 'Execução ativa no backend de desenvolvimento. O veredito de política depende da conclusão dos testes.',
        fields: [
          ['Veredito', stateText],
          ['Escopo', moduleId],
          ['Solta efeito', 'não'],
        ],
      };
    }
    if (state === 'failed' || state === 'rejected' || state === 'interrupted') {
      const reason =
        state === 'rejected'
          ? 'rejeitada pela governança'
          : state === 'interrupted'
            ? 'execução interrompida'
            : run.failure || 'falha na sandbox';
      return {
        line: `Deny · ${reason}`,
        summary: 'A política recusa a promoção desta execução enquanto os testes e a governança não forem concluídos.',
        fields: [
          ['Veredito', 'Deny'],
          ['Motivo', reason],
          ['Escopo', moduleId],
        ],
      };
    }
  }

  if (id === 'gate') {
    if (state === 'approved') {
      return {
        line: 'Aprovado · exportação assinada',
        summary: 'A governança assinou a exportação da evidência. Nenhuma alteração foi aplicada ao runtime ativo.',
        fields: [
          ['Decisão', 'Exportação assinada'],
          ['Estado', stateText],
          ['Sinal', 'não'],
        ],
      };
    }
    if (state === 'passed') {
      return {
        line: 'Aguardando governança',
        summary: 'Os testes em sandbox passaram. O gate aguarda assinatura explícita de governança para exportação.',
        fields: [
          ['Decisão', 'Pendente'],
          ['Razão', 'aguardando assinatura'],
          ['Sinal', 'não'],
        ],
      };
    }
    if (state === 'generating' || state === 'testing') {
      return {
        line: `Em andamento · ${stateText}`,
        summary: 'O gate permanece fechado enquanto a geração e os testes em sandbox estão em andamento.',
        fields: [
          ['Decisão', 'Pendente'],
          ['Razão', stateText],
          ['Sinal', 'não'],
        ],
      };
    }
    if (state === 'failed' || state === 'rejected' || state === 'interrupted') {
      const reason =
        state === 'rejected'
          ? 'rejeitada pela governança'
          : state === 'interrupted'
            ? 'execução interrompida'
            : run.failure || 'testes falharam';
      return {
        line: `Reject · ${reason}`,
        summary: 'O gate rejeita a execução conforme o estado reportado pelo backend.',
        fields: [
          ['Decisão', 'Reject'],
          ['Razão', reason],
          ['Sinal', 'não'],
        ],
      };
    }
  }

  if (id === 'evidence') {
    if (run.evidenceDigest) {
      return {
        line: `Gravada · ${String(run.evidenceDigest).slice(0, 12)}…`,
        summary: 'Evidência registrada na trilha local do backend com resumo SHA-256 da proposta e dos testes.',
        fields: [
          ['Commit', 'sim'],
          ['Evidência SHA-256', String(run.evidenceDigest).slice(0, 24) + '…'],
          ['Proposta SHA-256', run.proposalDigest ? String(run.proposalDigest).slice(0, 24) + '…' : 'pendente'],
          ['Testes aprovados', String(run.testsPassed ?? 0)],
        ],
      };
    }
    if (run.proposalDigest) {
      return {
        line: 'Proposta gerada · evidência pendente',
        summary: 'Resumo da proposta calculado; aguardando conclusão dos testes em sandbox para gravar a evidência.',
        fields: [
          ['Commit', 'pendente'],
          ['Proposta SHA-256', String(run.proposalDigest).slice(0, 24) + '…'],
        ],
      };
    }
    return {
      line: 'Pendente · aguardando sandbox',
      summary: 'A evidência será gravada pelo backend após a execução dos testes em sandbox.',
      fields: [
        ['Commit', 'não'],
        ['Estado', stateText],
      ],
    };
  }

  if (id === 'receipt') {
    if (state === 'approved') {
      return {
        line: 'Emitido · revisão assinada',
        summary: 'Assinatura de governança registrada na execução. O recibo não lança processo nem aplica patch no host.',
        fields: [
          ['Emitido', 'sim'],
          ['Registrado em', run.review?.at || run.finishedAt || run.createdAt],
          ['Lança processo', 'não'],
        ],
      };
    }
    if (state === 'rejected') {
      return {
        line: 'Reject · proposta rejeitada',
        summary: 'A execução foi rejeitada pela governança e nenhum recibo de exportação foi emitido.',
        fields: [
          ['Emitido', 'não'],
          ['Lança processo', 'não'],
        ],
      };
    }
    return {
      line: 'Pendente de emissão',
      summary: 'O recibo de revisão aparece somente após aprovação assinada pela governança.',
      fields: [
        ['Emitido', 'não'],
        ['Estado', stateText],
        ['Lança processo', 'não'],
      ],
    };
  }

  if (id === 'preview') {
    if (!preview) {
      return {
        line: 'Consultando supervisor…',
        summary: 'Consultando o estado do preview nativo protegido no backend para a execução selecionada.',
        fields: [
          ['Qualificado', 'consultando'],
          ['Solta efeito', 'não'],
        ],
      };
    }
    if (!preview.configured || preview.state === 'NOT_CONFIGURED') {
      return {
        line: 'Qualificação ausente · supervisor não configurado',
        summary: 'O supervisor nativo de preview não está configurado neste ambiente. Nenhum efeito é liberado.',
        fields: [
          ['Configurado', 'não'],
          ['Estado', preview.state || 'NOT_CONFIGURED'],
          ['Solta efeito', 'não'],
        ],
      };
    }
    if (preview.state === 'AWAITING_REVIEW') {
      return {
        line: preview.requestAvailable
          ? 'Qualificação pendente · pedido pronto'
          : 'Qualificação pendente · aguardando supervisor',
        summary: preview.requestAvailable
          ? 'O supervisor preparou o pedido nativo. A execução exige revisão e assinatura de qualificação.'
          : 'Supervisor configurado, aguardando preparação do pedido nativo para esta execução.',
        fields: [
          ['Configurado', 'sim'],
          ['Pedido disponível', preview.requestAvailable ? 'sim' : 'não'],
          ['Estado', preview.state],
          ['Solta efeito', 'não'],
        ],
      };
    }
    const fields = [
      ['Configurado', 'sim'],
      ['Estado', preview.state || 'PENDING'],
      ['Tentativas', String(preview.attempts ?? 0)],
      ['Solta efeito', 'não'],
    ];
    if (preview.operationId) fields.splice(2, 0, ['Operação', String(preview.operationId).slice(0, 16) + '…']);
    if (preview.fence !== undefined) fields.push(['Fencing', String(preview.fence)]);
    if (preview.result?.reason) fields.push(['Motivo', String(preview.result.reason)]);
    return {
      line: `Preview · ${preview.state || 'PENDING'}`,
      summary: preview.result?.reason || 'Estado sincronizado diretamente com o supervisor de preview nativo.',
      fields,
    };
  }

  return null;
}

/**
 * @param {string} id
 * @param {{ run?: Record<string, any> | null, preview?: Record<string, any> | null } | null} [context]
 */
export function runScreen(id, context = null) {
  const screen = screens.find(item => item.id === id);
  if (!screen) return null;
  const override = liveScreenOverride(id, context);
  if (override) {
    return { ...screen, ...override, releasesEffect: false };
  }
  const line = id === 'gate' ? gateLine() : screen.line;
  return { ...screen, line, fields: screenFields(id), releasesEffect: false };
}
