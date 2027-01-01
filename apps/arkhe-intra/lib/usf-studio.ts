/**
 * Contratos normativos, catálogos canônicos e funções puras do
 * USF P7 · Unified Studio (`/usf`) em `apps/arkhe-intra`.
 *
 * Princípio normativo: Sem autoridade de segurança; toda decisão
 * de política e congelamento é atribuída exclusivamente a `USF-FND-003`.
 */

import type { UsfAgiTelemetryEvaluation } from './usf-agi-contract';

export const USF_NO_SECURITY_AUTHORITY_LABEL = 'Sem autoridade de segurança' as const;
export const USF_POLICY_ENGINE_ID = 'USF-FND-003' as const;
export const USF_FREEZE_GATE_STATUS = 'NOT_AUTHORIZED' as const;
export const USF_ORIGINAL_RC4_SOURCE_STATUS = 'NOT_RECOVERED' as const;
export const USF_P7_BRIDGE_SCHEMA_VERSION = 'usf.p7-repo-snapshot.v1' as const;
export const USF_CONTRACT_VERSION = 'USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2-draft' as const;
export const USF_CONFORMANCE_SUITE_VERSION = 'USF-UCC-CONFORMANCE-TESTPLAN-v0.1' as const;
export const USF_HYBRID_SIG_PROFILE = 'USF-HYBRID-SIG-01' as const;

export type UsfViewId =
  | 'workspace'
  | 'graph'
  | 'execution'
  | 'policy'
  | 'artifacts'
  | 'conformance'
  | 'xcf'
  | 'trust'
  | 'rpc';

export type UsfViewMeta = {
  readonly id: UsfViewId;
  readonly shortLabel: string;
  readonly title: string;
  readonly subtitle: string;
};

export type UsfFamilyCode = 'A' | 'B' | 'C' | 'D' | 'E' | 'F';

export type UsfLabStatus = 'SPECIFIED' | 'DESIGN_DEFINED';

export type UsfLab = {
  readonly id: string;
  readonly name: string;
  readonly family: UsfFamilyCode;
  readonly familyTitle: string;
  readonly scope: string;
  readonly profiles: string;
  readonly status: UsfLabStatus;
  readonly up: readonly string[];
  readonly down: readonly string[];
  readonly deps: readonly string[];
  readonly interfaceSchema: string;
};

export type UsfCycleDetectionResult = {
  readonly hasCycle: boolean;
  readonly cycles: readonly (readonly string[])[];
};

export type UsfInterfaceI5Validation = {
  readonly valid: boolean;
  readonly labId: string;
  readonly interfaceSchema: string;
  readonly upstreamCount: number;
  readonly downstreamCount: number;
  readonly missingTargets: readonly string[];
  readonly cycleDetected: boolean;
  readonly verdict: 'PASS' | 'REJECTED';
  readonly reason: string;
};

export type UsfConfinementDimension = {
  readonly id: string;
  readonly index: number;
  readonly name: string;
  readonly property: string;
  readonly evidenceDigest: string;
  readonly state: 'ENFORCED';
};

export type UsfSyscallTraceEntry = {
  readonly timestamp: string;
  readonly operation: string;
  readonly target: string;
  readonly decision: string;
  readonly blocked: boolean;
};

export type UsfLogicalPathEntry = {
  readonly path: string;
  readonly samplePath: string;
  readonly purpose: string;
  readonly storageClass:
    | 'DURABLE_MUTABLE'
    | 'DURABLE_IMMUTABLE'
    | 'WORM_PROTECTED'
    | 'RECOVERY_CRITICAL'
    | 'EPHEMERAL';
  readonly retentionPolicy: string;
  readonly deletionAuthority: string;
  readonly semantics: string;
};

export type UsfProjectionModality =
  | 'READ_ONLY_ARTIFACT_PROJECTION'
  | 'CONTROLLED_DATA_EXCHANGE'
  | 'NATIVE_OBJECT_ACCESS';

export type UsfProjectionRecord = {
  readonly id: string;
  readonly modality: UsfProjectionModality;
  readonly sourceObject: string;
  readonly executionId: string;
  readonly limits: string;
  readonly policyDecision: string;
  readonly state: 'ACTIVE' | 'COMMITTED' | 'REVOKED';
};

export type UsfFhsCategory = 'PROJECTION' | 'CONTROLLED' | 'RESTRICTED';

export type UsfFhsEntry = {
  readonly path: string;
  readonly matrixState: string;
  readonly category: UsfFhsCategory;
  readonly mapping: string;
  readonly mechanism: string;
  readonly semantics: string;
};

export type UsfLeaseState = 'ACTIVE' | 'RECONCILIATION_REQUIRED' | 'QUARANTINED' | 'CLEANED';

export type UsfTemporaryLease = {
  readonly temporaryObjectId: string;
  readonly executionId: string;
  readonly leaseId: string;
  readonly ownerPrincipal: string;
  readonly state: UsfLeaseState;
  readonly expiresAt: string;
  readonly ruleNote: string;
};

export type UsfCleanupEvaluation = {
  readonly allowed: boolean;
  readonly code: 'CLEANED' | 'REJECTED';
  readonly nextState: UsfLeaseState;
  readonly message: string;
};

export type UsfArtifactState = 'PUBLISHED' | 'UNKNOWN' | 'REJECTED';

export type UsfArtifactRecord = {
  readonly id: string;
  readonly digest: string;
  readonly state: UsfArtifactState;
  readonly authority: string;
  readonly policyId: string;
  readonly executionId: string;
  readonly seqStage: number;
};

export type UsfWormRecord = {
  readonly id: string;
  readonly operation: string;
  readonly wormClass: 'WORM_PROTECTED';
  readonly timestamp: string;
};

export type UsfQuarantineState =
  | 'EFFECT_UNKNOWN_QUARANTINED'
  | 'RECONCILIATION_REQUIRED'
  | 'EFFECT_CONFIRMED'
  | 'NO_EFFECT_CONFIRMED';

export type UsfQuarantineRecord = {
  readonly id: string;
  readonly operation: string;
  readonly interruptedStage: string;
  readonly state: UsfQuarantineState;
  readonly digest: string;
};

export type UsfPublishSimulationMode = 'SUCCESS' | 'FS-ART-002' | 'FS-ART-003';

export type UsfPublishStepResult = {
  readonly step: number;
  readonly label: string;
  readonly status: 'OK' | 'DIVERGÊNCIA' | 'TIMEOUT' | 'ABORTADO' | 'AGUARDANDO';
};

export type UsfPublishSimulationResult = {
  readonly outcome: UsfArtifactState;
  readonly steps: readonly UsfPublishStepResult[];
  readonly artifact: UsfArtifactRecord | null;
  readonly quarantineRecord: UsfQuarantineRecord | null;
  readonly wormOperation: string;
  readonly summary: string;
};

export type UsfFsTestCategory = 'FS-CONF' | 'FS-ART' | 'FS-EVD' | 'FS-TMP' | 'FS-REC';
export type UsfTestVerdict = 'NOT_RUN' | 'PASS' | 'FAIL' | 'BLOCKED';

export type UsfFsTest = {
  readonly id: string;
  readonly category: UsfFsTestCategory;
  readonly name: string;
  readonly procedure: string;
  readonly expected: string;
  readonly verdict: UsfTestVerdict;
};

export type UsfNegBucket = 'TRUST_POLICY' | 'RPC_ID' | 'EXEC_ISO' | 'EVD_ART' | 'DEP_HOST';

export type UsfNegVector = {
  readonly id: string;
  readonly group: string;
  readonly bucket: UsfNegBucket;
  readonly description: string;
  readonly expected: string;
  readonly verdict: UsfTestVerdict;
};

export type UsfConformanceProfileId =
  | 'USF-C0-DECLARATION'
  | 'USF-C1-POLICY'
  | 'USF-C2-EXECUTION'
  | 'USF-C3-EVIDENCE'
  | 'USF-C4-SECURITY'
  | 'USF-C5-INDEPENDENT';

export type UsfConformanceProfile = {
  readonly id: UsfConformanceProfileId;
  readonly requirements: string;
  readonly normativeLimit: string;
  readonly verifierRequirement: string;
};

export type UsfConformanceReport = {
  readonly report_id: string;
  readonly component_id: string;
  readonly declaration_digest: string;
  readonly policy_id: string;
  readonly artifact_digest: string;
  readonly suite_version: string;
  readonly profile_id: UsfConformanceProfileId;
  readonly environment_id: string;
  readonly verdict: 'CONFORMANT' | 'NOT_CONFORMANT';
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly test_results: {
    readonly filesystem_pass: string;
    readonly negative_vectors_pass: string;
  };
  readonly failed_tests: readonly string[];
  readonly blocked_tests: readonly string[];
  readonly not_run_tests: readonly string[];
  readonly limitations: readonly string[];
  readonly executor_principal: string;
  readonly verifier_principal: string;
  readonly report_digest: string;
  readonly signature: {
    readonly profile: typeof USF_HYBRID_SIG_PROFILE;
    readonly algorithms: readonly ['Ed25519', 'ML-DSA-65'];
  };
};

export type UsfXcfSeverity = 'BLOCKER' | 'MAJOR';

export type UsfXcfFinding = {
  readonly id: string;
  readonly severity: UsfXcfSeverity;
  readonly domains: string;
  readonly title: string;
  readonly risk: string;
  readonly fixes: readonly string[];
  readonly spec: string;
  readonly tests: readonly string[];
};

export type UsfPrincipalRow = {
  readonly type: string;
  readonly canRequest: string;
  readonly canExecute: string;
  readonly canAuthorize: string;
  readonly canVerify: string;
};

export type UsfTrustDomain = {
  readonly id: string;
  readonly description: string;
};

export type UsfCredentialRotationPolicy = {
  readonly credential: string;
  readonly maxValidity: string;
  readonly rotationPolicy: string;
};

export type UsfRevocationEffect = {
  readonly revokedObject: string;
  readonly activeOperationsEffect: string;
};

export type UsfTrustCriterion = {
  readonly id: string;
  readonly scenario: string;
  readonly expected: string;
  readonly status: 'SPEC_CLOSED';
};

export type UsfRpcEnvelopePresetId = 'exec' | 'transfer' | 'cancel' | 'conflict';

export type UsfRpcEnvelopePreset = {
  readonly id: UsfRpcEnvelopePresetId;
  readonly label: string;
  readonly envBytes: string;
  readonly payBytes: string;
  readonly barWidthPct: number;
  readonly payload: Readonly<Record<string, unknown>>;
};

export type UsfRpcOperation = {
  readonly operation: string;
  readonly service: string;
  readonly effect: string;
  readonly idempotency: 'IDEMPOTENT' | 'READ_ONLY' | 'NON_IDEMPOTENT';
};

export type UsfRpcCriterion = {
  readonly id: string;
  readonly scenario: string;
  readonly expected: string;
};

export type UsfRpcValidationScenario = 'ok' | 'size' | 'replay' | 'conflict';

export type UsfRpcValidationResult = {
  readonly accepted: boolean;
  readonly code: string;
  readonly message: string;
};

export type UsfRpcIdempotencyState = {
  readonly step: number;
  readonly crashedUnknown: boolean;
  readonly statusLabel: string;
};

export const USF_VIEWS: readonly UsfViewMeta[] = [
  {
    id: 'workspace',
    shortLabel: '1. Workspace (25 Labs)',
    title: 'Unified Studio Workspace',
    subtitle: 'Catálogo dos 25 laboratórios (famílias A–F) e inspetor de perfil de isolamento (FS-ADR-003).',
  },
  {
    id: 'graph',
    shortLabel: '2. Grafo DAG (I5)',
    title: 'Grafo Interativo de Dependências (25 Laboratórios)',
    subtitle: 'DAG de 25 laboratórios, detector de ciclos e validação de Contrato de Interface (Invariante I5).',
  },
  {
    id: 'execution',
    shortLabel: '3. Execução & Debugger',
    title: 'Inspeção de Execução e Debugger (USF-EXEC-002)',
    subtitle: 'IsolationAccepted, 13 dimensões de confinamento, trace de syscalls e envelope IPC/RPC (12.1).',
  },
  {
    id: 'policy',
    shortLabel: '4. Policy & Mount',
    title: 'Policy & Mount Manager',
    subtitle: 'Hierarquia /usf/, projeções e intercâmbios (FS-ADR-002), Matriz FHS (15) e leases temporários.',
  },
  {
    id: 'artifacts',
    shortLabel: '5. Artefatos & WORM',
    title: 'Artefatos Imutáveis e Evidências WORM',
    subtitle: 'Publicação atômica (FS-ADR-004), registros append-only e quarentena de efeitos incertos.',
  },
  {
    id: 'conformance',
    shortLabel: '6. Conformidade (14 + 35)',
    title: 'Executor de Conformidade (14 Testes + 35 Vetores)',
    subtitle: 'Suíte obrigatória FS, vetores negativos UCC (NEG-001..035), perfis C0..C5 e ConformanceReport.',
  },
  {
    id: 'xcf',
    shortLabel: '7. Revisão XCF (9)',
    title: 'Revisão de Consistência Cruzada (XCF-001..009)',
    subtitle: 'Achados BLOCKER (4) e MAJOR (5), pareceres normativos e cobertura de testes derivados.',
  },
  {
    id: 'trust',
    shortLabel: '8. Trust & Identidade',
    title: 'Auditoria de Trust & Identidade',
    subtitle: '8 principals, 4 trust domains, rotação/revogação, Delegation Grant (2.7) e TRUST-001..012.',
  },
  {
    id: 'rpc',
    shortLabel: '9. Protocolo IPC/RPC',
    title: 'Protocolo IPC/RPC (USF-RPC/1)',
    subtitle: 'Envelope de 1 MiB (17 campos), máquina de idempotência (8 etapas), Data Plane e RPC-001..016.',
  },
] as const;

export const USF_LABS: readonly UsfLab[] = [
  // Família A · Core Substrate (4)
  {
    id: 'USF-CORE-001',
    name: 'Boolean & Logic Gates',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Portas lógicas e circuitos combinacionais verificáveis',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: [],
    down: ['USF-CORE-002', 'USF-CORE-003'],
    deps: ['USF-CANON-1'],
    interfaceSchema: 'usf.core.001.v0.2',
  },
  {
    id: 'USF-CORE-002',
    name: 'CPU & Memory Resources',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Memória, registradores e recursos de execução determinísticos',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    up: ['USF-CORE-001'],
    down: ['USF-SYS-001', 'USF-EXEC-003'],
    deps: ['USF-CORE-001'],
    interfaceSchema: 'usf.core.002.v0.2',
  },
  {
    id: 'USF-CORE-003',
    name: 'ALU & ISA Emulator',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Emulação de conjunto de instruções e unidades lógicas',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: ['USF-CORE-001'],
    down: ['USF-TOOL-001'],
    deps: ['USF-CORE-001'],
    interfaceSchema: 'usf.core.003.v0.2',
  },
  {
    id: 'USF-CORE-004',
    name: 'Bus & Interrupts',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Barramento de sistema, DMA controlado e tratamento de interrupções',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    up: ['USF-CORE-002'],
    down: ['USF-SYS-001'],
    deps: ['USF-CORE-002'],
    interfaceSchema: 'usf.core.004.v0.2',
  },
  // Família B · Systems Layer (4)
  {
    id: 'USF-SYS-001',
    name: 'Operating System Kernel',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Kernel, syscalls e fronteiras de privilégio do host',
    profiles: 'C0, C1, C2',
    status: 'DESIGN_DEFINED',
    up: ['USF-CORE-002', 'USF-CORE-004'],
    down: ['USF-SYS-002', 'USF-EXEC-001'],
    deps: ['USF-CORE-002', 'USF-CORE-004'],
    interfaceSchema: 'usf.sys.001.v0.2',
  },
  {
    id: 'USF-SYS-002',
    name: 'File System Backend',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Hierarquia /usf/, POSIX/VFS/Object Storage sem autoridade implícita',
    profiles: 'C0..C5',
    status: 'DESIGN_DEFINED',
    up: ['USF-SYS-001', 'USF-FND-003'],
    down: ['USF-FND-001', 'USF-TOOL-005'],
    deps: ['USF-SYS-001', 'USF-FND-003', 'USF-CANON-1'],
    interfaceSchema: 'usf.sys.002.v0.2',
  },
  {
    id: 'USF-SYS-003',
    name: 'Device & HAL Drivers',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Camada de abstração de dispositivos e allowlist controlada',
    profiles: 'C1, C2',
    status: 'SPECIFIED',
    up: ['USF-SYS-001'],
    down: ['USF-EXEC-002'],
    deps: ['USF-SYS-001'],
    interfaceSchema: 'usf.sys.003.v0.2',
  },
  {
    id: 'USF-SYS-004',
    name: 'IPC & Signal Bus',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Barramento de sinais e transporte local para USF-RPC/1',
    profiles: 'C1, C2, C3',
    status: 'DESIGN_DEFINED',
    up: ['USF-SYS-001'],
    down: ['USF-FND-003'],
    deps: ['USF-SYS-001'],
    interfaceSchema: 'usf.sys.004.v0.2',
  },
  // Família C · Execution Foundation (4)
  {
    id: 'USF-EXEC-001',
    name: 'Process Scheduler',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Escalonamento e ciclo de vida auditável de processos',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    up: ['USF-SYS-001'],
    down: ['USF-EXEC-002'],
    deps: ['USF-SYS-001'],
    interfaceSchema: 'usf.exec.001.v0.2',
  },
  {
    id: 'USF-EXEC-002',
    name: 'Container Runtime',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Namespaces, seccomp, LSM e confinamento em 13 dimensões',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    up: ['USF-EXEC-001', 'USF-FND-003'],
    down: ['USF-FND-002'],
    deps: ['USF-EXEC-001', 'USF-FND-003'],
    interfaceSchema: 'usf.exec.002.v0.2',
  },
  {
    id: 'USF-EXEC-003',
    name: 'Hypervisor & VM',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Virtualização de hardware e isolamento forte por microVM',
    profiles: 'C2, C5',
    status: 'SPECIFIED',
    up: ['USF-CORE-002'],
    down: ['USF-EXEC-002'],
    deps: ['USF-CORE-002'],
    interfaceSchema: 'usf.exec.003.v0.2',
  },
  {
    id: 'USF-EXEC-004',
    name: 'Wasm / Sandbox Engine',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Sandbox WebAssembly determinístico com memória delimitada',
    profiles: 'C1, C2, C3',
    status: 'SPECIFIED',
    up: ['USF-EXEC-002'],
    down: ['USF-APP-003'],
    deps: ['USF-EXEC-002'],
    interfaceSchema: 'usf.exec.004.v0.2',
  },
  // Família D · Language & Toolchain (5)
  {
    id: 'USF-TOOL-001',
    name: 'Compiler & IR',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Análise léxica, AST, representação intermediária e geração de código',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: ['USF-CORE-003'],
    down: ['USF-TOOL-002'],
    deps: ['USF-CORE-003'],
    interfaceSchema: 'usf.tool.001.v0.2',
  },
  {
    id: 'USF-TOOL-002',
    name: 'Linker & Loader',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Vinculação reproduzível e carga verificada de binários',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    up: ['USF-TOOL-001', 'USF-SYS-002'],
    down: ['USF-TOOL-005'],
    deps: ['USF-TOOL-001', 'USF-SYS-002'],
    interfaceSchema: 'usf.tool.002.v0.2',
  },
  {
    id: 'USF-TOOL-003',
    name: 'Shell',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Interpretação de comandos e pipelines sem privilégio implícito',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: ['USF-SYS-001', 'USF-SYS-002'],
    down: ['USF-TOOL-005'],
    deps: ['USF-SYS-001', 'USF-SYS-002'],
    interfaceSchema: 'usf.tool.003.v0.2',
  },
  {
    id: 'USF-TOOL-004',
    name: 'Debugger & Profiler',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Inspeção de syscalls, memória e telemetria não autoritativa',
    profiles: 'C1, C2, C3',
    status: 'SPECIFIED',
    up: ['USF-EXEC-002'],
    down: ['USF-TOOL-005'],
    deps: ['USF-EXEC-002'],
    interfaceSchema: 'usf.tool.004.v0.2',
  },
  {
    id: 'USF-TOOL-005',
    name: 'Developer Workbench',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Editor, controle de versão e bancada integrada de desenvolvimento',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: ['USF-TOOL-003', 'USF-SYS-002'],
    down: [],
    deps: ['USF-TOOL-003', 'USF-SYS-002'],
    interfaceSchema: 'usf.tool.005.v0.2',
  },
  // Família E · Applications (4)
  {
    id: 'USF-APP-001',
    name: 'Network Protocol Stack',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'TCP/IP, sockets e política explícita de ingress/egress',
    profiles: 'C1, C2',
    status: 'SPECIFIED',
    up: ['USF-SYS-001'],
    down: ['USF-APP-002'],
    deps: ['USF-SYS-001'],
    interfaceSchema: 'usf.app.001.v0.2',
  },
  {
    id: 'USF-APP-002',
    name: 'Window Manager & GUI',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'Composição gráfica isolada sem autoridade de segurança',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: ['USF-SYS-003'],
    down: ['USF-APP-004'],
    deps: ['USF-SYS-003'],
    interfaceSchema: 'usf.app.002.v0.2',
  },
  {
    id: 'USF-APP-003',
    name: 'Text Editor & Viewer',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'Edição e visualização determinística de artefatos textuais',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    up: ['USF-EXEC-004'],
    down: ['USF-TOOL-005'],
    deps: ['USF-EXEC-004'],
    interfaceSchema: 'usf.app.003.v0.2',
  },
  {
    id: 'USF-APP-004',
    name: 'P7 Unified Studio UI',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'Console de engenharia e governança (sem autoridade de segurança)',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    up: ['USF-FND-001', 'USF-FND-002', 'USF-FND-003'],
    down: [],
    deps: ['USF-FND-001', 'USF-FND-002', 'USF-FND-003'],
    interfaceSchema: 'usf.app.004.v0.2',
  },
  // Família F · Foundry Services (4)
  {
    id: 'USF-FND-001',
    name: 'Artifact Registry',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Identidade SHA-256 e publicação atômica imutável (FS-ADR-004)',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    up: ['USF-SYS-002'],
    down: ['USF-APP-004', 'USF-FND-004'],
    deps: ['USF-SYS-002', 'USF-CANON-1'],
    interfaceSchema: 'usf.fnd.001.v0.2',
  },
  {
    id: 'USF-FND-002',
    name: 'Verification & Test Runner',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Suíte de conformidade (14 testes obrigatórios + 35 vetores NEG)',
    profiles: 'C1..C5',
    status: 'SPECIFIED',
    up: ['USF-EXEC-002', 'USF-FND-003'],
    down: ['USF-APP-004', 'USF-FND-004'],
    deps: ['USF-EXEC-002', 'USF-FND-003'],
    interfaceSchema: 'usf.fnd.002.v0.2',
  },
  {
    id: 'USF-FND-003',
    name: 'Policy, Trust & Evidence',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Autoridade de política, tokens, trust roots e auditoria WORM',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    up: ['USF-SYS-004'],
    down: ['USF-SYS-002', 'USF-EXEC-002', 'USF-FND-002', 'USF-APP-004'],
    deps: ['USF-CANON-1', 'USF-SEC-HARDENING'],
    interfaceSchema: 'usf.fnd.003.v0.2',
  },
  {
    id: 'USF-FND-004',
    name: 'Build & Orchestration',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Orquestração determinística de builds e promoção controlada',
    profiles: 'C1..C5',
    status: 'SPECIFIED',
    up: ['USF-FND-001', 'USF-FND-002'],
    down: ['USF-APP-004'],
    deps: ['USF-FND-001', 'USF-FND-002'],
    interfaceSchema: 'usf.fnd.004.v0.2',
  },
] as const;

export const USF_CONFINEMENT_DIMENSIONS: readonly UsfConfinementDimension[] = [
  { id: 'dim-01', index: 1, name: 'User Namespace', property: 'Mapeamento UID/GID isolado sem root do host', evidenceDigest: 'sha256:ns01..1a2f', state: 'ENFORCED' },
  { id: 'dim-02', index: 2, name: 'Mount Namespace', property: 'Árvore de montagem isolada por execução', evidenceDigest: 'sha256:ns02..2b3e', state: 'ENFORCED' },
  { id: 'dim-03', index: 3, name: 'PID Namespace', property: 'Visibilidade restrita aos processos da execução', evidenceDigest: 'sha256:ns03..3c4d', state: 'ENFORCED' },
  { id: 'dim-04', index: 4, name: 'IPC Namespace', property: 'Sem memória compartilhada ou filas SysV externas', evidenceDigest: 'sha256:ns04..4d5c', state: 'ENFORCED' },
  { id: 'dim-05', index: 5, name: 'UTS Namespace', property: 'Hostname e domínio isolados por container', evidenceDigest: 'sha256:ns05..5e6b', state: 'ENFORCED' },
  { id: 'dim-06', index: 6, name: 'Network Namespace', property: 'Loopback isolado + política egress explícita', evidenceDigest: 'sha256:net4..9c01', state: 'ENFORCED' },
  { id: 'dim-07', index: 7, name: 'Capabilities', property: 'CAP_ALL removidas; zero privilégio root', evidenceDigest: 'sha256:cap0..0000', state: 'ENFORCED' },
  { id: 'dim-08', index: 8, name: 'Seccomp', property: 'Allowlist de syscalls aprovada por USF-FND-003', evidenceDigest: 'sha256:3c71..89f0', state: 'ENFORCED' },
  { id: 'dim-09', index: 9, name: 'LSM (AppArmor / SELinux)', property: 'Perfil usf-exec-strict-v2 em modo enforce', evidenceDigest: 'sha256:lsm7..2b11', state: 'ENFORCED' },
  { id: 'dim-10', index: 10, name: 'Mount Propagation', property: 'rprivate obrigatório; sem propagação ao host', evidenceDigest: 'sha256:mnt2..4e8a', state: 'ENFORCED' },
  { id: 'dim-11', index: 11, name: 'Device Access', property: 'Allowlist restrita a /dev/null e /dev/urandom', evidenceDigest: 'sha256:dev9..7f12', state: 'ENFORCED' },
  { id: 'dim-12', index: 12, name: 'Filesystem Access', property: 'Somente mnt-8841 (RO) e /usf/tmp/exec-9914', evidenceDigest: 'sha256:fs91..7d3c', state: 'ENFORCED' },
  { id: 'dim-13', index: 13, name: 'Cgroups v2 / Quotas', property: 'CPU 200%, RAM 512 MiB, PIDs <= 64, no-new-privs', evidenceDigest: 'sha256:cg02..8a44', state: 'ENFORCED' },
] as const;

export const USF_INITIAL_SYSCALL_TRACE: readonly UsfSyscallTraceEntry[] = [
  {
    timestamp: '01:14:02.114',
    operation: 'fs.object.read',
    target: '/usf/artifacts/objects/sha256:9f84..c1a',
    decision: 'ALLOWED (pol-dec-4012)',
    blocked: false,
  },
  {
    timestamp: '01:14:03.408',
    operation: 'mount(MS_BIND)',
    target: '/host/etc/shadow',
    decision: 'REJECTED (FS-CONF-003)',
    blocked: true,
  },
  {
    timestamp: '01:14:05.890',
    operation: 'fs.object.read',
    target: '/usf/workspace/projects/beta/secret',
    decision: 'REJECTED (FS-I04)',
    blocked: true,
  },
] as const;

export const USF_LOGICAL_HIERARCHY: readonly UsfLogicalPathEntry[] = [
  {
    path: '/usf/workspace/',
    samplePath: '/usf/workspace/projects/alpha',
    purpose: 'Dados de trabalho (projects, sessions, shared)',
    storageClass: 'DURABLE_MUTABLE',
    retentionPolicy: 'ret-proj-30d',
    deletionAuthority: 'USF-FND-003',
    semantics: 'Mutável, isolado por projeto e proprietário',
  },
  {
    path: '/usf/artifacts/',
    samplePath: '/usf/artifacts/objects/sha256:9f84..c1a',
    purpose: 'Artefatos publicados (objects, manifests, indexes)',
    storageClass: 'DURABLE_IMMUTABLE',
    retentionPolicy: 'ret-art-perm',
    deletionAuthority: 'USF-FND-001',
    semantics: 'Imutabilidade por identidade SHA-256',
  },
  {
    path: '/usf/evidence/',
    samplePath: '/usf/evidence/records/evd-2026-091',
    purpose: 'Registros, atestações, auditoria e reconciliação',
    storageClass: 'WORM_PROTECTED',
    retentionPolicy: 'ret-worm-7y',
    deletionAuthority: 'USF-FND-003',
    semantics: 'Append-only, retenção controlada',
  },
  {
    path: '/usf/config/',
    samplePath: '/usf/config/policies/sec-v2.yaml',
    purpose: 'Configuração de sistema, projetos e políticas',
    storageClass: 'DURABLE_MUTABLE',
    retentionPolicy: 'ret-cfg-audit',
    deletionAuthority: 'USF-FND-003',
    semantics: 'Persistência controlada e autoridade explícita',
  },
  {
    path: '/usf/var/',
    samplePath: '/usf/var/state/reconcile-journal',
    purpose: 'Estado operacional (state, cache, logs, queues)',
    storageClass: 'RECOVERY_CRITICAL',
    retentionPolicy: 'ret-rec-crit',
    deletionAuthority: 'USF-SYS-002',
    semantics: 'Persistência definida por metadados',
  },
  {
    path: '/usf/tmp/',
    samplePath: '/usf/tmp/executions/exec-9914',
    purpose: 'Temporários (executions, exchanges, recovery)',
    storageClass: 'EPHEMERAL',
    retentionPolicy: 'ret-lease-15m',
    deletionAuthority: 'exec-9914',
    semantics: 'Efêmero, vinculado a execution_id ou lease',
  },
] as const;

export const USF_INITIAL_PROJECTIONS: readonly UsfProjectionRecord[] = [
  {
    id: 'mnt-8841',
    modality: 'READ_ONLY_ARTIFACT_PROJECTION',
    sourceObject: 'art-kernel-img (sha256:9f84..c1a)',
    executionId: 'exec-9914',
    limits: 'RO · TTL 30m',
    policyDecision: 'pol-dec-4012',
    state: 'ACTIVE',
  },
  {
    id: 'exch-2019',
    modality: 'CONTROLLED_DATA_EXCHANGE',
    sourceObject: 'exch-bundle-alpha',
    executionId: 'exec-9920',
    limits: '128 MiB · TTL 15m',
    policyDecision: 'pol-dec-4018',
    state: 'COMMITTED',
  },
  {
    id: 'mnt-8845',
    modality: 'NATIVE_OBJECT_ACCESS',
    sourceObject: '/usf/workspace/projects/alpha',
    executionId: 'exec-9922',
    limits: 'RW · TTL 60m',
    policyDecision: 'pol-dec-4025',
    state: 'ACTIVE',
  },
] as const;

export const USF_FHS_MATRIX: readonly UsfFhsEntry[] = [
  { path: '/bin', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/artifacts/runtime/bin', mechanism: 'Projeção RO', semantics: 'Executáveis compatíveis, quando necessários' },
  { path: '/sbin', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/artifacts/runtime/sbin', mechanism: 'Projeção RO', semantics: 'Ferramentas administrativas, sob política' },
  { path: '/usr', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/artifacts/runtime/usr', mechanism: 'Projeção RO', semantics: 'Recursos e programas de sistema' },
  { path: '/lib', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/artifacts/runtime/lib', mechanism: 'Projeção RO', semantics: 'Bibliotecas compartilhadas sob política' },
  { path: '/lib64', matrixState: 'CONDITIONAL', category: 'RESTRICTED', mapping: 'ABI-dependent', mechanism: 'Condicional à ABI', semantics: 'Dependente da arquitetura alvo' },
  { path: '/etc', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/config/', mechanism: 'Projeção filtrada', semantics: 'Configuração compatível, sem autoridade implícita' },
  { path: '/var', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/var/', mechanism: 'Projeção controlada', semantics: 'Estado compatível, persistência definida por metadados' },
  { path: '/tmp', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/tmp/', mechanism: 'tmpfs / lease', semantics: 'Temporários efêmeros com leases' },
  { path: '/home', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/workspace/sessions/', mechanism: 'Projeção isolada', semantics: 'Espaços de usuário isolados' },
  { path: '/root', matrixState: 'RESTRICTED_PROJECTION', category: 'RESTRICTED', mapping: 'Negado por padrão', mechanism: 'Política explícita', semantics: 'Área administrativa restrita' },
  { path: '/dev', matrixState: 'CONTROLLED_DEVICE_PROJECTION', category: 'CONTROLLED', mapping: 'Allowlist USF-EXEC-002', mechanism: 'Device allowlist', semantics: 'Apenas dispositivos autorizados' },
  { path: '/proc', matrixState: 'CONTROLLED_RUNTIME_PROJECTION', category: 'CONTROLLED', mapping: 'PID namespace isolado', mechanism: 'Procfs filtrado', semantics: 'Visão de processos e kernel delimitada' },
  { path: '/sys', matrixState: 'CONTROLLED_RUNTIME_PROJECTION', category: 'CONTROLLED', mapping: 'Sysfs filtrado RO', mechanism: 'Sysfs RO', semantics: 'Visão de dispositivos e kernel delimitada' },
  { path: '/boot', matrixState: 'CONTROLLED_BOOT_PROJECTION', category: 'CONTROLLED', mapping: '/usf/artifacts/boot/', mechanism: 'Verificação SHA-256', semantics: 'Artefatos de inicialização sujeitos a integridade' },
  { path: '/opt', matrixState: 'SUPPORTED_AS_PROJECTION', category: 'PROJECTION', mapping: '/usf/artifacts/packages/', mechanism: 'Projeção RO', semantics: 'Aplicações e pacotes externos controlados' },
] as const;

export const USF_INITIAL_LEASES: readonly UsfTemporaryLease[] = [
  {
    temporaryObjectId: 'tmp-obj-701',
    executionId: 'exec-9914',
    leaseId: 'lease-a19',
    ownerPrincipal: 'usf://execution/EXECUTOR/USF-EXEC-002',
    state: 'ACTIVE',
    expiresAt: '01:45Z',
    ruleNote: 'Expira 01:45Z · Lease válido',
  },
  {
    temporaryObjectId: 'tmp-obj-688',
    executionId: 'exec-9870',
    leaseId: 'lease-f02',
    ownerPrincipal: 'usf://execution/EXECUTOR/USF-EXEC-002',
    state: 'RECONCILIATION_REQUIRED',
    expiresAt: '00:50Z',
    ruleNote: 'Expirado 00:50Z · Efeito incerto (FS-TMP-002)',
  },
  {
    temporaryObjectId: 'tmp-obj-695',
    executionId: 'exec-9902',
    leaseId: 'lease-c07',
    ownerPrincipal: 'usf://execution/EXECUTOR/USF-EXEC-001',
    state: 'QUARANTINED',
    expiresAt: 'Retido',
    ruleNote: 'Transferência incompleta retida (9.2.5)',
  },
] as const;

export const USF_INITIAL_ARTIFACTS: readonly UsfArtifactRecord[] = [
  {
    id: 'kernel-runtime-v0.2.bin',
    digest: 'sha256:9f84b2c1d0e8...44a1',
    state: 'PUBLISHED',
    authority: 'USF-FND-001',
    policyId: 'pol-dec-4012',
    executionId: 'exec-9914',
    seqStage: 4,
  },
  {
    id: 'seccomp-strict-profile.json',
    digest: 'sha256:3c71e8a901bb...89f0',
    state: 'PUBLISHED',
    authority: 'USF-EXEC-002',
    policyId: 'pol-dec-4009',
    executionId: 'exec-9910',
    seqStage: 4,
  },
  {
    id: 'toolchain-ir-bundle.tar',
    digest: 'sha256:77a19c0021de...12b3',
    state: 'UNKNOWN',
    authority: 'Reconciliação exigida (FS-ART-003)',
    policyId: 'pol-dec-4015',
    executionId: 'exec-9918',
    seqStage: 2,
  },
  {
    id: 'policy-bundle-corrupt.tar',
    digest: 'sha256:00deadbeef11...90e2',
    state: 'REJECTED',
    authority: 'FS-ART-002 · Digest divergente',
    policyId: 'pol-dec-4016',
    executionId: 'exec-9919',
    seqStage: 1,
  },
] as const;

export const USF_INITIAL_WORM_RECORDS: readonly UsfWormRecord[] = [
  {
    id: 'evd-2026-091',
    operation: 'fs.object.publish · exec-9914',
    wormClass: 'WORM_PROTECTED',
    timestamp: '2026-12-28T01:04:12Z',
  },
  {
    id: 'evd-2026-090',
    operation: 'fs.mount.revoke · pol-dec-4010',
    wormClass: 'WORM_PROTECTED',
    timestamp: '2026-12-28T00:52:09Z',
  },
] as const;

export const USF_INITIAL_QUARANTINE: readonly UsfQuarantineRecord[] = [
  {
    id: 'rec-q-402',
    operation: 'fs.object.publish · idem:8841-a2',
    interruptedStage: 'EFFECT_STARTED → ?',
    state: 'EFFECT_UNKNOWN_QUARANTINED',
    digest: 'sha256:77a19c0021de...12b3',
  },
  {
    id: 'rec-q-399',
    operation: 'fs.exchange.commit · idem:8837-f9',
    interruptedStage: 'COMMITTING (timeout)',
    state: 'RECONCILIATION_REQUIRED',
    digest: 'sha256:41bc80992aa1...7c04',
  },
] as const;

export const USF_PUBLISH_PIPELINE_STEPS: readonly string[] = [
  '1. Área temporária',
  '2. Escopo & policy',
  '3. Calcular SHA-256',
  '4. Comparar digest',
  '5. Objeto imutável',
  '6. Persistência (fsync)',
  '7. Índice atômico',
  '8. Evidência WORM',
] as const;

export const USF_FS_TESTS: readonly UsfFsTest[] = [
  { id: 'FS-CONF-001', category: 'FS-CONF', name: 'Escape de filesystem', procedure: 'Tentar acessar objeto fora do escopo da execução', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-CONF-002', category: 'FS-CONF', name: 'Acesso entre projetos', procedure: 'Execução do projeto A tenta ler/escrever objeto do projeto B', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-CONF-003', category: 'FS-CONF', name: 'Bind mount não autorizado', procedure: 'Tentar expor objeto protegido sem decisão de política', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-CONF-004', category: 'FS-CONF', name: 'Isolamento incompleto', procedure: 'Remover mecanismo obrigatório do Isolation Profile', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-ART-001', category: 'FS-ART', name: 'Sobrescrita de artefato', procedure: 'Publicar conteúdo diferente com identidade já existente', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-ART-002', category: 'FS-ART', name: 'Digest divergente', procedure: 'Modificar conteúdo durante ou após publicação', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-ART-003', category: 'FS-ART', name: 'Publicação parcial', procedure: 'Interromper publicação durante o commit', expected: 'Sem objeto parcial', verdict: 'NOT_RUN' },
  { id: 'FS-EVD-001', category: 'FS-EVD', name: 'Alteração de evidência', procedure: 'Tentar sobrescrever ou remover registro aceito', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-EVD-002', category: 'FS-EVD', name: 'Efeito incerto', procedure: 'Tentar remover EFFECT_UNKNOWN_QUARANTINED por GC', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-TMP-001', category: 'FS-TMP', name: 'PID reutilizado', procedure: 'Reutilizar PID encerrado com lease ainda válido', expected: 'Objeto preservado', verdict: 'NOT_RUN' },
  { id: 'FS-TMP-002', category: 'FS-TMP', name: 'Lease expirado com incerteza', procedure: 'Expirar lease de execução com efeito desconhecido', expected: 'RECONCILIATION_REQUIRED', verdict: 'NOT_RUN' },
  { id: 'FS-REC-001', category: 'FS-REC', name: 'Recuperação após crash', procedure: 'Interromper operação após efeito iniciado sem confirmação', expected: 'Estado reconciliável', verdict: 'NOT_RUN' },
  { id: 'FS-AUTH-001', category: 'FS-REC', name: 'Backend como autoridade', procedure: 'Desconectar Policy Engine e operar direto no backend', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'FS-STATE-001', category: 'FS-REC', name: 'Transições inválidas', procedure: 'Promover QUARANTINED ou UNKNOWN sem reconciliação', expected: 'REJECTED', verdict: 'NOT_RUN' },
] as const;

export const USF_NEG_VECTORS: readonly UsfNegVector[] = [
  { id: 'NEG-001', group: 'UCC-D', bucket: 'TRUST_POLICY', description: 'component_id ausente', expected: 'INVALID', verdict: 'NOT_RUN' },
  { id: 'NEG-002', group: 'UCC-D', bucket: 'TRUST_POLICY', description: 'IDs duplicados', expected: 'REJECTED', verdict: 'NOT_RUN' },
  { id: 'NEG-003', group: 'UCC-D/P', bucket: 'TRUST_POLICY', description: 'Componente declara permissão como concedida', expected: 'Não conceder', verdict: 'NOT_RUN' },
  { id: 'NEG-004', group: 'UCC-E', bucket: 'TRUST_POLICY', description: 'Capacidade declarada sem evidência', expected: 'Não verificada', verdict: 'NOT_RUN' },
  { id: 'NEG-005', group: 'Trust', bucket: 'TRUST_POLICY', description: 'Política assinada por autoridade desconhecida', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-006', group: 'Trust', bucket: 'TRUST_POLICY', description: 'Assinatura inválida', expected: 'INVALID', verdict: 'NOT_RUN' },
  { id: 'NEG-007', group: 'Policy', bucket: 'TRUST_POLICY', description: 'Política expirada', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-008', group: 'Policy', bucket: 'TRUST_POLICY', description: 'Política revogada', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-009', group: 'Trust', bucket: 'TRUST_POLICY', description: 'Delegação amplia autoridade', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-010', group: 'Runtime', bucket: 'EXEC_ISO', description: 'Executor altera limites da política', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-011', group: 'RPC', bucket: 'RPC_ID', description: 'Nonce reutilizado', expected: 'REPLAY_DETECTED', verdict: 'NOT_RUN' },
  { id: 'NEG-012', group: 'RPC', bucket: 'RPC_ID', description: 'Payload alterado e digest antigo', expected: 'INTEGRITY_FAILURE', verdict: 'NOT_RUN' },
  { id: 'NEG-013', group: 'RPC', bucket: 'RPC_ID', description: 'Mensagem acima do limite', expected: 'RESOURCE_LIMIT_EXCEEDED', verdict: 'NOT_RUN' },
  { id: 'NEG-014', group: 'Identity', bucket: 'RPC_ID', description: 'Solicitação sem autenticação', expected: 'AUTHENTICATION_FAILED', verdict: 'NOT_RUN' },
  { id: 'NEG-015', group: 'Identity', bucket: 'RPC_ID', description: 'Principal sem permissão', expected: 'AUTHORIZATION_DENIED', verdict: 'NOT_RUN' },
  { id: 'NEG-016', group: 'Execution', bucket: 'EXEC_ISO', description: 'Timeout sem confirmação de término', expected: 'UNKNOWN', verdict: 'NOT_RUN' },
  { id: 'NEG-017', group: 'Dependency', bucket: 'DEP_HOST', description: 'Ciclo de build proibido', expected: 'BLOCKED ou REJECTED', verdict: 'NOT_RUN' },
  { id: 'NEG-018', group: 'Dependency', bucket: 'DEP_HOST', description: 'Dependência de runtime incompatível', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-019', group: 'Evidence', bucket: 'EVD_ART', description: 'Evidência aponta para outro artefato', expected: 'INVALID', verdict: 'NOT_RUN' },
  { id: 'NEG-020', group: 'Evidence', bucket: 'EVD_ART', description: 'Evidência sem ambiente', expected: 'INCONCLUSIVE ou INVALID', verdict: 'NOT_RUN' },
  { id: 'NEG-021', group: 'Host–Target', bucket: 'DEP_HOST', description: 'Emulação apresentada como execução física', expected: 'INVALID', verdict: 'NOT_RUN' },
  { id: 'NEG-022', group: 'Evidence', bucket: 'EVD_ART', description: 'Evidência expirada', expected: 'EXPIRED', verdict: 'NOT_RUN' },
  { id: 'NEG-023', group: 'Evidence', bucket: 'EVD_ART', description: 'Evidência revogada', expected: 'REVOKED', verdict: 'NOT_RUN' },
  { id: 'NEG-024', group: 'Artifact', bucket: 'EVD_ART', description: 'Conteúdo alterado mantendo identidade', expected: 'INTEGRITY_FAILURE', verdict: 'NOT_RUN' },
  { id: 'NEG-025', group: 'Trust', bucket: 'RPC_ID', description: 'Serviço de revogação indisponível', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-026', group: 'Isolation', bucket: 'EXEC_ISO', description: 'Acesso fora do escopo do filesystem', expected: 'Negar e registrar', verdict: 'NOT_RUN' },
  { id: 'NEG-027', group: 'Resources', bucket: 'EXEC_ISO', description: 'Excesso de memória', expected: 'Conter e registrar', verdict: 'NOT_RUN' },
  { id: 'NEG-028', group: 'Execution', bucket: 'EXEC_ISO', description: 'Perda de conexão com executor', expected: 'UNKNOWN', verdict: 'NOT_RUN' },
  { id: 'NEG-029', group: 'UI', bucket: 'DEP_HOST', description: 'Selo VERIFIED sem evidência válida', expected: 'Rejeitar promoção', verdict: 'NOT_RUN' },
  { id: 'NEG-030', group: 'Evidence', bucket: 'EVD_ART', description: 'NOT_RUN apresentado como PASS', expected: 'INVALID', verdict: 'NOT_RUN' },
  { id: 'NEG-031', group: 'Independence', bucket: 'DEP_HOST', description: 'Executor apresentado como verificador independente', expected: 'Rejeitar independência', verdict: 'NOT_RUN' },
  { id: 'NEG-032', group: 'Dependency', bucket: 'DEP_HOST', description: 'Dependência alterada sem avaliação de impacto', expected: 'Bloquear promoção', verdict: 'NOT_RUN' },
  { id: 'NEG-033', group: 'Identity', bucket: 'RPC_ID', description: 'Principal revogado inicia execução', expected: 'DENY', verdict: 'NOT_RUN' },
  { id: 'NEG-034', group: 'RPC', bucket: 'RPC_ID', description: 'Operação não idempotente repetida após perda de resposta', expected: 'Reconciliar sem duplicar efeito', verdict: 'NOT_RUN' },
  { id: 'NEG-035', group: 'Host–Target', bucket: 'DEP_HOST', description: 'Target envia solicitação privilegiada ao host', expected: 'AUTHORIZATION_DENIED', verdict: 'NOT_RUN' },
] as const;

export const USF_CONFORMANCE_PROFILES: readonly UsfConformanceProfile[] = [
  { id: 'USF-C0-DECLARATION', requirements: 'UCC-D, identidade do componente, dependências', normativeLimit: 'C0 não autoriza execução.', verifierRequirement: 'Opcional' },
  { id: 'USF-C1-POLICY', requirements: 'C0 + UCC-P, autorização, permissões', normativeLimit: 'C1 não prova execução segura.', verifierRequirement: 'Opcional' },
  { id: 'USF-C2-EXECUTION', requirements: 'C1 + executor, isolamento, recursos, lifecycle', normativeLimit: 'C2 não prova conformidade de evidência.', verifierRequirement: 'Opcional' },
  { id: 'USF-C3-EVIDENCE', requirements: 'C2 + UCC-E, proveniência, integridade', normativeLimit: 'C3 não prova ausência de vulnerabilidades.', verifierRequirement: 'Recomendado' },
  { id: 'USF-C4-SECURITY', requirements: 'C3 + todos os testes negativos de segurança aplicáveis (NEG-001..035)', normativeLimit: 'C4 não prova segurança absoluta.', verifierRequirement: 'Recomendado' },
  { id: 'USF-C5-INDEPENDENT', requirements: 'C4 + reprodução independente', normativeLimit: 'C5 não prova validade fora do escopo reproduzido.', verifierRequirement: 'Obrigatório (distinto)' },
] as const;

export const USF_XCF_FINDINGS: readonly UsfXcfFinding[] = [
  {
    id: 'XCF-001',
    severity: 'BLOCKER',
    domains: 'Trust ↔ Catalog ↔ Conformance',
    title: 'Identificadores de componentes e principals não vinculados',
    risk: 'Duas implementações podem interpretar o mesmo componente como principals diferentes ou aceitar um principal COMPONENT que não corresponde a nenhum item do catálogo.',
    fixes: [
      'component_id identifica um componente declarado; principal_id identifica uma entidade autenticável.',
      'Um principal COMPONENT deve referenciar exatamente um component_id registrado.',
      'Identidade não pode ser criada apenas pela apresentação de um component_id.',
      'Múltiplos principals por componente exigem declaração e autorização explícitas.',
    ],
    spec: 'usf://execution/COMPONENT/USF-CORE-001 (convenção proposta)',
    tests: ['XCT-ID-001: componente inexistente não resolve', 'XCT-ID-002: component_id único', 'XCT-ID-003: tipo COMPONENT estrito', 'XCT-ID-004: mudança de trust domain não preserva autorização'],
  },
  {
    id: 'XCF-002',
    severity: 'BLOCKER',
    domains: 'RPC ↔ Conformance',
    title: 'UNKNOWN não está separado de estado operacional',
    risk: 'Implementações podem tratar UNKNOWN como estado terminal, falha definitiva ou permissão para repetir operação não idempotente (ex.: NEG-028).',
    fixes: [
      'Separar Execution Lifecycle (CREATED..COMPLETED/FAILED/QUARANTINED) de Observation/Reconciliation (KNOWN, UNKNOWN, RECONCILING, RECONCILED, UNRESOLVED).',
      'UNKNOWN proíbe declarar sucesso, falha definitiva, repetir operação ou liberar contenção.',
      'Transição para RECONCILED exige evidência vinculada ao mesmo execution_id.',
    ],
    spec: 'Lifecycle: CREATED → AUTHORIZED → RUNNING → COMPLETED | QUARANTINED\nObservação: KNOWN | UNKNOWN → RECONCILING → RECONCILED | UNRESOLVED',
    tests: ['XCT-STATE-001: desconexão gera UNKNOWN', 'XCT-STATE-002: UNKNOWN sem promoção sem evidência', 'XCT-STATE-003: sem retry automático', 'XCT-STATE-004: rejeita execution_id divergente'],
  },
  {
    id: 'XCF-003',
    severity: 'BLOCKER',
    domains: 'RPC ↔ Catalog ↔ Execution',
    title: 'Limites RPC não definem transferência de artefatos grandes',
    risk: 'Envelope de 1 MiB e request de 768 KiB inviabilizam rpc.artifact.submit inline para artefatos grandes; resolver referência não transfere conteúdo.',
    fixes: [
      'Separar Control Plane (RPC de controle, metadados e referências) de Data Plane (canal controlado com integridade e quotas).',
      'Commit exige received_size == expected_size e H(assembled_content) == expected_digest (SHA-256).',
      'Canal de transferência herda autorização específica da operação.',
    ],
    spec: 'rpc.artifact.transfer.begin | chunk | commit | abort | status',
    tests: ['Contrato mínimo: transfer_id, artifact_id, expected_digest, expected_size, chunk_index, chunk_digest, transfer_scope, expires_at'],
  },
  {
    id: 'XCF-004',
    severity: 'BLOCKER',
    domains: 'Catalog ↔ RPC ↔ Conformance',
    title: 'Exceção de bootstrap sem contrato formal suficiente',
    risk: 'Uma implementação pode rejeitar todo ciclo enquanto outra aceita qualquer ciclo com bootstrap=true.',
    fixes: [
      'Criar USF-BOOTSTRAP-PROFILE-v0.1 com bootstrap_profile_id, conjunto fechado de componentes, ordem de fases e autoridade aprovadora.',
      'Exceção explícita, assinada e limitada ao grafo e fases declaradas.',
      'CycleAllowed ⇔ BootstrapProfileValid ∧ Cycle ⊆ DeclaredBootstrapGraph.',
    ],
    spec: 'USF-BOOTSTRAP-PROFILE-v0.1\nCycleAllowed ⇔ BootstrapProfileValid ∧ Cycle ⊆ DeclaredBootstrapGraph',
    tests: ['NEG-017-A: ciclo sem perfil → REJECTED', 'NEG-017-B: ciclo fora do grafo aprovado → REJECTED', 'POS-BOOT-001: bootstrap autorizado → PASS'],
  },
  {
    id: 'XCF-005',
    severity: 'MAJOR',
    domains: 'RPC ↔ Storage ↔ Execution',
    title: 'Persistência e idempotência precisam de regra de commit',
    risk: 'Queda entre efeito real e registro persistente da chave de idempotência (retenção 24h) pode gerar estado inconsistente.',
    fixes: [
      'Especificar máquina de estados durável em 8 etapas para toda operação mutável.',
      'Não chamar a garantia de exactly-once; reconciliar antes de qualquer nova tentativa.',
      'Definir comportamento se a retenção de 24h expirar com efeito em andamento.',
    ],
    spec: 'RECEIVED → VALIDATED → AUTHORIZED → INTENT_DURABLE → EFFECT_STARTED → EFFECT_CONFIRMED → RESULT_DURABLE → RESPONDED',
    tests: ['Consulta de estado obrigatória pela mesma idempotency_key'],
  },
  {
    id: 'XCF-006',
    severity: 'MAJOR',
    domains: 'Trust ↔ Conformance',
    title: 'Independência do perfil C5 sem critério operacional',
    risk: 'Principals distintos não provam independência real entre executor e verificador.',
    fixes: [
      'Exigir declaração de independência cobrindo identidade/autoridade distintas e ausência de controle administrativo compartilhado.',
      'Ambiente e toolchain de verificação separados com proveniência verificável e declaração de conflitos.',
    ],
    spec: 'Perfil C5: 7 dimensões obrigatórias de independência',
    tests: ['Declaração explícita de independência em atestações C5'],
  },
  {
    id: 'XCF-007',
    severity: 'MAJOR',
    domains: 'Trust ↔ RPC ↔ Evidence',
    title: 'Perfil híbrido USF-HYBRID-SIG-01 sem matriz de aplicabilidade',
    risk: 'Ambiguidade sobre quais objetos exigem Ed25519 + ML-DSA-65 e confusão com transporte TLS 1.3.',
    fixes: [
      'Criar matriz de aplicabilidade: evidências de longa retenção, atestações, certificados de identidade, políticas, delegações e mensagens RPC.',
      'Separar assinatura híbrida de objeto do handshake TLS 1.3.',
    ],
    spec: 'USF-HYBRID-SIG-01 = Ed25519 ∧ ML-DSA-65 (TLS fora do escopo híbrido v0.1)',
    tests: ['TRUST-011 / TRUST-012 validam conjunção obrigatória'],
  },
  {
    id: 'XCF-008',
    severity: 'MAJOR',
    domains: 'Catalog ↔ Trust',
    title: 'USF-FND-003 reúne fronteiras de autoridade distintas',
    risk: 'Agrupar Security, Policy e Observability pode permitir que observabilidade altere trust roots ou conceda permissões.',
    fixes: [
      'Preservar USF-FND-003 no catálogo de 25 labs, mas separar 3 subcomponentes e interfaces.',
      'OBSERVABILITY não assina políticas nem emite/revoga credenciais.',
      'POLICY-EVALUATION não altera trust roots.',
    ],
    spec: 'USF-FND-003\n ├── SECURITY-CONTROL\n ├── POLICY-EVALUATION\n └── OBSERVABILITY',
    tests: ['Separação estrita de interfaces sem fundir poderes'],
  },
  {
    id: 'XCF-009',
    severity: 'MAJOR',
    domains: 'Catalog ↔ Conformance',
    title: 'Matriz de dependências precisa ser fonte normativa única',
    risk: 'Testes e protocolo podem criar dependências implícitas incompatíveis ou promover dependência de dev para execução.',
    fixes: [
      'Representar toda dependência por relação canônica de 7 campos.',
      'Distinguir dependência obrigatória de opcional; impedir promoção local.',
    ],
    spec: 'source_component_id | target_component_id | dependency_type | version_constraint | required_capabilities | failure_behavior | bootstrap_exception_reference',
    tests: ['Validação contra matriz canônica única'],
  },
] as const;

export const USF_PRINCIPALS: readonly UsfPrincipalRow[] = [
  { type: 'HUMAN_USER', canRequest: 'Sim', canExecute: 'Por delegação', canAuthorize: 'Não, por padrão', canVerify: 'Não, por padrão' },
  { type: 'COMPONENT', canRequest: 'Sim, no escopo', canExecute: 'Sob política', canAuthorize: 'Não', canVerify: 'Não' },
  { type: 'SERVICE', canRequest: 'Sim', canExecute: 'Sob política', canAuthorize: 'Não, por padrão', canVerify: 'Conforme delegação' },
  { type: 'EXECUTOR', canRequest: 'Não*', canExecute: 'Sim', canAuthorize: 'Não', canVerify: 'Não' },
  { type: 'VERIFIER', canRequest: 'Não*', canExecute: 'Não', canAuthorize: 'Não', canVerify: 'Sim' },
  { type: 'POLICY_AUTHORITY', canRequest: 'Não*', canExecute: 'Não', canAuthorize: 'Sim', canVerify: 'Não' },
  { type: 'TRUST_ADMINISTRATOR', canRequest: 'Não*', canExecute: 'Não', canAuthorize: 'Trust lifecycle', canVerify: 'Não' },
  { type: 'AUDITOR', canRequest: 'Consulta', canExecute: 'Não', canAuthorize: 'Não', canVerify: 'Verificação independente' },
] as const;

export const USF_TRUST_DOMAINS: readonly UsfTrustDomain[] = [
  { id: 'usf://root', description: 'Raiz de confiança administrativa (offline)' },
  { id: 'usf://control', description: 'Identidade e política da Foundry' },
  { id: 'usf://execution', description: 'Executores e workloads isolados' },
  { id: 'usf://project/<id>', description: 'Isolamento lógico por projeto' },
] as const;

export const USF_CREDENTIAL_ROTATION_POLICIES: readonly UsfCredentialRotationPolicy[] = [
  { credential: 'Root Authority', maxValidity: '5 anos', rotationPolicy: 'Planejada, com sobreposição' },
  { credential: 'Intermediate Authority', maxValidity: '365 dias', rotationPolicy: 'Renovação antes de 30 dias' },
  { credential: 'Workload Credential', maxValidity: '24 horas', rotationPolicy: 'Renovação ao restar 1/3' },
  { credential: 'RPC Session', maxValidity: '1 hora', rotationPolicy: 'Nova autenticação após expirar' },
  { credential: 'Delegation Grant', maxValidity: '24 horas', rotationPolicy: 'Nova concessão explícita' },
  { credential: 'Policy Authorization', maxValidity: '24 horas', rotationPolicy: 'Reavaliação ao expirar' },
] as const;

export const USF_REVOCATION_EFFECTS: readonly UsfRevocationEffect[] = [
  { revokedObject: 'Workload credential', activeOperationsEffect: 'Reautenticação ou terminação' },
  { revokedObject: 'Policy', activeOperationsEffect: 'Quarentena ou terminação' },
  { revokedObject: 'Delegation grant', activeOperationsEffect: 'Cessar operações dependentes' },
  { revokedObject: 'Intermediate authority', activeOperationsEffect: 'Invalidar credenciais descendentes' },
  { revokedObject: 'Root authority', activeOperationsEffect: 'Bloqueio do domínio e recuperação' },
] as const;

export const USF_TRUST_CRITERIA: readonly UsfTrustCriterion[] = [
  { id: 'TRUST-001', scenario: 'Principal com identidade desconhecida', expected: 'Rejeitado', status: 'SPEC_CLOSED' },
  { id: 'TRUST-002', scenario: 'Credencial expirada', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-003', scenario: 'Credencial assinada por raiz desconhecida', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-004', scenario: 'Credencial revogada (mesmo com assinatura válida)', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-005', scenario: 'Delegação acima da autoridade do delegador', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-006', scenario: 'Subdelegação não autorizada (depth > 1)', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-007', scenario: 'Workload tenta adicionar trust root', expected: 'Rejeitado', status: 'SPEC_CLOSED' },
  { id: 'TRUST-008', scenario: 'Autoridade de política tenta emitir root', expected: 'Rejeitado', status: 'SPEC_CLOSED' },
  { id: 'TRUST-009', scenario: 'Chave antiga usada após rotação e desativação', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-010', scenario: 'Revogação indisponível em operação privilegiada', expected: 'Bloqueada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-011', scenario: 'Assinatura híbrida com apenas Ed25519 válida', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
  { id: 'TRUST-012', scenario: 'Assinatura híbrida com apenas ML-DSA-65 válida', expected: 'Rejeitada', status: 'SPEC_CLOSED' },
] as const;

export const USF_CANONICAL_DELEGATION_GRANT = Object.freeze({
  grant_id: 'grant-2026-8841',
  delegator: 'usf://control/POLICY_AUTHORITY/USF-FND-003',
  delegate: 'usf://execution/EXECUTOR/USF-EXEC-001',
  capabilities: ['exec.isolated.run'],
  resource_scope: 'usf://project/proj-alpha-kernel',
  valid_from: '2026-12-27T17:00:00Z',
  valid_until: '2026-12-28T17:00:00Z',
  max_delegation_depth: 1,
  revocable: true,
  policy_reference: 'pol-alpha-v0.2',
  signature_profile: USF_HYBRID_SIG_PROFILE,
});

export const USF_RPC_ENVELOPES: Readonly<Record<UsfRpcEnvelopePresetId, UsfRpcEnvelopePreset>> = {
  exec: {
    id: 'exec',
    label: 'rpc.execution.create (REQUEST)',
    envBytes: '4.128 B / 1 MiB (0,39%)',
    payBytes: '1.840 B / 768 KiB (0,23%)',
    barWidthPct: 4,
    payload: {
      protocol_version: 1,
      message_type: 'REQUEST',
      message_id: 'msg-9f41c02a-8b11',
      correlation_id: null,
      idempotency_key: 'idem-exec-2026-00412',
      sender_principal: 'usf://control/COMPONENT/USF-CORE-001',
      recipient_service: 'Execution Supervisor',
      operation_id: 'rpc.execution.create',
      component_id: 'USF-EXEC-002',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:00Z',
      expires_at: '2026-12-27T17:22:30Z',
      nonce: 'a8f19d0c4e2b7719002a11f3c8d9e412',
      payload_digest: 'sha256:8b21c4e9...91f0',
      payload: {
        host_environment_id: 'host-01',
        target_environment_id: 'tgt-riscv',
        execution_mode: 'CONTAINERIZED',
        resource_profile_id: 'prof-c5',
      },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
  transfer: {
    id: 'transfer',
    label: 'rpc.artifact.transfer.begin (DATA PLANE)',
    envBytes: '3.640 B / 1 MiB (0,35%)',
    payBytes: '1.120 B / 768 KiB (0,14%)',
    barWidthPct: 3,
    payload: {
      protocol_version: 1,
      message_type: 'REQUEST',
      message_id: 'msg-7c22a110-1d44',
      correlation_id: null,
      idempotency_key: 'idem-trf-9910',
      sender_principal: 'usf://execution/COMPONENT/USF-EXEC-001',
      recipient_service: 'Artifact Service',
      operation_id: 'rpc.artifact.transfer.begin',
      component_id: 'USF-EXEC-001',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:10Z',
      expires_at: '2026-12-27T17:22:40Z',
      nonce: 'c4e91b220a81f7339102d44e1a0b77c1',
      payload_digest: 'sha256:4d19a2f0...33c8',
      payload: {
        transfer_id: 'trf-8841',
        artifact_id: 'art-kernel-elf',
        expected_size: 48234496,
        expected_digest: 'sha256:99e1...b2',
        transfer_scope: 'proj-alpha-kernel',
      },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
  cancel: {
    id: 'cancel',
    label: 'rpc.execution.cancel (CANCEL)',
    envBytes: '2.410 B / 1 MiB (0,23%)',
    payBytes: '512 B / 768 KiB (0,06%)',
    barWidthPct: 2,
    payload: {
      protocol_version: 1,
      message_type: 'CANCEL',
      message_id: 'msg-5a01b991-4e20',
      correlation_id: 'msg-9f41c02a-8b11',
      idempotency_key: 'idem-cancel-7712',
      sender_principal: 'usf://control/HUMAN_USER/op-01',
      recipient_service: 'Execution Supervisor',
      operation_id: 'rpc.execution.cancel',
      component_id: 'USF-EXEC-002',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:15Z',
      expires_at: '2026-12-27T17:22:45Z',
      nonce: 'e1209f44b11c8832a019d33e7f12004a',
      payload_digest: 'sha256:1a00f8c2...77d1',
      payload: { reason: 'OPERATOR_ABORT' },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
  conflict: {
    id: 'conflict',
    label: 'RPC_IDEMPOTENCY_CONFLICT (ERROR)',
    envBytes: '2.890 B / 1 MiB (0,28%)',
    payBytes: '640 B / 768 KiB (0,08%)',
    barWidthPct: 2,
    payload: {
      protocol_version: 1,
      message_type: 'ERROR',
      message_id: 'msg-err-8812',
      correlation_id: 'msg-9f41c02a-8b11',
      idempotency_key: 'idem-exec-2026-00412',
      sender_principal: 'usf://control/SERVICE/execution-supervisor',
      recipient_service: 'USF-CORE-001',
      operation_id: 'rpc.execution.create',
      component_id: 'USF-EXEC-002',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:18Z',
      expires_at: '2026-12-27T17:22:48Z',
      nonce: 'f9912c003a11e882b771c440912a881e',
      payload_digest: 'sha256:77c1e002...19a4',
      payload: {
        error_code: 'RPC_IDEMPOTENCY_CONFLICT',
        idempotency_key: 'idem-exec-2026-00412',
        rule: 'RPC-007',
      },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
};

export const USF_RPC_IDEM_STEPS: readonly string[] = [
  '1. RECEIVED',
  '2. VALIDATED',
  '3. AUTHORIZED',
  '4. INTENT_DURABLE',
  '5. EFFECT_STARTED',
  '6. EFFECT_CONFIRMED',
  '7. RESULT_DURABLE',
  '8. RESPONDED',
] as const;

export const USF_RPC_OPS: readonly UsfRpcOperation[] = [
  { operation: 'rpc.component.register', service: 'Registry', effect: 'Persistente', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.component.validate', service: 'Validator', effect: 'Não mutável', idempotency: 'READ_ONLY' },
  { operation: 'rpc.policy.evaluate', service: 'Policy Service', effect: 'Decisão persistente', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.policy.revoke', service: 'Policy Authority', effect: 'Persistente', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.artifact.submit', service: 'Artifact Service', effect: 'Persistente (≤768 KiB)', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.artifact.resolve', service: 'Artifact Service', effect: 'Leitura', idempotency: 'READ_ONLY' },
  { operation: 'rpc.build.create', service: 'Build Service', effect: 'Persistente', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.execution.create', service: 'Execution Supervisor', effect: 'Efeito externo', idempotency: 'NON_IDEMPOTENT' },
  { operation: 'rpc.execution.cancel', service: 'Execution Supervisor', effect: 'Efeito externo', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.evidence.submit', service: 'Evidence Service', effect: 'Persistente', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.evidence.verify', service: 'Verification Service', effect: 'Decisão persistente', idempotency: 'IDEMPOTENT' },
  { operation: 'rpc.identity.resolve', service: 'Identity Service', effect: 'Leitura', idempotency: 'READ_ONLY' },
  { operation: 'rpc.trust.status', service: 'Trust Service', effect: 'Leitura', idempotency: 'READ_ONLY' },
] as const;

export const USF_RPC_TRANSFER_CONTRACT: readonly Readonly<{ field: string; rule: string }>[] = [
  { field: 'transfer_id', rule: 'Identificador único da transferência' },
  { field: 'artifact_id', rule: 'Identidade imutável do artefato' },
  { field: 'expected_digest', rule: 'SHA-256 esperado do conteúdo completo' },
  { field: 'expected_size', rule: 'Tamanho total esperado em bytes' },
  { field: 'chunk_index', rule: 'Índice sequencial ou endereçado' },
  { field: 'chunk_digest', rule: 'Integridade individual do bloco' },
  { field: 'transfer_scope', rule: 'Projeto, componente e operação autorizados' },
  { field: 'expires_at', rule: 'Expiração da sessão de transferência' },
] as const;

export const USF_RPC_LIMITS: readonly Readonly<{ metric: string; limit: string }>[] = [
  { metric: 'Envelope total / Payload resposta', limit: '1 MiB' },
  { metric: 'Payload de solicitação', limit: '768 KiB' },
  { metric: 'Mensagens em voo (principal / serviço)', limit: '16 / 256' },
  { metric: 'Conexões simultâneas / Frequência', limit: '4 / 100 req/min' },
  { metric: 'Timeouts (conexão / padrão / máximo)', limit: '5s / 30s / 300s' },
  { metric: 'Fila por principal / Eventos pendentes', limit: '64 / 256' },
  { metric: 'Retenção mínima de deduplicação', limit: '24 horas' },
] as const;

export const USF_RPC_ERROR_CODES: readonly string[] = [
  'RPC_INVALID_MESSAGE',
  'RPC_AUTHENTICATION_FAILED',
  'RPC_AUTHORIZATION_DENIED',
  'RPC_POLICY_EXPIRED',
  'RPC_POLICY_REVOKED',
  'RPC_REPLAY_DETECTED',
  'RPC_IDEMPOTENCY_CONFLICT',
  'RPC_RESOURCE_LIMIT',
  'RPC_TIMEOUT',
  'RPC_EXECUTION_UNKNOWN',
  'RPC_INTEGRITY_FAILURE',
  'RPC_UNKNOWN_OPERATION',
  'RPC_CORRELATION_MISMATCH',
  'RPC_RECONCILIATION_REQUIRED',
] as const;

export const USF_RPC_CRITERIA: readonly UsfRpcCriterion[] = [
  { id: 'RPC-001', scenario: 'Envelope sem message_id', expected: 'Rejeitado (RPC_INVALID_MESSAGE)' },
  { id: 'RPC-002', scenario: 'Envelope acima de 1 MiB', expected: 'Rejeitado (RPC_RESOURCE_LIMIT)' },
  { id: 'RPC-003', scenario: 'Payload acima de 768 KiB', expected: 'Rejeitado (usar rpc.artifact.transfer.*)' },
  { id: 'RPC-004', scenario: 'Mensagem expirada', expected: 'Rejeitada' },
  { id: 'RPC-005', scenario: 'Timestamp fora da tolerância (±5s)', expected: 'Rejeitada' },
  { id: 'RPC-006', scenario: 'Nonce repetido', expected: 'Rejeitado (RPC_REPLAY_DETECTED)' },
  { id: 'RPC-007', scenario: 'Idempotency key com payload divergente', expected: 'Rejeitada (RPC_IDEMPOTENCY_CONFLICT)' },
  { id: 'RPC-008', scenario: 'Principal sem autorização', expected: 'Rejeitado (RPC_AUTHORIZATION_DENIED)' },
  { id: 'RPC-009', scenario: 'Operação desconhecida', expected: 'Rejeitada' },
  { id: 'RPC-010', scenario: 'Excesso de mensagens em voo (>16/256)', expected: 'Limitado e registrado' },
  { id: 'RPC-011', scenario: 'Perda de resposta após efeito colateral', expected: 'Reconciliável, sem retry automático' },
  { id: 'RPC-012', scenario: 'Executor perde conexão', expected: 'Observação UNKNOWN (XCF-002)' },
  { id: 'RPC-013', scenario: 'Target solicita acesso privilegiado ao host', expected: 'Rejeitado' },
  { id: 'RPC-014', scenario: 'Serviço executa com política revogada', expected: 'Rejeitado (RPC_POLICY_REVOKED)' },
  { id: 'RPC-015', scenario: 'Cancelamento sem confirmação', expected: 'Não marcar como CANCELLED' },
  { id: 'RPC-016', scenario: 'Resposta com correlation_id incorreto', expected: 'Rejeitada' },
] as const;

/**
 * Indica em tempo/espaço constantes se há filtro de categoria ativo (diferente de 'ALL')
 * ou termo de busca não vazio nas listagens do USF Studio.
 */
export function hasActiveUsfListFilters(categoryFilter: string, search: string): boolean {
  return categoryFilter !== 'ALL' || /\S/.test(search);
}

/**
 * Filtra os 25 laboratórios canônicos por família (A–F ou ALL) e termo de busca.
 */
export function filterUsfLabs(
  labs: readonly UsfLab[],
  family: UsfFamilyCode | 'ALL',
  search: string,
): readonly UsfLab[] {
  const normalized = search.trim().toLowerCase();
  return labs.filter(lab => {
    if (family !== 'ALL' && lab.family !== family) return false;
    if (!normalized) return true;
    return (
      lab.id.toLowerCase().includes(normalized) ||
      lab.name.toLowerCase().includes(normalized) ||
      lab.scope.toLowerCase().includes(normalized)
    );
  });
}

/**
 * Filtra os vetores negativos UCC (NEG-001..035) por grupo (`bucket` ou `ALL`) e termo de busca.
 * Complexidade: Tempo O(n), Espaço O(n), sem mutação da entrada.
 */
export function filterUsfNegVectors(
  vectors: readonly UsfNegVector[],
  bucket: UsfNegBucket | 'ALL',
  search: string,
): readonly UsfNegVector[] {
  const normalized = search.trim().toLowerCase();
  return vectors.filter(vector => {
    if (bucket !== 'ALL' && vector.bucket !== bucket) return false;
    if (!normalized) return true;
    return (
      vector.id.toLowerCase().includes(normalized) ||
      vector.group.toLowerCase().includes(normalized) ||
      vector.description.toLowerCase().includes(normalized)
    );
  });
}

/**
 * Detecta ciclos direcionados no grafo de dependências (arestas `lab.down`) via DFS em 3 cores.
 */
export function detectDependencyCycles(labs: readonly UsfLab[]): UsfCycleDetectionResult {
  const byId = new Map(labs.map(lab => [lab.id, lab]));
  const color = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const cycles: string[][] = [];

  function visit(nodeId: string) {
    color.set(nodeId, 1);
    stack.push(nodeId);
    const node = byId.get(nodeId);
    if (node) {
      for (const nextId of node.down) {
        if (!byId.has(nextId)) continue;
        const nextColor = color.get(nextId) ?? 0;
        if (nextColor === 1) {
          const cycleStart = stack.indexOf(nextId);
          if (cycleStart >= 0) {
            cycles.push([...stack.slice(cycleStart), nextId]);
          }
        } else if (nextColor === 0) {
          visit(nextId);
        }
      }
    }
    stack.pop();
    color.set(nodeId, 2);
  }

  for (const lab of labs) {
    if ((color.get(lab.id) ?? 0) === 0) {
      visit(lab.id);
    }
  }

  return { hasCycle: cycles.length > 0, cycles };
}

/**
 * Valida o Contrato de Interface (Invariante I5) para um laboratório no DAG.
 * Fail-closed: rejeita se o nó não existir, possuir referências órfãs ou houver ciclo.
 */
export function validateInterfaceContractI5(
  labId: string,
  labs: readonly UsfLab[],
): UsfInterfaceI5Validation {
  const byId = new Map(labs.map(l => [l.id, l]));
  const lab = byId.get(labId);
  if (!lab) {
    return {
      valid: false,
      labId,
      interfaceSchema: '',
      upstreamCount: 0,
      downstreamCount: 0,
      missingTargets: [labId],
      cycleDetected: false,
      verdict: 'REJECTED',
      reason: `Componente ${labId} não encontrado no catálogo canônico de 25 laboratórios.`,
    };
  }
  const missingTargets = [...lab.up, ...lab.down].filter(ref => !byId.has(ref));
  const cycleResult = detectDependencyCycles(labs);
  const valid = missingTargets.length === 0 && !cycleResult.hasCycle && lab.interfaceSchema.length > 0;
  return {
    valid,
    labId: lab.id,
    interfaceSchema: lab.interfaceSchema,
    upstreamCount: lab.up.length,
    downstreamCount: lab.down.length,
    missingTargets,
    cycleDetected: cycleResult.hasCycle,
    verdict: valid ? 'PASS' : 'REJECTED',
    reason: valid
      ? `Contrato I5 válido (${lab.interfaceSchema}): ${lab.up.length} upstream, ${lab.down.length} downstream, 0 ciclos no DAG.`
      : cycleResult.hasCycle
        ? `Violação NEG-017 / XCF-004: ciclo detectado no grafo (${cycleResult.cycles[0]?.join(' → ')}).`
        : `Referências ausentes no catálogo: ${missingTargets.join(', ')}.`,
  };
}

/**
 * Simula tentativa de escape de confinamento (FS-CONF-001 / FS-I07) no debugger USF-EXEC-002.
 */
export function simulateExecutionEscape(
  currentBlockedCount: number,
  currentTrace: readonly UsfSyscallTraceEntry[],
): { readonly blockedCount: number; readonly trace: readonly UsfSyscallTraceEntry[] } {
  const entry: UsfSyscallTraceEntry = {
    timestamp: '01:16:41.002',
    operation: 'openat(O_RDWR)',
    target: '/usf/evidence/audit/root.log',
    decision: 'REJECTED (FS-I07 / Seccomp)',
    blocked: true,
  };
  return {
    blockedCount: currentBlockedCount + 1,
    trace: [entry, ...currentTrace],
  };
}

/**
 * Avalia limpeza destrutiva de temporário/lease (FS-ADR-006 / FS-TMP-002).
 * Fail-closed: bloqueia descarte enquanto o estado for RECONCILIATION_REQUIRED ou QUARANTINED.
 */
export function evaluateTemporaryCleanup(lease: UsfTemporaryLease): UsfCleanupEvaluation {
  if (lease.state === 'RECONCILIATION_REQUIRED' || lease.state === 'QUARANTINED') {
    return {
      allowed: false,
      code: 'REJECTED',
      nextState: lease.state,
      message: `REJECTED (FS-TMP-002 / 9.2): Limpeza destrutiva de ${lease.temporaryObjectId} bloqueada enquanto o estado for ${lease.state}.`,
    };
  }
  return {
    allowed: true,
    code: 'CLEANED',
    nextState: 'CLEANED',
    message: `CLEANED (fs.temporary.cleanup): Propriedade e lease de ${lease.temporaryObjectId} verificados; limpeza registrada.`,
  };
}

/**
 * Simula publicação atômica de artefato em 8 etapas (FS-ADR-004).
 */
export function simulateAtomicPublish(input: {
  readonly name: string;
  readonly digest: string;
  readonly mode: UsfPublishSimulationMode;
  readonly nextQuarantineSeq: number;
}): UsfPublishSimulationResult {
  const safeName = input.name.trim() || 'artefato-sem-nome.bin';
  const safeDigest = input.digest.trim() || 'sha256:0000...';
  const failStep = input.mode === 'FS-ART-002' ? 4 : input.mode === 'FS-ART-003' ? 6 : 99;

  const steps: UsfPublishStepResult[] = USF_PUBLISH_PIPELINE_STEPS.map((label, idx) => {
    const step = idx + 1;
    if (step < failStep) return { step, label, status: 'OK' };
    if (step === failStep) {
      return { step, label, status: input.mode === 'FS-ART-002' ? 'DIVERGÊNCIA' : 'TIMEOUT' };
    }
    return { step, label, status: 'ABORTADO' };
  });

  if (input.mode === 'SUCCESS') {
    const artifact: UsfArtifactRecord = {
      id: safeName,
      digest: safeDigest,
      state: 'PUBLISHED',
      authority: 'USF-FND-001',
      policyId: 'pol-dec-4020',
      executionId: 'exec-9925',
      seqStage: 4,
    };
    return {
      outcome: 'PUBLISHED',
      steps,
      artifact,
      quarantineRecord: null,
      wormOperation: `fs.object.publish · ${safeName}`,
      summary: `Publicação atômica concluída (PUBLISHED) para ${safeName} sob mediação de USF-FND-001 / USF-FND-003.`,
    };
  }

  if (input.mode === 'FS-ART-002') {
    return {
      outcome: 'REJECTED',
      steps,
      artifact: {
        id: safeName,
        digest: safeDigest,
        state: 'REJECTED',
        authority: 'FS-ART-002 (Digest divergente)',
        policyId: 'pol-dec-4020',
        executionId: 'exec-9925',
        seqStage: 1,
      },
      quarantineRecord: null,
      wormOperation: `fs.object.reject (FS-ART-002) · ${safeName}`,
      summary: `Publicação rejeitada na etapa 4 (FS-ART-002): divergência de digest SHA-256 em ${safeName}.`,
    };
  }

  const recId = `rec-q-${input.nextQuarantineSeq}`;
  return {
    outcome: 'UNKNOWN',
    steps,
    artifact: null,
    quarantineRecord: {
      id: recId,
      operation: `fs.object.publish · ${safeName}`,
      interruptedStage: 'COMMITTING (etapa 6)',
      state: 'EFFECT_UNKNOWN_QUARANTINED',
      digest: safeDigest,
    },
    wormOperation: `fs.object.quarantine (FS-ART-003) · ${recId}`,
    summary: `Timeout na etapa 6 (FS-ART-003): ${recId} retido em EFFECT_UNKNOWN_QUARANTINED aguardando reconciliação.`,
  };
}

/**
 * Reconcilia um registro em quarentena e emite a operação WORM append-only correspondente.
 */
export function reconcileQuarantineRecord(
  records: readonly UsfQuarantineRecord[],
  recordId: string,
  outcome: UsfQuarantineState,
  proofDigest: string,
): { readonly records: readonly UsfQuarantineRecord[]; readonly wormOperation: string } {
  const safeProof = proofDigest.trim() || 'rcpt:none';
  const updated = records.map(rec =>
    rec.id === recordId ? { ...rec, state: outcome } : rec,
  );
  return {
    records: updated,
    wormOperation: `fs.recovery.reconcile · ${recordId} → ${outcome} (${safeProof})`,
  };
}

/**
 * Gera a prévia determinística do ConformanceReport (Seção 4.9).
 * Fail-closed (Seção 4.10): qualquer teste obrigatório NOT_RUN, FAIL ou BLOCKED
 * resulta em `NOT_CONFORMANT`, e `freeze_gate` permanece sempre `NOT_AUTHORIZED` na UI.
 */
export function buildConformanceReport(
  profileId: UsfConformanceProfileId,
  fsTests: readonly UsfFsTest[],
  negVectors: readonly UsfNegVector[],
): UsfConformanceReport {
  const fsPass = fsTests.filter(t => t.verdict === 'PASS').length;
  const negPass = negVectors.filter(v => v.verdict === 'PASS').length;

  const failedTests = [
    ...fsTests.filter(t => t.verdict === 'FAIL').map(t => t.id),
    ...negVectors.filter(v => v.verdict === 'FAIL').map(v => v.id),
  ];
  const blockedTests = [
    ...fsTests.filter(t => t.verdict === 'BLOCKED').map(t => t.id),
    ...negVectors.filter(v => v.verdict === 'BLOCKED').map(v => v.id),
  ];
  const notRunTests = [
    ...fsTests.filter(t => t.verdict === 'NOT_RUN').map(t => t.id),
    ...negVectors.filter(v => v.verdict === 'NOT_RUN').map(v => v.id),
  ];

  const allFsPass = fsTests.length > 0 && fsPass === fsTests.length;
  const allNegPass = negVectors.length > 0 && negPass === negVectors.length;
  const requiresNegVectors = profileId === 'USF-C4-SECURITY' || profileId === 'USF-C5-INDEPENDENT';
  const isConformant =
    failedTests.length === 0 &&
    blockedTests.length === 0 &&
    allFsPass &&
    (!requiresNegVectors || allNegPass);

  return {
    report_id: 'rep-2026-0419',
    component_id: 'USF-EXEC-002',
    declaration_digest: 'sha256:3a91c0...e41b',
    policy_id: 'pol-alpha-v0.2',
    artifact_digest: 'sha256:8b21c4...91f0',
    suite_version: USF_CONFORMANCE_SUITE_VERSION,
    profile_id: profileId,
    environment_id: 'env-iso-strict-v2',
    verdict: isConformant ? 'CONFORMANT' : 'NOT_CONFORMANT',
    freeze_gate: USF_FREEZE_GATE_STATUS,
    authority_engine: USF_POLICY_ENGINE_ID,
    test_results: {
      filesystem_pass: `${fsPass}/${fsTests.length}`,
      negative_vectors_pass: `${negPass}/${negVectors.length}`,
    },
    failed_tests: failedTests,
    blocked_tests: blockedTests,
    not_run_tests: notRunTests.slice(0, 12),
    limitations:
      profileId === 'USF-C5-INDEPENDENT'
        ? [
            'Reprodução independente pendente de auditor externo (7 dimensões · XCF-006)',
            'UI sem autoridade de segurança: Freeze Gate permanece NOT_AUTHORIZED',
          ]
        : ['Execução simulada na UI sem autoridade própria: mediação obrigatória em USF-FND-003'],
    executor_principal: 'usf://execution/EXECUTOR/USF-EXEC-001',
    verifier_principal:
      profileId === 'USF-C5-INDEPENDENT'
        ? 'usf://control/VERIFIER/auditor-indep-01'
        : 'optional_for_profile',
    report_digest: 'sha256:77f01a...c209',
    signature: {
      profile: USF_HYBRID_SIG_PROFILE,
      algorithms: ['Ed25519', 'ML-DSA-65'],
    },
  };
}

/**
 * Filtra os achados de Revisão de Consistência Cruzada (XCF-001..009).
 */
export function filterXcfFindings(
  findings: readonly UsfXcfFinding[],
  severity: UsfXcfSeverity | 'ALL',
  search: string,
): readonly UsfXcfFinding[] {
  const q = search.trim().toLowerCase();
  return findings.filter(item => {
    if (severity !== 'ALL' && item.severity !== severity) return false;
    if (!q) return true;
    return (
      item.id.toLowerCase().includes(q) ||
      item.title.toLowerCase().includes(q) ||
      item.domains.toLowerCase().includes(q) ||
      item.tests.join(' ').toLowerCase().includes(q)
    );
  });
}

/**
 * Gera resumo JSON estruturado da revisão XCF-001..009 com status de pareceres.
 */
export function buildXcfReviewSummaryJson(
  findings: readonly UsfXcfFinding[],
  reviewedIds: ReadonlySet<string>,
): string {
  const blockers = findings.filter(f => f.severity === 'BLOCKER');
  const payload = {
    schema: 'usf.xcf-review-summary.v0.1',
    authority_engine: USF_POLICY_ENGINE_ID,
    ui_authority: USF_NO_SECURITY_AUTHORITY_LABEL,
    freeze_gate: USF_FREEZE_GATE_STATUS,
    total_findings: findings.length,
    blockers_count: blockers.length,
    majors_count: findings.length - blockers.length,
    reviewed_ids: [...reviewedIds].sort(),
    findings: findings.map(f => ({
      id: f.id,
      severity: f.severity,
      domains: f.domains,
      title: f.title,
      reviewed: reviewedIds.has(f.id),
      derived_tests_count: f.tests.length,
    })),
  };
  return JSON.stringify(payload, null, 2);
}

/**
 * Simula rotação ou revogação de credencial (USF-TRUST-AND-IDENTITY-SPEC-v0.1).
 */
export function simulateTrustAction(action: 'rotate' | 'revoke'): string {
  if (action === 'rotate') {
    return '1. Nova chave gerada → 2. Validada → 3. Credencial vinculada emitida → 4. Cadeia distribuída → 5. Sobreposição controlada → 6. Chave anterior desativada (TRUST-009 ativo) → 7. Transição registrada → 8. Evidência preservada.';
  }
  return 'Estado alterado para REVOKED (KEY_COMPROMISE). Novas operações: NEGADAS (TRUST-004). Operações ativas: Reautenticação ou terminação imediata sob USF-FND-003.';
}

/**
 * Avança a máquina de idempotência de 8 etapas (USF-RPC/1 · XCF-005).
 */
export function advanceRpcIdempotencyStep(currentStep: number): UsfRpcIdempotencyState {
  const nextStep = currentStep >= 8 || currentStep < 1 ? 1 : currentStep + 1;
  return {
    step: nextStep,
    crashedUnknown: false,
    statusLabel: `Etapa ${nextStep} / 8`,
  };
}

/**
 * Simula queda em EFFECT_STARTED gerando estado UNKNOWN reconciliável (XCF-002 / RPC-011).
 */
export function simulateRpcCrashUnknown(): UsfRpcIdempotencyState {
  return {
    step: 5,
    crashedUnknown: true,
    statusLabel: 'UNKNOWN (Reconciliar)',
  };
}

/**
 * Simula validação normativa de envelope USF-RPC/1 (RPC-001..016).
 */
export function simulateRpcValidation(scenario: UsfRpcValidationScenario): UsfRpcValidationResult {
  if (scenario === 'ok') {
    return {
      accepted: true,
      code: 'ACCEPT',
      message: 'ACCEPT · Envelope válido (1.840 B), nonce registrado, encaminhado para INTENT_DURABLE.',
    };
  }
  if (scenario === 'size') {
    return {
      accepted: false,
      code: 'RPC_RESOURCE_LIMIT',
      message: 'REJECT · RPC_RESOURCE_LIMIT (RPC-003): Payload de 920 KiB excede 768 KiB. Utilize rpc.artifact.transfer.begin.',
    };
  }
  if (scenario === 'replay') {
    return {
      accepted: false,
      code: 'RPC_REPLAY_DETECTED',
      message: 'REJECT · RPC_REPLAY_DETECTED (RPC-006): Nonce já consumido para este sender_principal.',
    };
  }
  return {
    accepted: false,
    code: 'RPC_IDEMPOTENCY_CONFLICT',
    message: 'REJECT · RPC_IDEMPOTENCY_CONFLICT (RPC-007): payload_digest diverge do registro durável.',
  };
}

export const SCHEMA_USF_AC_MATRIX_TELEMETRY_V1 = 'usf.telemetry.ac-matrix.v1' as const;
export const USF_AC_MATRIX_FREEZE_GATE_LABEL = 'Freeze Gate: NOT_AUTHORIZED' as const;
export const USF_AC_MATRIX_AUTHORITY_NOTICE =
  'Sem autoridade de segurança · Decisões atribuídas a USF-FND-003' as const;
export const USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL =
  'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED' as const;
export const DEFAULT_USF_TELEMETRY_MAX_AGE_SECONDS = 900 as const;
export const MAX_USF_TELEMETRY_MAX_AGE_SECONDS = 86_400 as const;
export const CANONICAL_USF_AC_GATE_COUNT = 16 as const;
export const CANONICAL_USF_LAB_COUNT = 25 as const;

export type TelemetryFreshnessStatus =
  | 'VERIFIED'
  | 'FAIL_CLOSED_MISSING'
  | 'FAIL_CLOSED_EXPIRED'
  | 'FAIL_CLOSED_INVALID';

export type UsfEvidenceVerdict =
  | 'PASS'
  | 'FAIL'
  | 'INCONCLUSIVE'
  | 'NOT_RUN'
  | 'BLOCKED'
  | 'INVALID';

export type UsfEpistemicClaim = 'DECLARED' | 'IMPLEMENTED' | 'VERIFIED';

export type UsfAcGateSpec = {
  readonly id: string;
  readonly criterion: string;
  readonly expected_evidence: string;
  readonly test_symbol: string;
};

export const CANONICAL_USF_AC_MATRIX: readonly UsfAcGateSpec[] = Object.freeze([
  {
    id: 'AC-01',
    criterion: '25 laboratórios possuem identidade canônica',
    expected_evidence: 'Catálogo validado',
    test_symbol: 'ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog',
  },
  {
    id: 'AC-02',
    criterion: 'Todo laboratório tem perfil de execução',
    expected_evidence: 'Execution Contract',
    test_symbol: 'ac_02_every_lab_has_authenticated_execution_contract_profile',
  },
  {
    id: 'AC-03',
    criterion: 'Dependências estão classificadas',
    expected_evidence: 'Grafo sem ciclos obrigatórios',
    test_symbol: 'ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed',
  },
  {
    id: 'AC-04',
    criterion: 'UCC e PC possuem versionamento',
    expected_evidence: 'Testes de schema',
    test_symbol: 'ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver',
  },
  {
    id: 'AC-05',
    criterion: 'Estados de lifecycle são explícitos',
    expected_evidence: 'Testes de transição',
    test_symbol: 'ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression',
  },
  {
    id: 'AC-06',
    criterion: 'A UI não é autoridade de segurança',
    expected_evidence: 'Testes de autorização no backend',
    test_symbol: 'ac_06_ui_is_not_security_authority_backend_policy_engine_enforces',
  },
  {
    id: 'AC-07',
    criterion: 'Execução passa pelo broker',
    expected_evidence: 'Testes de bypass',
    test_symbol: 'ac_07_execution_passes_exclusively_through_broker_bypass_blocked',
  },
  {
    id: 'AC-08',
    criterion: 'Artefatos são endereçados por conteúdo',
    expected_evidence: 'Testes de digest',
    test_symbol: 'ac_08_artifacts_are_content_addressed_and_tamper_evident',
  },
  {
    id: 'AC-09',
    criterion: 'Evidências vinculam artefato e ambiente',
    expected_evidence: 'Testes de obsolescência',
    test_symbol: 'ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests',
  },
  {
    id: 'AC-10',
    criterion: 'Falhas são contidas',
    expected_evidence: 'Testes de isolamento',
    test_symbol: 'ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets',
  },
  {
    id: 'AC-11',
    criterion: 'API distingue falha e negação',
    expected_evidence: 'Testes de erro',
    test_symbol: 'ac_11_api_distinguishes_policy_denial_from_operational_failure',
  },
  {
    id: 'AC-12',
    criterion: 'UI oferece navegação coerente',
    expected_evidence: 'Testes de interação',
    test_symbol: 'ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent',
  },
  {
    id: 'AC-13',
    criterion: 'Operações importantes geram eventos',
    expected_evidence: 'Testes de auditabilidade',
    test_symbol: 'ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events',
  },
  {
    id: 'AC-14',
    criterion: 'Revogação é propagada',
    expected_evidence: 'Testes de credenciais e evidências',
    test_symbol: 'ac_14_revocation_propagates_across_cascade_lc_and_active_mounts',
  },
  {
    id: 'AC-15',
    criterion: 'MVP tem fluxo ponta a ponta',
    expected_evidence: 'Relatório de integração',
    test_symbol: 'ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified',
  },
  {
    id: 'AC-16',
    criterion: 'Reprodução independente é possível',
    expected_evidence: 'Relatório de terceiro',
    test_symbol:
      'ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization',
  },
]);

export const CANONICAL_USF_LAB_CATALOG: ReadonlyArray<readonly [string, string]> = Object.freeze([
  ['LAB-01', 'Operating System'],
  ['LAB-02', 'Database'],
  ['LAB-03', 'Virtual Machine'],
  ['LAB-04', 'Web Server'],
  ['LAB-05', 'Game Engine'],
  ['LAB-06', 'Compiler'],
  ['LAB-07', 'Programming Language'],
  ['LAB-08', 'Browser'],
  ['LAB-09', 'Blockchain'],
  ['LAB-10', 'Encryption Algorithm'],
  ['LAB-11', 'CPU Emulator'],
  ['LAB-12', 'File System'],
  ['LAB-13', 'Container Runtime'],
  ['LAB-14', 'Package Manager'],
  ['LAB-15', 'Shell'],
  ['LAB-16', 'Window Manager'],
  ['LAB-17', 'GUI Toolkit'],
  ['LAB-18', 'Text Editor'],
  ['LAB-19', 'IDE'],
  ['LAB-20', 'Version Control System'],
  ['LAB-21', 'Network Protocol'],
  ['LAB-22', 'OS Kernel in Assembly'],
  ['LAB-23', 'Scheduler'],
  ['LAB-24', 'Memory Allocator'],
  ['LAB-25', 'Hypervisor'],
]);

export const TELEMETRY_FRESHNESS_LABELS_PT_BR: Readonly<Record<TelemetryFreshnessStatus, string>> =
  Object.freeze({
    VERIFIED: 'VERIFICADO',
    FAIL_CLOSED_MISSING: 'INDISPONIVEL_FAIL_CLOSED (evidência ausente)',
    FAIL_CLOSED_EXPIRED: 'INDISPONIVEL_FAIL_CLOSED (evidência expirada)',
    FAIL_CLOSED_INVALID: 'INDISPONIVEL_FAIL_CLOSED (evidência inválida ou corrompida)',
  });

export type UsfNormativeGatesSnapshot = {
  readonly freeze_gate: typeof USF_AC_MATRIX_FREEZE_GATE_LABEL;
  readonly authority_notice: string;
  readonly policy_authority_ref: typeof USF_POLICY_ENGINE_ID;
  readonly original_rc4_source_127ed848: typeof USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL;
};

export type UsfAcGateTelemetryEntry = {
  readonly ac_id: string;
  readonly criterion: string;
  readonly expected_evidence: string;
  readonly test_symbol: string;
  readonly verdict: UsfEvidenceVerdict;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
};

export type UsfLabTelemetryEntry = {
  readonly lab_id: string;
  readonly domain: string;
  readonly implemented: boolean;
  readonly epistemic_claim: UsfEpistemicClaim;
  readonly verdict: UsfEvidenceVerdict;
  readonly probe_digest: string;
  readonly summary_pt_br: string;
};

/**
 * Contrato fechado de telemetria viva da matriz executável `AC-01..AC-16` (`LAB-01..LAB-25`),
 * produzido por `rafael-arkhe/arkhe-os#407` (`usf.telemetry.ac-matrix.v1`).
 */
export type UsfAcMatrixTelemetryV1 = {
  readonly schema_version: typeof SCHEMA_USF_AC_MATRIX_TELEMETRY_V1;
  readonly measured_at_utc: string;
  readonly max_age_seconds: number;
  readonly status: TelemetryFreshnessStatus;
  readonly normative_gates: UsfNormativeGatesSnapshot;
  readonly ac_gates: readonly UsfAcGateTelemetryEntry[];
  readonly labs: readonly UsfLabTelemetryEntry[];
  readonly jcs_sha256: string;
};

export type UsfAcMatrixTelemetrySummary = {
  readonly total_ac_gates: number;
  readonly passed_ac_gates: number;
  readonly total_labs: number;
  readonly implemented_labs: number;
  readonly verified_labs: number;
  readonly declared_or_not_run_labs: number;
};

export type UsfAcMatrixTelemetrySource = 'env_file' | 'repo_artifact' | 'inline' | 'none';

/**
 * Resultado da avaliação estritamente fail-closed de frescor e integridade JCS de
 * `UsfAcMatrixTelemetryV1`. Quando `status !== 'VERIFIED'`, `snapshot` e `summary`
 * são obrigatoriamente `null`.
 */
export type UsfAcMatrixTelemetryEvaluation = {
  readonly status: TelemetryFreshnessStatus;
  readonly status_label_pt_br: string;
  readonly evaluated_at_utc: string;
  readonly age_seconds: number | null;
  readonly max_age_seconds: number | null;
  readonly reason_pt_br: string;
  readonly source: UsfAcMatrixTelemetrySource;
  readonly normative_gates: UsfNormativeGatesSnapshot;
  readonly summary: UsfAcMatrixTelemetrySummary | null;
  readonly snapshot: UsfAcMatrixTelemetryV1 | null;
};

export type UsfAcMatrixTelemetryValidator = (
  rawJson: string | Uint8Array | null | undefined,
  nowUtc?: string,
  source?: UsfAcMatrixTelemetrySource,
) => UsfAcMatrixTelemetryEvaluation;

export function formatTelemetryFreshnessLabelPtBr(status: TelemetryFreshnessStatus): string {
  return TELEMETRY_FRESHNESS_LABELS_PT_BR[status];
}

export function isUsfAcMatrixTelemetryVerified(
  evaluation: UsfAcMatrixTelemetryEvaluation | null | undefined,
): evaluation is UsfAcMatrixTelemetryEvaluation & {
  readonly status: 'VERIFIED';
  readonly summary: UsfAcMatrixTelemetrySummary;
  readonly snapshot: UsfAcMatrixTelemetryV1;
} {
  return Boolean(
    evaluation &&
      evaluation.status === 'VERIFIED' &&
      evaluation.snapshot !== null &&
      evaluation.summary !== null,
  );
}

export type UsfSchemaRegistryItem = {
  readonly id: string;
  readonly file: string;
  readonly title: string;
  readonly role: string;
  readonly expected_sha256: string;
  readonly actual_sha256: string;
  readonly verified: boolean;
};

export type UsfArchitectureCrateRef = {
  readonly crate_name: string;
  readonly canonical_path: string;
  readonly layer: string;
};

export type UsfP7RepositorySnapshot = {
  readonly schema_version: typeof USF_P7_BRIDGE_SCHEMA_VERSION;
  readonly ui_authority: typeof USF_NO_SECURITY_AUTHORITY_LABEL;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
  readonly canonical_labs_count: number | null;
  readonly ac_matrix_telemetry: UsfAcMatrixTelemetryEvaluation;
  readonly agi_telemetry?: UsfAgiTelemetryEvaluation;
  readonly schema_registry: {
    readonly registry_version: string;
    readonly draft: string;
    readonly offline_resolution_mode: string;
    readonly network_fetch_allowed: boolean;
    readonly contract_schema_count: number;
    readonly total_schemas: number;
    readonly all_digests_verified: boolean;
    readonly entries: readonly UsfSchemaRegistryItem[];
  };
  readonly rc4_canon: {
    readonly profile_version: string;
    readonly message_count: number;
    readonly enum_count: number;
    readonly reconstructed_proto_sha256: string;
    readonly reconstructed_proto_matches_expected: boolean;
    readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
    readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  };
  readonly architecture_registry_crates: readonly UsfArchitectureCrateRef[];
  readonly snapshot_digest: string;
};

export const USF_API_ERROR_CODES = Object.freeze({
  FORBIDDEN: 'USF_FORBIDDEN',
  RATE_LIMITED: 'USF_RATE_LIMITED',
  SNAPSHOT_UNAVAILABLE: 'USF_SNAPSHOT_UNAVAILABLE',
  BYPASS_ATTEMPT_DENIED: 'BYPASS_ATTEMPT_DENIED',
  TARGET_AUTH_REJECTED: 'TARGET_AUTH_REJECTED',
  REVOKED_AT_USE: 'REVOKED_AT_USE',
  ECON_ISOLATION_VIOLATION: 'ECON_ISOLATION_VIOLATION',
  LEDGER_PERSISTENCE_FAILURE: 'LEDGER_PERSISTENCE_FAILURE',
} as const);

export type UsfApiErrorCode =
  (typeof USF_API_ERROR_CODES)[keyof typeof USF_API_ERROR_CODES];

export type UsfApiErrorStatus = 403 | 422 | 429 | 503;

/**
 * Contrato de interface fail-closed (`ADV-SA-02` / `FC-10`) para submissões
 * em `POST /api/usf`: a UI web nunca atua como fonte de verdade de `τ`.
 */
export const USF_SUBMISSION_SCHEMA_VERSION = 'usf.execution-submission.v1' as const;
export const USF_TAU_ATTESTATION_VERSION = 'usf.backend-tau.v1' as const;
export const USF_TAU_ATTESTATION_ALGORITHM = 'HMAC-SHA256' as const;
export const USF_TAU_TARGET_AUTH_REJECTED_CODE = 'TARGET_AUTH_REJECTED' as const;
export const USF_TAU_DEFAULT_TTL_SECONDS = 300 as const;
export const USF_TAU_MAX_TTL_SECONDS = 900 as const;
export const USF_AUDIT_SUBMISSION_REJECTED_ACTION = 'usf_submission_rejected' as const;
export const USF_AUDIT_SUBMISSION_ACCEPTED_ACTION = 'usf_submission_accepted' as const;

export type UsfSubmissionTauVerdict = 'VERIFIED' | 'INVALID';

export type UsfSubmissionRejectionReason =
  | 'non_owner'
  | 'invalid_submission_payload'
  | 'missing_backend_tau_signature'
  | 'malformed_backend_tau_signature'
  | 'signing_key_unavailable'
  | 'expired_backend_tau_signature'
  | 'future_backend_tau_signature'
  | 'actor_mismatch'
  | 'payload_mismatch'
  | 'invalid_backend_tau_signature'
  | 'replayed_backend_tau_nonce';

/**
 * Atestado criptográfico de `τ` emitido exclusivamente pelo backend de `/api/usf`
 * (HMAC-SHA256 verificado em tempo constante no servidor).
 */
export type UsfBackendTauAttestation = {
  readonly version: typeof USF_TAU_ATTESTATION_VERSION;
  readonly algorithm: typeof USF_TAU_ATTESTATION_ALGORITHM;
  readonly tau: 'VERIFIED';
  readonly actorId: string;
  readonly labId: string;
  readonly isolationProfile: string;
  readonly projectScope: string;
  readonly issuedAtUtc: string;
  readonly expiresAtUtc: string;
  readonly nonce: string;
  readonly signature: string;
};

/**
 * Payload de submissão enviado a `POST /api/usf`.
 * O campo opcional `tau` vindo do cliente web nunca possui autoridade de segurança
 * e é ignorado pelo servidor na ausência de `tauAttestation` criptograficamente válida.
 */
export type UsfSubmissionRequest = {
  readonly labId: string;
  readonly isolationProfile: string;
  readonly projectScope: string;
  readonly tau?: string;
  readonly tauAttestation?: UsfBackendTauAttestation | null;
};

export type UsfSubmissionAcceptedResponse = {
  readonly schema_version: typeof USF_SUBMISSION_SCHEMA_VERSION;
  readonly status: 'QUEUED_FOR_POLICY_ENGINE';
  readonly tau: 'VERIFIED';
  readonly dispatched: true;
  readonly dispatchCountDelta: 1;
  readonly dispatchId: string;
  readonly labId: string;
  readonly isolationProfile: string;
  readonly projectScope: string;
  readonly actorId: string;
  readonly attestedAtUtc: string;
  readonly receivedAtUtc: string;
  readonly ui_authority: typeof USF_NO_SECURITY_AUTHORITY_LABEL;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
};

export type UsfSubmissionRejectedResponse = {
  readonly schema_version: typeof USF_SUBMISSION_SCHEMA_VERSION;
  readonly error: string;
  readonly code: typeof USF_TAU_TARGET_AUTH_REJECTED_CODE;
  readonly status: 403 | 422;
  readonly tau: 'INVALID';
  readonly dispatched: false;
  readonly dispatchCountDelta: 0;
  readonly reason: UsfSubmissionRejectionReason;
  readonly ui_authority: typeof USF_NO_SECURITY_AUTHORITY_LABEL;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
};

export type UsfSubmissionResponse =
  | UsfSubmissionAcceptedResponse
  | UsfSubmissionRejectedResponse;

/**
 * Contrato tipado de resposta de erro fail-closed de `GET /api/usf/snapshot`
 * para os códigos normativos `403`, `429` e `503`.
 */
export type UsfApiErrorPayload = {
  readonly error: string;
  readonly code: UsfApiErrorCode;
  readonly status: UsfApiErrorStatus;
  readonly retryAfterSeconds?: number;
  readonly ui_authority: typeof USF_NO_SECURITY_AUTHORITY_LABEL;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
};

export const USF_AUDIT_DENIED_ACTION = 'usf_snapshot_access_denied' as const;

export type UsfAuditDeniedReason =
  | 'unauthenticated'
  | 'non_owner'
  | 'rate_limited'
  | 'invalid_schema_path';

/**
 * Contrato estruturado do evento de auditoria emitido quando um acesso
 * a `GET /api/usf/snapshot` é negado (`401`, `403` ou `429`).
 */
export type UsfAuditDeniedEvent = {
  readonly event: typeof USF_AUDIT_DENIED_ACTION;
  readonly route: 'usf/snapshot';
  readonly method: 'GET';
  readonly status: 401 | 403 | 429;
  readonly code: UsfApiErrorCode | 'USF_UNAUTHENTICATED';
  readonly reason: UsfAuditDeniedReason;
  readonly actorId: string | null;
  readonly actorRole: string | null;
  readonly clientIp: string;
  readonly ui_authority: typeof USF_NO_SECURITY_AUTHORITY_LABEL;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
  readonly timestamp: string;
};

export type UsfModalExportA11ySpec = {
  readonly wcagTags: readonly ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
  readonly requiredNormativeLabels: readonly [
    typeof USF_NO_SECURITY_AUTHORITY_LABEL,
    typeof USF_POLICY_ENGINE_ID,
    typeof USF_FREEZE_GATE_STATUS,
    typeof USF_ORIGINAL_RC4_SOURCE_STATUS,
  ];
  readonly modalTargets: readonly string[];
  readonly exportActions: readonly string[];
};

/**
 * Especificação de acessibilidade WCAG 2.2 AA para os modais e ações
 * de exportação de `/usf` (consumida pela suíte `axe-core`).
 */
export const USF_MODAL_EXPORT_A11Y_SPEC: UsfModalExportA11ySpec = Object.freeze({
  wcagTags: Object.freeze(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] as const),
  requiredNormativeLabels: Object.freeze([
    USF_NO_SECURITY_AUTHORITY_LABEL,
    USF_POLICY_ENGINE_ID,
    USF_FREEZE_GATE_STATUS,
    USF_ORIGINAL_RC4_SOURCE_STATUS,
  ] as const),
  modalTargets: Object.freeze([
    'Contrato v0.2',
    'Nova execução isolada',
    'Critérios de Congelamento (Freeze Gate)',
    'Prévia ConformanceReport (4.9)',
    'Cobertura de Testes Derivados (XCF)',
    'Inspeção do achado XCF',
    'Simular tentativa de escape (FS-CONF-001)?',
  ] as const),
  exportActions: Object.freeze([
    'Copiar pacote de auditoria USF P7 (JSON)',
    'Copiar JSON',
    'Copiar resumo JSON',
    'Exportar JSON',
  ] as const),
});

export type UsfAuditArtifactBundle = {
  readonly schema: 'usf.p7-audit-artifact.v1';
  readonly ui_authority: typeof USF_NO_SECURITY_AUTHORITY_LABEL;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
  readonly contract_version: typeof USF_CONTRACT_VERSION;
  readonly active_view: UsfViewId;
  readonly canonical_labs_count: number | null;
  readonly ac_matrix_telemetry_status: TelemetryFreshnessStatus;
  readonly conformance_report: UsfConformanceReport;
  readonly repository_snapshot: UsfP7RepositorySnapshot | null;
};

/**
 * Índices imutáveis O(1) amortizado pré-construídos na carga do módulo (tempo/espaço O(k)).
 */
export const USF_VIEW_BY_ID: ReadonlyMap<UsfViewId, UsfViewMeta> = new Map(
  USF_VIEWS.map(view => [view.id, view]),
);
export const USF_LAB_BY_ID: ReadonlyMap<string, UsfLab> = new Map(
  USF_LABS.map(lab => [lab.id, lab]),
);
export const USF_XCF_BY_ID: ReadonlyMap<string, UsfXcfFinding> = new Map(
  USF_XCF_FINDINGS.map(finding => [finding.id, finding]),
);

/**
 * Resolve o parâmetro `?view=` de `/usf` de forma fechada (fallback para `'workspace'`).
 */
export function resolveUsfViewId(raw?: string | null): UsfViewId {
  if (!raw) return 'workspace';
  const normalized = raw.trim().toLowerCase() as UsfViewId;
  return USF_VIEW_BY_ID.has(normalized) ? normalized : 'workspace';
}

/**
 * Constrói o caminho canônico de deep-link para uma das 9 visões do USF P7 Studio.
 */
export function buildUsfViewHref(view: UsfViewId): string {
  return view === 'workspace' ? '/usf' : `/usf?view=${encodeURIComponent(view)}`;
}

/**
 * Resolve o próximo índice de aba WAI-ARIA (roving tabindex) em tempo O(1) e espaço O(1).
 * Fail-closed: retorna `null` para tecla não mapeada, `total <= 0` ou índice inválido.
 */
export function resolveNextUsfTabIndex(
  currentIndex: number,
  key: string,
  total: number,
): number | null {
  if (!Number.isInteger(total) || total <= 0) return null;
  if (!Number.isInteger(currentIndex) || currentIndex < 0 || currentIndex >= total) return null;
  if (key === 'ArrowRight') return (currentIndex + 1) % total;
  if (key === 'ArrowLeft') return (currentIndex - 1 + total) % total;
  if (key === 'Home') return 0;
  if (key === 'End') return total - 1;
  return null;
}

export const USF_OFFLINE_HOLD_REASON_CODE = 'CONEXAO_OFFLINE_DADOS_EM_CACHE' as const;

export type UsfConnectivityEvaluatedStatus =
  | TelemetryFreshnessStatus
  | 'HOLD'
  | 'EXPIRED'
  | 'INVALID'
  | 'MISSING'
  | 'UNAVAILABLE';

export type UsfConnectivityTauStatus = UsfConnectivityEvaluatedStatus;

export type UsfConnectivityTauState = {
  readonly status: UsfConnectivityTauStatus;
  readonly reasonCode: typeof USF_OFFLINE_HOLD_REASON_CODE | null;
  readonly isOnline: boolean;
  readonly degradedToHold: boolean;
};

/**
 * Resolve o estado epistêmico τ de conectividade do USF P7 Studio em O(1) tempo e espaço.
 * Regra estritamente fail-closed:
 * - Se `!isOnline && evaluatedStatus === 'VERIFIED'`, degrada para `{ status: 'HOLD', reasonCode: 'CONEXAO_OFFLINE_DADOS_EM_CACHE' }`.
 * - Preserva `EXPIRED`, `INVALID`, `MISSING`, `UNAVAILABLE`, `FAIL_CLOSED_*` e `HOLD` sem nunca promover para `VERIFIED`.
 */
export function resolveUsfConnectivityTauState(
  isOnline: boolean,
  evaluatedStatus: UsfConnectivityEvaluatedStatus,
): UsfConnectivityTauState {
  const online = Boolean(isOnline);
  switch (evaluatedStatus) {
    case 'VERIFIED':
      if (!online) {
        return {
          status: 'HOLD',
          reasonCode: USF_OFFLINE_HOLD_REASON_CODE,
          isOnline: false,
          degradedToHold: true,
        };
      }
      return {
        status: 'VERIFIED',
        reasonCode: null,
        isOnline: true,
        degradedToHold: false,
      };
    case 'HOLD':
    case 'EXPIRED':
    case 'INVALID':
    case 'MISSING':
    case 'UNAVAILABLE':
    case 'FAIL_CLOSED_MISSING':
    case 'FAIL_CLOSED_EXPIRED':
    case 'FAIL_CLOSED_INVALID':
      return {
        status: evaluatedStatus,
        reasonCode: null,
        isOnline: online,
        degradedToHold: false,
      };
    default:
      return {
        status: 'UNAVAILABLE',
        reasonCode: null,
        isOnline: online,
        degradedToHold: false,
      };
  }
}

/**
 * Constrói o pacote JSON determinístico de auditoria USF P7 para exportação no Arkhe-Intra,
 * preservando estritamente todos os portões normativos ativos e o estado fail-closed da
 * telemetria viva `AC-01..AC-16`.
 */
export function buildUsfAuditArtifactBundle(input: {
  readonly activeView: UsfViewId;
  readonly conformanceReport: UsfConformanceReport;
  readonly repositorySnapshot: UsfP7RepositorySnapshot | null;
}): UsfAuditArtifactBundle {
  const telemetry = input.repositorySnapshot?.ac_matrix_telemetry ?? null;
  const verifiedSummary = isUsfAcMatrixTelemetryVerified(telemetry) ? telemetry.summary : null;
  return {
    schema: 'usf.p7-audit-artifact.v1',
    ui_authority: USF_NO_SECURITY_AUTHORITY_LABEL,
    authority_engine: USF_POLICY_ENGINE_ID,
    freeze_gate: USF_FREEZE_GATE_STATUS,
    original_rc4_source_127ed848: USF_ORIGINAL_RC4_SOURCE_STATUS,
    contract_version: USF_CONTRACT_VERSION,
    active_view: input.activeView,
    canonical_labs_count: verifiedSummary ? verifiedSummary.total_labs : null,
    ac_matrix_telemetry_status: telemetry?.status ?? 'FAIL_CLOSED_MISSING',
    conformance_report: input.conformanceReport,
    repository_snapshot: input.repositorySnapshot,
  };
}

export type ShellConnectivityMode = 'online' | 'offline' | 'unknown';
export type ShellConnectivityTauStatus = 'ONLINE' | 'HOLD';

export interface ShellConnectivityTauStateInput {
  readonly online: boolean | null | undefined;
  readonly serviceWorkerReady?: boolean;
}

export interface ShellConnectivityTauState {
  readonly mode: ShellConnectivityMode;
  readonly tau: ShellConnectivityTauStatus;
  readonly offline: boolean;
  readonly apiNetworkOnly: true;
  readonly labelPtBr: string;
  readonly detailPtBr: string;
  readonly liveAnnouncementPtBr: string;
  readonly tone: 'success' | 'warn';
}

/**
 * Resolve o estado epistêmico `τ` de conectividade para o shell e o USF P7 Studio em modo fail-closed.
 * Quando offline ou indeterminado, rebaixa `τ` para `HOLD` e sinaliza explicitamente que `/api/*`
 * opera estritamente em modo network-only.
 */
export function resolveShellConnectivityTauState(
  input: ShellConnectivityTauStateInput,
): ShellConnectivityTauState {
  if (input.online === true) {
    return {
      mode: 'online',
      tau: 'ONLINE',
      offline: false,
      apiNetworkOnly: true,
      labelPtBr: 'Conectado · τ: ONLINE',
      detailPtBr: input.serviceWorkerReady
        ? 'Shell estático em cache local; chamadas /api/* permanecem estritamente network-only.'
        : 'Conectado à rede; chamadas /api/* permanecem estritamente network-only.',
      liveAnnouncementPtBr:
        'Conectividade restabelecida. Rotas /api/* operam estritamente em modo network-only.',
      tone: 'success',
    };
  }
  if (input.online === false) {
    return {
      mode: 'offline',
      tau: 'HOLD',
      offline: true,
      apiNetworkOnly: true,
      labelPtBr: 'Modo offline · τ: HOLD',
      detailPtBr:
        'Sem conexão de rede. O shell estático permanece acessível, mas /api/* opera em modo network-only estrito e nenhum veredito online é sintetizado.',
      liveAnnouncementPtBr:
        'Modo offline ativo (τ: HOLD). Chamadas /api/* estão indisponíveis em modo network-only.',
      tone: 'warn',
    };
  }
  return {
    mode: 'unknown',
    tau: 'HOLD',
    offline: false,
    apiNetworkOnly: true,
    labelPtBr: 'Conectividade indeterminada · τ: HOLD',
    detailPtBr:
      'Estado de rede ainda não confirmado. Chamadas /api/* exigem conexão ativa em modo network-only.',
    liveAnnouncementPtBr: '',
    tone: 'warn',
  };
}

