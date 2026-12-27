# Registro independente — não provisionado

`public-keys.json` é um candidato tipado com `keys: []` e quórum mínimo de dois.
Ele é intencionalmente incapaz de aprovar um perfil. Não há chaves privadas neste
diretório. Não foram criados `public-keys.sig` nem uma ancoragem de transparência.

`REGISTRY-DIGEST.txt` é somente a identidade canônica do candidato vazio; **não é
um pin confiável** e não deve ser usado como aprovação ou prova de ancoragem.

A administração independente deve definir:

- ID, versão (`2`), quórum (`threshold`), separação institucional mínima
  (`min_distinct_orgs`), diversidade jurisdicional mínima
  (`min_distinct_jurisdictions`), época de revogação (`revocation_epoch`),
  timestamp de emissão do snapshot (`snapshot_issued_at`), TTL do snapshot
  (`snapshot_ttl_seconds`) e responsáveis do registro;
- chaves públicas Ed25519, IDs únicos, escopo `policy_ids`, estado, validade e
  metadados de governança por chave (`org_id`, `custody_model` em
  `SelfCustody` | `IndependentCustodian` | `HsmQuorum`, e `jurisdiction`);
- assinatura administrativa e procedimento de verificação;
- ancoragem auditável, política de rotação/revogação e distribuição do digest e
  do `pinned_min_epoch` por canal independente do perfil e do modelo;
- recarga do resolver após alterações do registro ou avanço de época.

O verificador em `governance/arkhe-governance` valida simultaneamente o pin
fornecido, o quórum mínimo (`threshold`), a separação institucional
(`min_distinct_orgs`, impedindo que 2-de-2 chaves do mesmo `org_id` passem como
independência institucional), a diversidade jurisdicional exigida pela política
(`min_distinct_jurisdictions`), o piso monotônico de revogação
(`revocation_epoch >= pinned_min_epoch`) e o frescor do snapshot
(`now <= snapshot_issued_at + snapshot_ttl_seconds`). A veracidade dos metadados
declarados por cada chave continua vinculada ao digest pinado e à auditoria
fora de banda no provisionamento da raiz.

Este repositório não gera uma raiz administrativa para dar aparência de confiança
ao próprio registro. Os responsáveis precisam provisionar a raiz real e comprovar
a aprovação/ancoragem fora do processo que propõe a classificação.

O pin confiável identifica este registro, não o perfil. Rotação, revogação ou
qualquer alteração do conteúdo requerem incrementar `revocation_epoch`, renovar
`snapshot_issued_at`, distribuir o novo pin e o `pinned_min_epoch` pelo canal
independente e substituir o resolver verificado. As aprovações do perfil vinculam
o digest do registro: para usar o registro alterado, recolha novas aprovações.
O digest local do candidato vazio não substitui esse procedimento.

Expiração de chave, frescor do snapshot (`snapshot_ttl_seconds`) e época mínima
de revogação (`revocation_epoch`) são conferidos de forma fail-closed em cada
verificação. O operador ainda precisa definir a frequência operacional de
emissão/recarga de snapshots e o comportamento de alerta quando uma atualização
falha antes de autorizar uso em produção.
