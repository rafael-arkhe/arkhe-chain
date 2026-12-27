# Registro independente — não provisionado

`public-keys.json` é um candidato tipado com `keys: []` e quórum mínimo de dois.
Ele é intencionalmente incapaz de aprovar um perfil. Não há chaves privadas neste
diretório. Não foram criados `public-keys.sig` nem uma ancoragem de transparência.

`REGISTRY-DIGEST.txt` é somente a identidade canônica do candidato vazio; **não é
um pin confiável** e não deve ser usado como aprovação ou prova de ancoragem.

A administração independente deve definir:

- ID, versão (`2`), quórum (`threshold`), separação institucional mínima (`min_distinct_orgs`), diversidade jurisdicional (`min_distinct_jurisdictions`), época de revogação (`revocation_epoch`) e TTL do snapshot (`snapshot_ttl_seconds`);
- chaves públicas Ed25519, IDs únicos, escopo `policy_ids`, `org_id`, `custody_model` (`SelfCustody` | `IndependentCustodian` | `HsmQuorum`), `jurisdiction`, estado e validade;
- assinatura administrativa e procedimento de verificação;
- ancoragem auditável, política de rotação/revogação e distribuição do digest e de `pinned_min_epoch` por canal independente do perfil e do modelo;
- recarga do resolver dentro da janela `snapshot_ttl_seconds` após alterações do registro.

O verificador canônico em `arkhe-governance` exige simultaneamente quórum (`threshold`),
separação institucional (`min_distinct_orgs`, impedindo que múltiplas chaves do mesmo
`org_id` satisfaçam independência institucional), diversidade jurisdicional
(`min_distinct_jurisdictions`), frescor de revogação (`revocation_epoch >= pinned_min_epoch`)
e validade temporal do snapshot (`now <= snapshot_issued_at + snapshot_ttl_seconds`). A
atestação fora de banda de que cada `org_id` corresponde a uma entidade jurídica distinta
permanece responsabilidade do processo de provisionamento da administração independente.

Este repositório não gera uma raiz administrativa para dar aparência de confiança
ao próprio registro. Os responsáveis precisam provisionar a raiz real e comprovar
a aprovação/ancoragem fora do processo que propõe a classificação.

O pin confiável identifica este registro, não o perfil. Rotação, revogação ou
qualquer alteração do conteúdo requerem incrementar `revocation_epoch`, distribuir o
novo pin e o novo `pinned_min_epoch` pelo canal independente e substituir o resolver
verificado. As aprovações do perfil vinculam o digest do registro: para usar o registro
alterado, recolha novas aprovações. O digest local do candidato vazio não substitui esse
procedimento.

Expiração das chaves e do snapshot (`snapshot_ttl_seconds`) e monotonicidade de
`revocation_epoch` são aplicadas em modo fail-closed pelo verificador. O operador ainda
precisa configurar a frequência de recarga do snapshot abaixo de `snapshot_ttl_seconds` e
o comportamento operacional caso a atualização remota falhe antes de autorizar uso em
produção.
