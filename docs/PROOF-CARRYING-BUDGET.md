# Saída de orçamento com prova embarcada v1

Esta primeira fatia integra um certificado aritmético finito ao `ContainmentGate`
existente. Trata-se de um fluxo de biblioteca opt-in e um exemplo executável offline,
não de um executor de pagamentos, um sistema de provas para LLM, um verificador Rocq/STL
ou um sistema ZK.

## Predicado e certificado

A governança confiável fornece `BudgetSpec { version: 1, limit, max_items }`.
Para de 1 até `max_items` custos inteiros sem sinal de 64 bits (no máximo 256), o
predicado é: a soma matemática é representável como `u64`, igual ao total de saída
e não excede o limite confiável. Unidades e autenticidade das entradas são responsabilidades
do host. Custos zero e limite zero são válidos; uma entrada vazia não é válida.

`arkhe_agent::budget_pco::infer` retorna o total e a derivação de prefixos em conjunto.
`prove` monta o `BudgetProof` transportável, vinculando o par gerado ao digest completo
de `WorkIntent`, digest de `WER`, digest de política, digest de especificação e ao
identificador do verificador `arkhe/budget-sum-checker/v1`. Todas as identidades usam
domínios `BLAKE3` distintos e o codificador determinístico apenas-inteiros existente.
Nenhuma projeção canônica de `WER` ou `WorkIntent` foi alterada.

O verificador independente é
`arkhe_verify_core::output_proof::verify_budget_proof`. Ele não depende nem
invoca `arkhe-agent`. Ele valida:

- Especificação/verificador suportados, entrada limitada e comprimento exato do certificado.
- Compromissos exatos de requisição, política, worker, entrada e saída.
- Caso base `s[0] = 0`.
- Cada passo de inferência `s[i+1] = s[i] + cost[i]`, usando `u128` para rejeitar wraparound de `u64`.
- Conclusão `s[n] = output.total <= spec.limit`.

A justificativa matemática é indução finita: a base é a soma vazia; cada passo verificado
estende a mesma soma exatamente pelo próximo custo; o último valor verificado é, portanto,
a soma exata. Este argumento não é uma prova mecanicamente verificada do verificador Rust.
Sua implementação e as bibliotecas de hash/codificação permanecem parte da base de computação
confiável (TCB). A verificação do certificado é `O(n)`, com `n <= 256`.

## Integração com o portão

1. Um `PolicyResolver` confiável habilita o recurso por meio de `required_budget_proof` e fornece
   a especificação, além de suas regras ordinárias de autorização.
2. O host autentica/adota a entrada e o `WER` através da fronteira de admissão existente.
   O modelo ou produtor não recebe nenhuma capacidade de admissão ou assinatura.
3. O host verifica e armazena a prova completa e seu envelope `BudgetProof` antes da ação.
   O sujeito do envelope é o digest do `WER`; os hashes de carga útil e registro são o digest
   do certificado; a política é o digest da política atual; os pais são exatamente
   `[worker_digest, input_digest]`.
4. `EvidenceReader::budget_proof(worker_digest)` transporta o certificado. Trata-se de
   transporte não confiável: o portão sempre invoca novamente o verificador independente e
   exige o envelope admitido correspondente de `EvidenceReader::get`.
5. Os caminhos existentes admitido e admitido roteado para revisão humana realizam essa
   verificação. O caminho síncrono básico recusa políticas que exijam prova, incluindo
   intenções não protegidas. Transporte ausente/não suportado, prova malformada, proveniência
   divergente ou especificação alterada negam autorização.
6. A autorização é concedida somente após a governança ordinária e eventual revisão humana
   também passarem. Sua referência compromete o certificado sob `AKG:AUTHZ:PCO:v1\0`:
   `BLAKE3(domain || intent_digest || policy_digest || worker_digest || proof_digest)`.
   Políticas legadas continuam usando o protocolo de referência existente.

O estado privado de certificado verificado não pode ser fornecido por chamadores públicos.
O digest de especificação verificado antes das leituras de evidência é comparado novamente antes
da autorização. Alterações de especificação durante a consulta não podem autorizar silenciosamente
a prova antiga.

## Reprodução

A partir da raiz do repositório:

```powershell
cargo run --locked -p arkhe-kernel --example budget_pco
cargo test --locked -p arkhe-kernel --test budget_pco --test rejection_gates
```

O exemplo gera e serializa um certificado para `[20, 30, 50]` sob um limite de 100,
verifica-o de forma independente, retém a evidência em um leitor local e solicita
autorização ao portão. Ele imprime `external_action_executed: false`.
A evidência local e a política pertencente ao host no exemplo são sintéticas; nenhuma
assinatura, banco de dados, autoridade de carimbo de tempo ou ação externa é fabricada.

## Fronteiras remanescentes

O `PgWormGraph` de produção ainda não implementa o novo transporte opcional de provas;
seu padrão não retorna prova, portanto habilitar um perfil que exija prova nesse leitor
nega a operação. Não há nenhuma nova rota de API permissiva nem política de produção.
O leitor de exemplo demonstra a interface, não armazenamento durável somente-acréscimo.
Um adaptador de produção deve reter os bytes do certificado atomicamente com seu envelope
admitido, autenticar a proveniência dos custos e restringir o tamanho em fio antes da decodificação.

O portão é um verificador, não um journal de replay: repetir a mesma requisição pode retornar
a mesma referência de autorização. Um nonce, ator, alvo, `WER` ou política diferente
invalida o certificado antigo; efeitos externos exatamente-uma-vez ainda exigem as proteções
existentes de executor/journal. Nenhuma expiração é inferida a partir de um certificado.

A validade da prova estabelece apenas a propriedade aritmética declarada. Ela não prova
que os custos sejam verdadeiros, legais ou completos, que um modelo executou pesos específicos,
que a política esteja correta ou que outro caminho com efeito colateral não possa contornar o host.
Não há compromisso ocultante (hiding commitment), selo temporal confiável, `SpecCompiler` geral,
`VerificationAgent` autônomo, protocolo completo de responsabilização PCO ou alegação de AGI aqui.
