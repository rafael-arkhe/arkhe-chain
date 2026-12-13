# arkhe-auth-md

Candidato local de implementação, não um servidor OAuth implantado nem reivindicação de
interoperabilidade completa com `auth.md`. A descoberta estruturada do protocolo permanece autoritativa.

`token` implementa um perfil JWT Ed25519 fixado: verificações de emissor/chave/audiência/cliente,
e-mail verificado, autenticação recente, tempo de vida limitado, escopos exatos, detecção de
replay de registro de provedor, revogação de token e revogação de registro.
JWTs de provedor podem omitir os campos locais do serviço Arkhe `scope` e `registration_id`.
Apenas o caminho de identidade por e-mail é suportado; provedores somente por telefone exigem um adaptador.
Reivindicações desconhecidas no payload JWT são permitidas; cabeçalhos de algoritmo/tipo/chave são estritos.

`service::Service` implementa registro de provedor → asserção de identidade assinada pelo
serviço → token de acesso com escopo. Asserções do serviço podem ser retrocedidas/trocadas novamente até expirarem.
Revogação de bearer mantém a asserção válida; revogação de sujeito do provedor invalida
todas as asserções e tokens derivados. Principais de provedor usam emissor + sujeito, nunca
vinculação silenciosa de e-mail. Escopos aprovados pelo host não podem ser fornecidos por entrada do agente.

`claims::PendingClaim` implementa confirmação autenticada, um código aleatório de seis dígitos,
expiração de dez minutos, bloqueio após cinco tentativas e consumo único. O host deve
vinculá-la a um token de reivindicação imprevisível e a uma sessão autenticada real. Nunca use
um sujeito ou e-mail fornecido por agente como dado de sessão autenticada.

`registration_record` produz um candidato WER não assinado a partir de um token de acesso
verificado. Seu digest vincula o bearer sem armazenar o bearer. Apenas um assinante confiável
separadamente e admissão pelo kernel podem transformar esse candidato em evidência admitida.

A feature `host` habilita suporte de reivindicação/serviço com aleatoriedade do SO. Desabilite features padrão
para verificação offline em WebAssembly. `verify_auth_assertion` em `arkhe-verify-wasm`
verifica apenas assinaturas/reivindicações; não consegue estabelecer revogação ao vivo nem estado de replay.

```powershell
cargo test -p arkhe-auth-md --locked
cargo check -p arkhe-verify-wasm --target wasm32-unknown-unknown --locked
```

Antes de expor um serviço, forneça armazenamento atômico durável de replay/reivindicação/revogação,
endpoints OAuth HTTP e envelopes de erro, autenticação de sessão, proteção CSRF,
limites de taxa, custódia/rotação de chaves e entrega autenticada de SET. O estado atual é
local ao processo e não deve ser usado entre reinícios ou réplicas como autoridade de
autorização em produção. Nenhum JWKS de provedor é buscado e nenhum DID concede confiança implícita.

Fontes consultadas em 2026-10-17: [visão geral](https://workos.com/auth-md/docs),
[contrato de aplicativo](https://workos.com/auth-md/docs/apps),
[descoberta](https://workos.com/auth-md/docs/auth-md).
