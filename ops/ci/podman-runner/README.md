# Runner Linux Dedicado para Contenção Podman + `crun` (22 Vetores)

Este diretório documenta o provisionamento isolado do runner self-hosted Linux responsável por executar o workflow [`.github/workflows/podman-containment-verify.yml`](../../../.github/workflows/podman-containment-verify.yml) com os 22 vetores obrigatórios de `config/runtime-containment-vectors.json` e emitir pacotes assinados via Cosign OIDC (`runtime_verified: true`).

## Requisitos de Isolamento e Segurança

1. **Isolamento estrito de pull requests:** o runner utiliza os rótulos `[self-hosted, linux, x64, podman-crun]` e o workflow nunca aceita eventos `pull_request` ou `pull_request_target`, bloqueando execução de código de forks externos.
2. **Podman rootless + `crun` + cgroup v2:** o host deve executar Linux x86_64 com cgroup v2 unificado, delegação de controladores (`cpu`, `memory`, `pids`) para o usuário dedicado sem privilégios de `root` e runtime OCI `crun`.
3. **Sem credenciais de aplicação ou chaves privadas:** o runner não recebe `SF_JWT_KEY`, chaves de assinatura Windows nem sementes `arkhe-secret/v1`. A assinatura dos pacotes de evidência usa exclusivamente Cosign OIDC efêmero (`id-token: write`).
4. **Perfil seccomp fixado por digest:** o workflow valida o SHA-256 de `config/seccomp/arkhe-unified-x86_64-v1/profile.json` (`fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f`) antes de iniciar os vetores.

## Provisionamento

```bash
chmod +x ops/ci/podman-runner/provision-runner.sh
./ops/ci/podman-runner/provision-runner.sh --check-only
```

Para instalar e registrar o runner oficial do GitHub Actions com verificação de SHA-256:

```bash
RUNNER_REG_TOKEN="<token-efemero-de-registro>" \
./ops/ci/podman-runner/provision-runner.sh \
  --repo "https://github.com/rafael-arkhe/arkhe-chain" \
  --runner-name "arkhe-podman-crun-01"
```
