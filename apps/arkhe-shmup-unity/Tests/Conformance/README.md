# Conformidade desktop NUnit

Esta suíte cruza P/Invoke C# para uma `cdylib` Rust nativa, usando buffers
de propriedade do chamador e o parser/codificador real de `arkhe-core`. Trata-se de um adaptador
de conformidade desktop, não de uma implementação do `ILocalMatchVerifier` do Unity, assinaturas,
verificação de tickets, verificação de replay ou da ABI WASM de navegador.

A partir da raiz do repositório no PowerShell:

```powershell
cargo build --locked --manifest-path apps/arkhe-shmup-unity/Tests/Conformance/native/Cargo.toml --target-dir target/unity-conformance
dotnet restore apps/arkhe-shmup-unity/Tests/Conformance/Conformance.csproj --locked-mode
$library = if ($IsWindows -or $env:OS -eq 'Windows_NT') { 'arkhe_unity_conformance.dll' } else { 'libarkhe_unity_conformance.so' }
$env:ARKHE_CONFORMANCE_LIBRARY = Join-Path $PWD "target/unity-conformance/debug/$library"
dotnet test apps/arkhe-shmup-unity/Tests/Conformance/Conformance.csproj --configuration Release --no-restore --logger "trx;LogFileName=desktop-conformance.trx" --results-directory TestResults/desktop-conformance
```

O workflow `.github/workflows/unity-conformance.yml` executa a mesma suíte no
Windows e no Linux em push, pull request ou disparo manual. Uma falha de teste falha
o job; resultados TRX são enviados mesmo em caso de falha. A proteção de branch do repositório
precisa exigir esses jobs se o bloqueio de merge for desejado; este arquivo não altera
configurações do repositório no GitHub.

Os 40 testes compreendem 37 casos de vetor, uma verificação exata de contagem/ID único/ACCEPT/REJECT
do corpus, `LargePayload_NoMarshalingCorruption` e uma verificação de buffer de saída curto.
Todo vetor aceito compara tanto o CBOR canônico quanto `record_hash`
contra a referência independente; `record_hash` aqui é o digest central do objeto.
Rejeição deve retornar o código explícito de rejeição, não um erro de ABI ou trap.
Todas as escritas de saída bem-sucedidas usam buffers fixados com canários de 16 bytes em cada
lado. O teste de array grande verifica 10.000 digests, respostas idênticas de duas
chamadas e concordância com a referência. Saída curta deve deixar a memória intocada.

O JSON de entrada é UTF-8 transferido como bytes, incluindo Unicode e inteiros de largura completa
sem conversão por valores de ponto flutuante C#. Isso não
exercita um codec de objetos tipados do Unity: o codec de produção permanece não implementado.

## Evidência local — 2026-10-28

Windows x64, alvo de teste .NET 8, Rust 1.96.0: 40 aprovados, 0 falhas, 0 ignorados.
A compilação concluiu com zero avisos/erros de C#. TRX:
`TestResults/desktop-conformance/desktop-conformance.trx`.

Nenhuma execução remota de CI foi disparada a partir deste workspace: ele não possui diretório `.git`
ou remoto identificado. A execução local no Windows não estabelece Linux,
Unity Mono/IL2CPP, Android, iOS, C#↔WASM, WebGL ou reprodutibilidade entre builds.
Esses permanecem gates separados de execução, não sucessos inferidos.
