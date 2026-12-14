# Ponte do Sigstore Policy Controller

`policy.yaml` vincula exatamente o emissor OIDC keyless da Fulcio e as identidades de sujeito para
`ghcr.io/rafael-arkhe/arkhe-provenance-mcp` sem curingas regex.

Para implantação por ambiente, renderize o template parametrizado `ClusterImagePolicy`
a partir de `ops/multicloud/charts/arkhe-service/templates/cluster-image-policy.yaml`.
A renderização falha em modo fechado (código de saída diferente de zero) se `admissionPolicy.authorities`
estiver vazio ou se `issuerRegExp`, `subjectRegExp` ou caracteres curinga forem fornecidos.

A admissão ao vivo (imagem assinada admitida, imagem não assinada rejeitada, imagem com
identidade incorreta rejeitada) é exercitada em `.github/workflows/multicloud-validate.yml`
contra um cluster `kind` efêmero executando o Sigstore Policy Controller.
