# Sigstore Policy Controller bridge

`policy.yaml` binds exact Fulcio keyless OIDC issuer and subject identities for
`ghcr.io/rafael-arkhe/arkhe-provenance-mcp` without regex wildcards.

For per-environment deployment, render the parameterized `ClusterImagePolicy`
template from `ops/multicloud/charts/arkhe-service/templates/cluster-image-policy.yaml`.
Rendering fails closed (non-zero exit code) if `admissionPolicy.authorities` is
empty or if `issuerRegExp`, `subjectRegExp`, or wildcard characters are supplied.

Live admission (signed image admitted, unsigned image rejected, wrong-identity
image rejected) is exercised in `.github/workflows/multicloud-validate.yml`
against an ephemeral `kind` cluster running Sigstore Policy Controller.
