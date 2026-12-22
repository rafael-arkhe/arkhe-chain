package kubernetes

import rego.v1

# Políticas declarativas OPA/Rego (Conftest) para manifestos Kubernetes e templates Helm renderizados.
# Cobrem execução não-root (runAsNonRoot), filesystem raiz somente leitura (readOnlyRootFilesystem),
# redução de privilégios e pinagem imutável de imagens por digest @sha256:.

workload_kinds := {
	"Deployment",
	"Rollout",
	"StatefulSet",
	"DaemonSet",
	"Job",
	"CronJob",
	"Pod",
}

is_workload if {
	input.kind in workload_kinds
}

pod_spec := input.spec.template.spec if {
	input.kind in {"Deployment", "Rollout", "StatefulSet", "DaemonSet", "Job"}
}

pod_spec := input.spec.jobTemplate.spec.template.spec if {
	input.kind == "CronJob"
}

pod_spec := input.spec if {
	input.kind == "Pod"
}

all_containers contains container if {
	some container in object.get(pod_spec, "containers", [])
}

all_containers contains container if {
	some container in object.get(pod_spec, "initContainers", [])
}

container_runs_as_non_root(container) if {
	object.get(object.get(container, "securityContext", {}), "runAsNonRoot", false) == true
}

container_runs_as_non_root(container) if {
	object.get(object.get(pod_spec, "securityContext", {}), "runAsNonRoot", false) == true
	object.get(object.get(container, "securityContext", {}), "runAsNonRoot", true) != false
}

# --- 1. Execução obrigatória sem privilégios de root (runAsNonRoot) ---

deny contains msg if {
	is_workload
	some container in all_containers
	not container_runs_as_non_root(container)
	msg := sprintf("%s/%s container %q deve exigir securityContext.runAsNonRoot = true", [input.kind, input.metadata.name, container.name])
}

# --- 2. Sistema de arquivos raiz somente leitura (readOnlyRootFilesystem) ---

deny contains msg if {
	is_workload
	some container in all_containers
	object.get(object.get(container, "securityContext", {}), "readOnlyRootFilesystem", false) != true
	msg := sprintf("%s/%s container %q deve definir securityContext.readOnlyRootFilesystem = true", [input.kind, input.metadata.name, container.name])
}

# --- 3. Bloqueio de escalação de privilégio e descarte total de capabilities ---

deny contains msg if {
	is_workload
	some container in all_containers
	object.get(object.get(container, "securityContext", {}), "allowPrivilegeEscalation", true) != false
	msg := sprintf("%s/%s container %q deve definir securityContext.allowPrivilegeEscalation = false", [input.kind, input.metadata.name, container.name])
}

container_drops_all_capabilities(container) if {
	drops := object.get(object.get(object.get(container, "securityContext", {}), "capabilities", {}), "drop", [])
	some cap in drops
	upper(cap) == "ALL"
}

deny contains msg if {
	is_workload
	some container in all_containers
	not container_drops_all_capabilities(container)
	msg := sprintf("%s/%s container %q deve descartar todas as capabilities (capabilities.drop: [ALL])", [input.kind, input.metadata.name, container.name])
}

# --- 4. Pinagem imutável de imagem por digest @sha256: ---

deny contains msg if {
	is_workload
	some container in all_containers
	img := object.get(container, "image", "")
	not regex.match("@sha256:[a-f0-9]{64}$", img)
	msg := sprintf("%s/%s container %q deve usar imagem pinada por digest imutável @sha256:<64-hex> (obtido: %q)", [input.kind, input.metadata.name, container.name, img])
}
