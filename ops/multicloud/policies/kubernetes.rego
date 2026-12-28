package kubernetes

import rego.v1

# Políticas declarativas OPA/Rego (Conftest) para manifestos Kubernetes e templates Helm renderizados.
# Cobrem execução não-root (runAsNonRoot), filesystem raiz somente leitura (readOnlyRootFilesystem),
# redução de privilégios, perfil seccomp (seccompProfile), pinagem imutável de imagens por digest @sha256:,
# limites em emptyDir e drenagem graciosa (terminationGracePeriodSeconds + lifecycle.preStop) em Deployment/Rollout.

workload_kinds := {
	"Deployment",
	"Rollout",
	"StatefulSet",
	"DaemonSet",
	"Job",
	"CronJob",
	"Pod",
	"RayCluster",
}

is_cnpg_cluster if {
	input.kind == "Cluster"
	startswith(object.get(input, "apiVersion", ""), "postgresql.cnpg.io/")
}

is_cnpg_pooler if {
	input.kind == "Pooler"
	startswith(object.get(input, "apiVersion", ""), "postgresql.cnpg.io/")
}

is_workload if {
	input.kind in workload_kinds
}

is_workload if {
	is_cnpg_pooler
}

pod_spec := input.spec.template.spec if {
	input.kind in {"Deployment", "Rollout", "StatefulSet", "DaemonSet", "Job"}
}

pod_spec := input.spec.template.spec if {
	is_cnpg_pooler
}

pod_spec := input.spec.jobTemplate.spec.template.spec if {
	input.kind == "CronJob"
}

pod_spec := input.spec if {
	input.kind == "Pod"
}

pod_specs contains pod_spec

pod_specs contains input.spec.headGroupSpec.template.spec if {
	input.kind == "RayCluster"
	input.spec.headGroupSpec.template.spec
}

pod_specs contains group.template.spec if {
	input.kind == "RayCluster"
	some group in object.get(input.spec, "workerGroupSpecs", [])
	group.template.spec
}

all_containers contains container if {
	some spec in pod_specs
	some container in object.get(spec, "containers", [])
}

all_containers contains container if {
	some spec in pod_specs
	some container in object.get(spec, "initContainers", [])
}

container_with_pod_spec contains {"container": container, "pod_spec": spec} if {
	some spec in pod_specs
	some container in object.get(spec, "containers", [])
}

container_with_pod_spec contains {"container": container, "pod_spec": spec} if {
	some spec in pod_specs
	some container in object.get(spec, "initContainers", [])
}

container_runs_as_non_root(container, spec) if {
	object.get(object.get(container, "securityContext", {}), "runAsNonRoot", false) == true
}

container_runs_as_non_root(container, spec) if {
	object.get(object.get(spec, "securityContext", {}), "runAsNonRoot", false) == true
	object.get(object.get(container, "securityContext", {}), "runAsNonRoot", true) != false
}

# --- 1. Execução obrigatória sem privilégios de root (runAsNonRoot) ---

deny contains msg if {
	is_workload
	some entry in container_with_pod_spec
	not container_runs_as_non_root(entry.container, entry.pod_spec)
	msg := sprintf("%s/%s container %q deve exigir securityContext.runAsNonRoot = true", [input.kind, input.metadata.name, entry.container.name])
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
	not is_cnpg_pooler
	some container in all_containers
	img := object.get(container, "image", "")
	not regex.match("@sha256:[a-f0-9]{64}$", img)
	msg := sprintf("%s/%s container %q deve usar imagem pinada por digest imutável @sha256:<64-hex> (obtido: %q)", [input.kind, input.metadata.name, container.name, img])
}

deny contains msg if {
	is_cnpg_pooler
	some container in all_containers
	img := object.get(container, "image", "")
	img != ""
	not regex.match("@sha256:[a-f0-9]{64}$", img)
	msg := sprintf("%s/%s container %q deve usar imagem pinada por digest imutável @sha256:<64-hex> (obtido: %q)", [input.kind, input.metadata.name, container.name, img])
}

# --- 5. Endurecimento de CRDs CloudNativePG (Cluster e Pooler) ---

allowed_cnpg_s3_encryptions := {"AES256", "aws:kms"}

cnpg_s3_wal_encrypted(barman) if {
	wal := object.get(barman, "wal", {})
	is_object(wal)
	object.get(wal, "encryption", "") in allowed_cnpg_s3_encryptions
}

cnpg_s3_data_encrypted(barman) if {
	data_cfg := object.get(barman, "data", {})
	is_object(data_cfg)
	object.get(data_cfg, "encryption", "") in allowed_cnpg_s3_encryptions
}

deny contains msg if {
	is_cnpg_cluster
	img := object.get(object.get(input, "spec", {}), "imageName", "")
	not regex.match("@sha256:[a-f0-9]{64}$", img)
	msg := sprintf("Cluster/%s spec.imageName deve usar imagem pinada por digest imutável @sha256:<64-hex> (obtido: %q)", [input.metadata.name, img])
}

deny contains msg if {
	is_cnpg_cluster
	barman := object.get(object.get(object.get(input, "spec", {}), "backup", {}), "barmanObjectStore", {})
	is_object(barman)
	dest := object.get(barman, "destinationPath", "")
	is_string(dest)
	startswith(dest, "s3://")
	not cnpg_s3_wal_encrypted(barman)
	msg := sprintf("Cluster/%s com destino S3 (%q) deve definir spec.backup.barmanObjectStore.wal.encryption em AES256 ou aws:kms", [input.metadata.name, dest])
}

deny contains msg if {
	is_cnpg_cluster
	barman := object.get(object.get(object.get(input, "spec", {}), "backup", {}), "barmanObjectStore", {})
	is_object(barman)
	dest := object.get(barman, "destinationPath", "")
	is_string(dest)
	startswith(dest, "s3://")
	not cnpg_s3_data_encrypted(barman)
	msg := sprintf("Cluster/%s com destino S3 (%q) deve definir spec.backup.barmanObjectStore.data.encryption em AES256 ou aws:kms", [input.metadata.name, dest])
}

deny contains msg if {
	is_cnpg_pooler
	containers := object.get(object.get(object.get(object.get(input, "spec", {}), "template", {}), "spec", {}), "containers", [])
	count(containers) == 0
	msg := sprintf("Pooler/%s deve declarar spec.template.spec.containers com securityContext endurecido", [input.metadata.name])
}

# --- 6. Limite explícito de tamanho em volumes emptyDir (emptyDir.sizeLimit) ---

valid_k8s_size_limit(limit) if {
	is_string(limit)
	regex.match("^[1-9][0-9]*(Ki|Mi|Gi|Ti|k|M|G|T)?$", limit)
}

empty_dir_has_valid_size_limit(empty_dir) if {
	is_object(empty_dir)
	limit := object.get(empty_dir, "sizeLimit", "")
	valid_k8s_size_limit(limit)
}

deny contains msg if {
	is_workload
	some spec in pod_specs
	some vol in object.get(spec, "volumes", [])
	"emptyDir" in object.keys(vol)
	not empty_dir_has_valid_size_limit(vol.emptyDir)
	msg := sprintf("%s/%s volume %q com emptyDir deve definir emptyDir.sizeLimit válido (ex.: 128Mi)", [input.kind, input.metadata.name, object.get(vol, "name", "<sem-nome>")])
}

# --- 7. Perfil Seccomp obrigatório (seccompProfile: RuntimeDefault ou Localhost) ---

allowed_seccomp_types := {"RuntimeDefault", "Localhost"}

container_has_valid_seccomp_profile(container, spec) if {
	container_type := object.get(object.get(object.get(container, "securityContext", {}), "seccompProfile", {}), "type", "")
	container_type in allowed_seccomp_types
}

container_has_valid_seccomp_profile(container, spec) if {
	pod_type := object.get(object.get(object.get(spec, "securityContext", {}), "seccompProfile", {}), "type", "")
	pod_type in allowed_seccomp_types
	container_type := object.get(object.get(object.get(container, "securityContext", {}), "seccompProfile", {}), "type", "")
	container_type == ""
}

deny contains msg if {
	is_workload
	some entry in container_with_pod_spec
	not container_has_valid_seccomp_profile(entry.container, entry.pod_spec)
	msg := sprintf("%s/%s container %q deve definir securityContext.seccompProfile.type como RuntimeDefault ou Localhost", [input.kind, input.metadata.name, entry.container.name])
}

# --- 8. Drenagem graciosa em Deployment e Rollout ---

is_graceful_drain_workload if {
	input.kind in {"Deployment", "Rollout"}
}

sidecar_container_names := {"arkhe-health-agent", "pgbouncer"}

drain_pod_spec := object.get(object.get(object.get(input, "spec", {}), "template", {}), "spec", {})

service_containers contains container if {
	is_graceful_drain_workload
	some container in object.get(drain_pod_spec, "containers", [])
	not container.name in sidecar_container_names
}

pod_has_valid_termination_grace_period(spec) if {
	grace := object.get(spec, "terminationGracePeriodSeconds", 0)
	is_number(grace)
	grace >= 15
}

container_has_valid_prestop(container) if {
	pre_stop := object.get(object.get(container, "lifecycle", {}), "preStop", {})
	is_object(pre_stop)
	sleep_cfg := object.get(pre_stop, "sleep", {})
	is_object(sleep_cfg)
	seconds := object.get(sleep_cfg, "seconds", 0)
	is_number(seconds)
	seconds >= 1
}

container_has_valid_prestop(container) if {
	pre_stop := object.get(object.get(container, "lifecycle", {}), "preStop", {})
	is_object(pre_stop)
	exec_cfg := object.get(pre_stop, "exec", {})
	is_object(exec_cfg)
	cmd := object.get(exec_cfg, "command", [])
	is_array(cmd)
	count(cmd) > 0
}

container_has_valid_prestop(container) if {
	pre_stop := object.get(object.get(container, "lifecycle", {}), "preStop", {})
	is_object(pre_stop)
	http_get := object.get(pre_stop, "httpGet", {})
	is_object(http_get)
	count(http_get) > 0
}

deny contains msg if {
	is_graceful_drain_workload
	not pod_has_valid_termination_grace_period(drain_pod_spec)
	msg := sprintf("%s/%s deve definir spec.template.spec.terminationGracePeriodSeconds >= 15 para drenagem graciosa", [input.kind, input.metadata.name])
}

deny contains msg if {
	is_graceful_drain_workload
	some container in service_containers
	not container_has_valid_prestop(container)
	msg := sprintf("%s/%s container %q deve definir lifecycle.preStop (ex.: sleep.seconds >= 1) para drenagem graciosa", [input.kind, input.metadata.name, container.name])
}

# --- 9. Janela de estabilização de scaleDown em HorizontalPodAutoscaler ---

is_hpa if {
	input.kind == "HorizontalPodAutoscaler"
}

hpa_has_valid_scaledown_stabilization(spec) if {
	is_object(spec)
	behavior := object.get(spec, "behavior", {})
	is_object(behavior)
	scale_down := object.get(behavior, "scaleDown", {})
	is_object(scale_down)
	window := object.get(scale_down, "stabilizationWindowSeconds", -1)
	is_number(window)
	window >= 60
	floor(window) == window
}

deny contains msg if {
	is_hpa
	not hpa_has_valid_scaledown_stabilization(object.get(input, "spec", {}))
	msg := sprintf("HorizontalPodAutoscaler/%s deve definir spec.behavior.scaleDown.stabilizationWindowSeconds >= 60 para evitar flapping de scale-down", [object.get(object.get(input, "metadata", {}), "name", "<sem-nome>")])
}
