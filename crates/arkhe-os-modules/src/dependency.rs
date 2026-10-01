use arkhe_os_core::error::ArkheError;
use std::collections::{HashMap, HashSet};

pub fn resolve_dfs_tricolor(
    nodes: &[String],
    deps: &HashMap<String, Vec<String>>,
) -> Result<Vec<String>, ArkheError> {
    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let mut order = Vec::new();

    fn dfs(
        node: &str,
        deps: &HashMap<String, Vec<String>>,
        visited: &mut HashSet<String>,
        visiting: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) -> Result<(), ArkheError> {
        if visiting.contains(node) {
            return Err(ArkheError::ModuleError(format!(
                "Cycle detected at {}",
                node
            )));
        }
        if !visited.contains(node) {
            visiting.insert(node.to_string());
            if let Some(children) = deps.get(node) {
                for child in children {
                    dfs(child, deps, visited, visiting, order)?;
                }
            }
            visiting.remove(node);
            visited.insert(node.to_string());
            order.push(node.to_string());
        }
        Ok(())
    }

    for node in nodes {
        dfs(node, deps, &mut visited, &mut visiting, &mut order)?;
    }

    Ok(order)
}
