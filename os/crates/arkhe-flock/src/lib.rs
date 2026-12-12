pub mod flock;

#[cfg(test)]
mod tests {
    use super::flock::*;

    #[test]
    fn test_flock() {
        let mut mgr = FlockManager::new();
        mgr.add_node("arkhe:node1");
        assert_eq!(mgr.nodes.len(), 1);
        assert_eq!(mgr.nodes[0], "arkhe:node1");
    }
}
