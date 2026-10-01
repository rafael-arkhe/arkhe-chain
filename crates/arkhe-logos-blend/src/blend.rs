pub struct BlendRoute {
    pub hops: Vec<String>,
}

impl BlendRoute {
    pub fn new(hops: Vec<String>) -> Self {
        Self { hops }
    }

    pub fn is_valid(&self) -> bool {
        !self.hops.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blend_route() {
        let route = BlendRoute::new(vec!["node1".into(), "node2".into()]);
        assert!(route.is_valid());
    }
}
