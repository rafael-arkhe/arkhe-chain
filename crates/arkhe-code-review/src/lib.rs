pub mod export;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeReviewRequest {
    pub repository: String,
    pub commit_sha: String,
}

pub fn review_code(req: &CodeReviewRequest) -> bool {
    !req.repository.is_empty() && !req.commit_sha.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_code_review() {
        let req = CodeReviewRequest {
            repository: "arkhe".into(),
            commit_sha: "abc123".into(),
        };
        assert!(review_code(&req));
    }
}
