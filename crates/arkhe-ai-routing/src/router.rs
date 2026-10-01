pub struct DeterministicRouter;

impl DeterministicRouter {
    pub fn route(prompt: &str) -> &'static str {
        if prompt.contains("code") {
            "code-review-agent"
        } else {
            "general-agent"
        }
    }
}
