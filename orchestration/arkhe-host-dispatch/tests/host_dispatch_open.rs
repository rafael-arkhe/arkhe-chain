use arkhe_core::work::WorkIntent;
use arkhe_verify_core::policy::{Context, Policy};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[test]
fn rejects_nonexistent_parent_directory_when_opening_sqlite_journal() {
    struct NoopExecutor;
    impl arkhe_kernel::broker::CapabilityExecutor for NoopExecutor {
        fn execute(&mut self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
            Err("noop".to_string())
        }
    }

    let invalid_path = Path::new("/nonexistent-arkhe-host-dispatch-dir/sub/journal.sqlite");
    let context = Context {
        policy: Policy {
            policy_id: "test-policy".to_string(),
            max_amount_cents: 0,
            allowed: BTreeSet::new(),
        },
        principal_keys: BTreeMap::new(),
        worker_keys: BTreeMap::new(),
        audience: "arkhe-local".to_string(),
        now: 1_760_300_000,
    };
    let res = arkhe_host_dispatch::open(
        arkhe_governance::DevPolicyResolver,
        context,
        invalid_path,
        NoopExecutor,
    );
    assert!(res.is_err());
}
