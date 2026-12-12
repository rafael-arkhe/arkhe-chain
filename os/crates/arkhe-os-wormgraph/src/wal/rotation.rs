use std::path::PathBuf;

#[derive(Debug)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub sync_on_append: bool,
    pub max_entries_per_segment: usize,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("wal_data"),
            sync_on_append: true,
            max_entries_per_segment: 1000,
        }
    }
}
