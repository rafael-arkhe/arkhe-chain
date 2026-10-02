use crate::wal_entry::WalEntry;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{BufReader, Seek, SeekFrom};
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

pub struct WriteAheadLog {
    config: WalConfig,
    active_index: usize,
    active_file: Option<File>,
    entry_count: usize,
}

impl WriteAheadLog {
    pub fn open(config: WalConfig) -> std::io::Result<Self> {
        std::fs::create_dir_all(&config.dir)?;
        let mut wal = Self {
            config,
            active_index: 0,
            active_file: None,
            entry_count: 0,
        };
        wal.rotate_if_needed(0)?;
        wal.recover()?;
        Ok(wal)
    }

    fn segment_path(&self, index: usize) -> PathBuf {
        self.config.dir.join(format!("wal.{}", index % 2))
    }

    fn rotate_if_needed(&mut self, target_index: usize) -> std::io::Result<()> {
        let path = self.segment_path(target_index);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        self.active_file = Some(file);
        self.active_index = target_index;
        Ok(())
    }

    pub fn append(&mut self, payload: &[u8]) -> std::io::Result<()> {
        if self.entry_count >= self.config.max_entries_per_segment {
            self.entry_count = 0;
            self.rotate_if_needed(self.active_index + 1)?;
        }

        let entry = WalEntry::new(payload.to_vec());
        if let Some(file) = &mut self.active_file {
            file.seek(SeekFrom::End(0))?;
            entry.serialize(file)?;
            if self.config.sync_on_append {
                file.sync_all()?;
            }
            self.entry_count += 1;
        }
        Ok(())
    }

    pub fn recover(&mut self) -> std::io::Result<Vec<Vec<u8>>> {
        let mut valid_payloads = Vec::new();
        for idx in 0..2 {
            let path = self.segment_path(idx);
            if !path.exists() {
                continue;
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .truncate(false)
                .open(&path)?;
            let mut reader = BufReader::new(file);
            let mut valid_offset = 0u64;

            while let Ok(Some(entry)) = WalEntry::deserialize(&mut reader) {
                valid_payloads.push(entry.payload);
                valid_offset = reader.stream_position()?;
            }

            let target_file = reader.into_inner();
            target_file.set_len(valid_offset)?;
            target_file.sync_all()?;
        }
        Ok(valid_payloads)
    }
}
