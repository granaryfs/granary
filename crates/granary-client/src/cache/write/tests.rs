// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::cache::index_load::empty_journal_bytes;
use crate::cache::tests::{ScratchDir, close_with_inserts, read_index_fixture};

#[test]
fn stage_index_journal_stages_nothing_when_sync_fails() {
    let dir = ScratchDir::new();
    close_with_inserts(&dir.0, [80]);
    let index = dir.0.join("index");
    let before = read_index_fixture(&dir.0, "journal");
    let empty = empty_journal_bytes();
    assert_ne!(before, empty);

    let staged = AtomicU64::new(0);
    let result = stage_index_journal(&dir.0, &index, &empty, &staged, |path| {
        assert_eq!(path, index);
        Err(io::Error::other("injected index directory sync failure"))
    });

    assert_eq!(read_index_fixture(&dir.0, "journal"), before);
    assert_eq!(staged.load(Ordering::Relaxed), 0);
    assert!(matches!(result, Err(CacheError::Io { context, source })
            if context == "fsync index/ after snapshot rename"
                && source.to_string() == "injected index directory sync failure"));
}
