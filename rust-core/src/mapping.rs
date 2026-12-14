//! Opaque, non-reused IDs instead of exposing Box pointers to the JVM.
//! Removing a handle drops its mapping; outstanding native Arc leases delay munmap.
use memmap2::{Advice, Mmap, MmapOptions};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

static MAPS: OnceLock<Mutex<HashMap<i64, Arc<Mmap>>>> = OnceLock::new();
static NEXT_ID: Mutex<i64> = Mutex::new(1);

fn registry() -> &'static Mutex<HashMap<i64, Arc<Mmap>>> {
    MAPS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn open(path: &Path, offset: u64, length: usize) -> io::Result<i64> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let end = offset.checked_add(length as u64);
    if !metadata.is_file() || length == 0 || length > i32::MAX as usize
        || end.is_none_or(|end| end > metadata.len()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid mmap file slice"));
    }
    // Source binaries/APKs are treated as immutable. Patches remain a JVM overlay.
    // memmap2 handles unaligned offsets using the actual OS page size, including 16 KB.
    let mapped = unsafe { MmapOptions::new().offset(offset).len(length).map_copy_read_only(&file)? };
    // Interactive readers jump between functions; advice failure is only a hint failure.
    let _ = mapped.advise(Advice::Random);
    let handle = {
        let mut next = NEXT_ID.lock().unwrap_or_else(|p| p.into_inner());
        let handle = *next;
        *next = next.checked_add(1).ok_or_else(|| io::Error::other("Mapping handle space exhausted"))?;
        handle
    };
    registry().lock().unwrap_or_else(|p| p.into_inner()).insert(handle, Arc::new(mapped));
    // The descriptor closes here; the mapping remains valid until its last owner drops.
    Ok(handle)
}

pub fn acquire(handle: i64) -> Option<Arc<Mmap>> {
    registry().lock().unwrap_or_else(|p| p.into_inner()).get(&handle).cloned()
}

pub fn close(handle: i64) -> bool {
    let removed = registry().lock().unwrap_or_else(|p| p.into_inner()).remove(&handle);
    // Drop outside the registry mutex so unmapping does not block other handle lookups.
    removed.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn unaligned_slice_and_arc_lease_survive_close_then_unmap() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let bytes: Vec<u8> = (0..20000).map(|v| (v % 251) as u8).collect();
        file.write_all(&bytes).unwrap();
        let handle = open(file.path(), 17, 17001).unwrap();
        let lease = acquire(handle).unwrap();
        assert_eq!(&lease[..], &bytes[17..17018]);
        assert!(close(handle));
        assert!(!close(handle));
        assert!(acquire(handle).is_none());
        assert_eq!(lease[17000], bytes[17017]);
        let path = file.path().to_str().unwrap();
        assert!(std::fs::read_to_string("/proc/self/maps").unwrap().contains(path));
        drop(lease);
        assert!(!std::fs::read_to_string("/proc/self/maps").unwrap().contains(path));
    }

    #[test]
    fn invalid_slices_and_stale_handles_are_rejected() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&[7; 32]).unwrap();
        for (offset, length) in [(0, 0), (32, 1), (20, 13), (u64::MAX, 2)] {
            assert!(open(file.path(), offset, length).is_err());
        }
        let a = open(file.path(), 0, 32).unwrap();
        assert!(close(a));
        let b = open(file.path(), 0, 32).unwrap();
        assert_ne!(a, b);
        assert!(!close(a));
        assert_eq!(acquire(b).unwrap()[31], 7);
        assert!(close(b));
    }

    #[test]
    fn native_read_lease_can_finish_on_another_thread_after_close() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&[42; 8192]).unwrap();
        let handle = open(file.path(), 0, 8192).unwrap();
        let lease = acquire(handle).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            rx.recv().unwrap();
            assert!(lease.iter().all(|&v| v == 42));
        });
        assert!(close(handle));
        tx.send(()).unwrap();
        reader.join().unwrap();
        assert!(acquire(handle).is_none());
    }
}
