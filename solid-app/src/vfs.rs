//! Multi-VFS asset & verified-source loader:
//! - `/public` SPA assets embedded at build time via `build.rs` (gzipped + plain)
//! - `/sources` `solid-storage` S3 VFS mount for verified Forlica `.for` source bundles,
//!   FIP-4 ABI JSON, and `forlica-slots-v1` layout manifests.

use wasi::filesystem::preopens;
use wasi::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};

pub const INDEX_HTML: &[u8] = include_bytes!("../../web/dist/index.html");
include!(concat!(env!("OUT_DIR"), "/embedded_dist.rs"));

const MAX_VFS_READ_BYTES: usize = 4 * 1024 * 1024;

pub fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains("..")
        && !path.contains('\0')
        && !path.contains('\\')
        && !path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
}

pub fn is_allowed_static_extension(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".css")
        || path.ends_with(".svg")
        || path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".ico")
        || path.ends_with(".webp")
        || path.ends_with(".wasm")
        || path.ends_with(".json")
        || path.ends_with(".webmanifest")
        || path.ends_with(".woff2")
        || path.ends_with(".ttf")
}

pub fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".webp") {
        "image/webp"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path.ends_with(".json") || path.ends_with(".webmanifest") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

pub fn read_vfs_file(mount_name: &str, rel_path: &str) -> Option<Vec<u8>> {
    if !is_safe_rel_path(rel_path) {
        return None;
    }

    // 1. Standard `std::fs` read against `/sources/...` (Solid Hosted `solid-storage` VFS contract)
    let abs_path = format!("/{mount_name}/{rel_path}");
    if let Ok(bytes) = std::fs::read(&abs_path) {
        if bytes.len() <= MAX_VFS_READ_BYTES {
            return Some(bytes);
        }
    }

    // 2. Fallback: walk WASI preopens directly (handles both `/sources` and root `/` MountTable)
    let dirs = preopens::get_directories();
    for (dir, mount_path) in dirs {
        let norm = mount_path.trim_matches('/');
        let target_rel = if norm == mount_name {
            rel_path.to_string()
        } else if norm.is_empty() || norm == "." {
            format!("{mount_name}/{rel_path}")
        } else {
            continue;
        };

        let Ok(file) = dir.open_at(
            PathFlags::empty(),
            &target_rel,
            OpenFlags::empty(),
            DescriptorFlags::READ,
        ) else {
            continue;
        };
        let cap = file
            .stat()
            .ok()
            .map(|st| (st.size as usize).min(MAX_VFS_READ_BYTES))
            .unwrap_or(8192);
        let mut out = Vec::with_capacity(cap);
        let mut offset = 0u64;
        loop {
            match file.read(65_536, offset) {
                Ok((chunk, eof)) => {
                    if !chunk.is_empty() {
                        if out.len().saturating_add(chunk.len()) > MAX_VFS_READ_BYTES {
                            return None;
                        }
                        offset = offset.saturating_add(chunk.len() as u64);
                        out.extend_from_slice(&chunk);
                    }
                    if eof || chunk.is_empty() {
                        break;
                    }
                }
                Err(_) => return None,
            }
        }
        return Some(out);
    }
    None
}

pub fn write_vfs_file(mount_name: &str, rel_path: &str, data: &[u8]) -> Result<(), String> {
    if !is_safe_rel_path(rel_path) {
        return Err("unsafe VFS relative path".to_string());
    }
    // Fast single-shot WASI `Descriptor::write(data, 0)` directly on the preopened mount:
    // flushes the entire payload in ONE host S3 `PutObject` call instead of `std::fs::write`
    // chunking into multiple S3 PUT roundtrips.
    let dirs = preopens::get_directories();
    for (dir, mount_path) in dirs {
        let norm = mount_path.trim_matches('/');
        let target_rel = if norm == mount_name {
            rel_path.to_string()
        } else if norm.is_empty() || norm == "." {
            format!("{mount_name}/{rel_path}")
        } else {
            continue;
        };

        if let Some((parent, _)) = target_rel.rsplit_once('/') {
            let mut cur = String::new();
            for seg in parent.split('/').filter(|s| !s.is_empty()) {
                if !cur.is_empty() {
                    cur.push('/');
                }
                cur.push_str(seg);
                let _ = dir.create_directory_at(&cur);
            }
        }
        if let Ok(file) = dir.open_at(
            PathFlags::empty(),
            &target_rel,
            OpenFlags::CREATE | OpenFlags::TRUNCATE,
            DescriptorFlags::WRITE,
        ) {
            let mut offset = 0u64;
            let mut ok = true;
            while (offset as usize) < data.len() {
                match file.write(&data[offset as usize..], offset) {
                    Ok(0) => {
                        ok = false;
                        break;
                    }
                    Ok(n) => offset = offset.saturating_add(n),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return Ok(());
            }
        }
    }

    let abs = format!("/{mount_name}/{rel_path}");
    if let Some((parent, _)) = abs.rsplit_once('/') {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&abs, data).map_err(|e| format!("VFS write {abs} failed: {e}"))
}

pub fn has_mount(mount_name: &str) -> bool {
    if std::fs::metadata(format!("/{mount_name}")).is_ok() {
        return true;
    }
    preopens::get_directories().iter().any(|(dir, p)| {
        let norm = p.trim_matches('/');
        norm == mount_name
            || ((norm.is_empty() || norm == ".")
                && dir
                    .open_at(
                        PathFlags::empty(),
                        mount_name,
                        OpenFlags::DIRECTORY,
                        DescriptorFlags::READ,
                    )
                    .is_ok())
    })
}
