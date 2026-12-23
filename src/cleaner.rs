use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanCategory {
    CacheDir,      // 明确软件/显卡/浏览器/临时缓存目录（默认勾选）
    TempFile,      // 临时文件 / 崩溃转储 / 过期日志（默认勾选）
    BuildArtifact, // 开发项目构建与依赖产物如 node_modules / target（默认不勾选，防误伤）
}

impl CleanCategory {
    pub fn display_label(self, is_en: bool) -> &'static str {
        match (self, is_en) {
            (CleanCategory::CacheDir, true) => "Cache",
            (CleanCategory::CacheDir, false) => "缓存目录",
            (CleanCategory::TempFile, true) => "Temp / Log",
            (CleanCategory::TempFile, false) => "临时/残余文件",
            (CleanCategory::BuildArtifact, true) => "Build Output",
            (CleanCategory::BuildArtifact, false) => "开发构建产物",
        }
    }

    pub fn default_selected(self) -> bool {
        matches!(self, CleanCategory::CacheDir | CleanCategory::TempFile)
    }
}

#[derive(Debug, Clone)]
pub struct CleanCandidate {
    pub path: String,
    pub rel_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub item_count: u64,
    pub category: CleanCategory,
    pub reason: &'static str,
    pub reason_en: &'static str,
    pub selected: bool,
}

impl CleanCandidate {
    pub fn display_reason(&self, is_en: bool) -> &'static str {
        if is_en { self.reason_en } else { self.reason }
    }
}

#[derive(Debug, Clone)]
pub struct CleanScanResult {
    pub target_root: String,
    pub items: Vec<CleanCandidate>,
    pub scanned_entries: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
pub struct CleanExecResult {
    pub target_root: String,
    pub deleted_count: u64,
    pub freed_bytes: u64,
    pub skipped_locked: u64,
    pub to_recycle_bin: bool,
    pub errors: Vec<String>,
}

pub struct CleanScanHandle {
    pub target_root: String,
    pub scanned_entries: Arc<AtomicU64>,
    pub found_items: Arc<AtomicU64>,
    pub found_bytes: Arc<AtomicU64>,
    pub cancel: Arc<AtomicBool>,
    pub rx: Receiver<CleanScanResult>,
}

pub struct CleanExecHandle {
    pub total_items: u64,
    pub done_items: Arc<AtomicU64>,
    pub freed_bytes: Arc<AtomicU64>,
    pub rx: Receiver<CleanExecResult>,
}

/// 在指定文件夹内低优先级扫描可安全清理的缓存/临时文件（纯只读、绝不修改磁盘）
pub fn start_clean_scan(target: &str) -> CleanScanHandle {
    let target_root = target.trim().to_string();
    let scanned_entries = Arc::new(AtomicU64::new(0));
    let found_items = Arc::new(AtomicU64::new(0));
    let found_bytes = Arc::new(AtomicU64::new(0));
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();

    let s_root = target_root.clone();
    let s_entries = Arc::clone(&scanned_entries);
    let s_items = Arc::clone(&found_items);
    let s_bytes = Arc::clone(&found_bytes);
    let s_cancel = Arc::clone(&cancel);

    std::thread::Builder::new()
        .name("tracer-clean-scanner".to_string())
        .spawn(move || {
            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN as i32);
            }

            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let root_pb = PathBuf::from(&s_root);
            let mut results = Vec::new();

            if root_pb.is_dir() && !is_forbidden_system_path(&s_root) {
                walk_for_cleanable(
                    &root_pb,
                    &root_pb,
                    0,
                    now_ts,
                    &s_entries,
                    &s_items,
                    &s_bytes,
                    &s_cancel,
                    &mut results,
                );
            }

            results.sort_by(|a, b| {
                b.selected
                    .cmp(&a.selected)
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            });

            let res = CleanScanResult {
                target_root: s_root,
                items: results,
                scanned_entries: s_entries.load(Ordering::Relaxed),
                cancelled: s_cancel.load(Ordering::Relaxed),
            };
            let _ = tx.send(res);

            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END as i32);
            }
        })
        .ok();

    CleanScanHandle {
        target_root,
        scanned_entries,
        found_items,
        found_bytes,
        cancel,
        rx,
    }
}

/// 在后台线程执行用户确认勾选的清理项（默认移入 Windows 回收站，安全可还原）
pub fn start_clean_execute(
    target_root: String,
    items: Vec<CleanCandidate>,
    permanent_delete: bool,
) -> CleanExecHandle {
    let total_items = items.len() as u64;
    let done_items = Arc::new(AtomicU64::new(0));
    let freed_bytes = Arc::new(AtomicU64::new(0));
    let (tx, rx) = mpsc::channel();

    let d_done = Arc::clone(&done_items);
    let d_freed = Arc::clone(&freed_bytes);

    std::thread::Builder::new()
        .name("tracer-clean-executor".to_string())
        .spawn(move || {
            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN as i32);
            }

            let mut deleted_count: u64 = 0;
            let mut total_freed: u64 = 0;
            let mut skipped_locked: u64 = 0;
            let mut errors: Vec<String> = Vec::new();

            for item in items {
                // 双重安全防线：再次校验绝不删除系统核心路径和根目录本身
                if is_forbidden_system_path(&item.path)
                    || item.path.eq_ignore_ascii_case(&target_root)
                {
                    skipped_locked += 1;
                    d_done.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let pb = PathBuf::from(&item.path);
                if !pb.exists() {
                    d_done.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let outcome = if permanent_delete {
                    if item.is_dir {
                        std::fs::remove_dir_all(&pb).map_err(|e| e.to_string())
                    } else {
                        std::fs::remove_file(&pb).map_err(|e| e.to_string())
                    }
                } else {
                    trash::delete(&pb).map_err(|e| e.to_string())
                };

                match outcome {
                    Ok(_) => {
                        deleted_count += 1;
                        total_freed = total_freed.saturating_add(item.size_bytes);
                        d_freed.store(total_freed, Ordering::Relaxed);
                    }
                    Err(err) => {
                        // 对于目录部分文件被占用的情况，在回收站或直接删除失败时温和跳过
                        skipped_locked += 1;
                        if errors.len() < 8 {
                            errors.push(format!("{}: {}", item.name, err));
                        }
                    }
                }

                d_done.fetch_add(1, Ordering::Relaxed);
            }

            let _ = tx.send(CleanExecResult {
                target_root,
                deleted_count,
                freed_bytes: total_freed,
                skipped_locked,
                to_recycle_bin: !permanent_delete,
                errors,
            });

            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END as i32);
            }
        })
        .ok();

    CleanExecHandle {
        total_items,
        done_items,
        freed_bytes,
        rx,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_for_cleanable(
    root: &Path,
    dir: &Path,
    depth: usize,
    now_ts: i64,
    scanned_entries: &AtomicU64,
    found_items: &AtomicU64,
    found_bytes: &AtomicU64,
    cancel: &AtomicBool,
    out: &mut Vec<CleanCandidate>,
) {
    if cancel.load(Ordering::Relaxed) || depth > 20 {
        return;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    let dir_lower = dir.to_string_lossy().to_lowercase();
    let in_log_or_temp_parent = dir_lower.ends_with("\\logs")
        || dir_lower.ends_with("\\log")
        || dir_lower.ends_with("\\temp")
        || dir_lower.ends_with("\\tmp")
        || dir_lower.contains("\\crash");

    let mut visited_in_dir = 0u32;

    for entry_res in entries {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };

        let n = scanned_entries.fetch_add(1, Ordering::Relaxed) + 1;
        visited_in_dir += 1;
        if visited_in_dir % 64 == 0 || n % 250 == 0 {
            std::thread::sleep(Duration::from_micros(150));
        }

        // 绝不跟随符号链接/目录联接点
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }

        let path = entry.path();
        let path_str = path.to_string_lossy().to_string();
        let name = entry.file_name().to_string_lossy().to_string();
        let name_lower = name.to_lowercase();

        if meta.is_dir() {
            if is_forbidden_system_path(&path_str) || name_lower == ".git" {
                continue;
            }

            if let Some((cat, reason, reason_en)) = classify_cleanable_dir(&path, &name_lower, dir) {
                let (size_bytes, count) = measure_dir_quiet(&path, cancel);
                if size_bytes > 0 {
                    let selected = cat.default_selected();
                    found_items.fetch_add(1, Ordering::Relaxed);
                    if selected {
                        found_bytes.fetch_add(size_bytes, Ordering::Relaxed);
                    }
                    out.push(CleanCandidate {
                        rel_path: make_rel_path(root, &path),
                        path: path_str,
                        name,
                        is_dir: true,
                        size_bytes,
                        item_count: count,
                        category: cat,
                        reason,
                        reason_en,
                        selected,
                    });
                }
                // 已整目录命中，不再重复递归其子项
                continue;
            }

            walk_for_cleanable(
                root,
                &path,
                depth + 1,
                now_ts,
                scanned_entries,
                found_items,
                found_bytes,
                cancel,
                out,
            );
        } else {
            let fsize = meta.len();
            if fsize == 0 {
                continue;
            }
            let mod_ts = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let age_secs = (now_ts - mod_ts).max(0);

            if let Some((reason, reason_en)) =
                classify_cleanable_file(&name_lower, age_secs, in_log_or_temp_parent)
            {
                found_items.fetch_add(1, Ordering::Relaxed);
                found_bytes.fetch_add(fsize, Ordering::Relaxed);
                out.push(CleanCandidate {
                    rel_path: make_rel_path(root, &path),
                    path: path_str,
                    name,
                    is_dir: false,
                    size_bytes: fsize,
                    item_count: 1,
                    category: CleanCategory::TempFile,
                    reason,
                    reason_en,
                    selected: true,
                });
            }
        }
    }
}

fn classify_cleanable_dir(
    path: &Path,
    name_lower: &str,
    parent: &Path,
) -> Option<(CleanCategory, &'static str, &'static str)> {
    let full_lower = path.to_string_lossy().to_lowercase();

    if full_lower.ends_with("\\windows\\softwaredistribution\\download") {
        return Some((
            CleanCategory::CacheDir,
            "Windows 更新下载缓存",
            "Windows Update download cache",
        ));
    }
    if full_lower.ends_with("\\.next\\cache") || full_lower.ends_with("\\.gradle\\caches") {
        return Some((CleanCategory::CacheDir, "构建工具缓存", "Build tool cache"));
    }
    if full_lower.ends_with("\\pip\\cache") || full_lower.ends_with("\\yarn\\cache") {
        return Some((
            CleanCategory::CacheDir,
            "包管理器下载缓存",
            "Package manager cache",
        ));
    }

    let cache_reason = match name_lower {
        "cache" | "caches" | "cache_data" => Some(("应用缓存目录", "Application cache")),
        "code cache" => Some(("浏览器/Electron 脚本缓存", "Browser / Electron code cache")),
        "gpucache" | "grshadercache" | "shadercache" | "dawncache" | "dawngraphitecache"
        | "dawnwebgpucache" | "dxcache" | "glcache" | "nv_cache" | "d3dscache" => {
            Some(("显卡/着色器渲染缓存", "GPU / shader cache"))
        }
        "media cache" | "media cache files" | "peak files" => {
            Some(("音视频渲染媒体缓存", "Media render cache"))
        }
        "crashdumps" | "crash reports" | "crashpad" | "minidump" => {
            Some(("程序崩溃转储日志", "Crash dump logs"))
        }
        "temp" | "tmp" => Some(("临时文件目录", "Temporary folder")),
        "inetcache" | "thumbcache" => Some(("系统缩略图/网页缓存", "System web / thumbnail cache")),
        "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" | ".parcel-cache"
        | ".turbo" | ".vite" | "npm-cache" | ".pnpm-store" => {
            Some(("开发工具临时缓存", "Dev tool cache"))
        }
        _ => None,
    };
    if let Some((zh, en)) = cache_reason {
        return Some((CleanCategory::CacheDir, zh, en));
    }

    if name_lower == "node_modules" && parent.join("package.json").is_file() {
        return Some((
            CleanCategory::BuildArtifact,
            "Node 依赖目录（存在 package.json，可 npm install 还原）",
            "Node dependencies (package.json found, reinstallable)",
        ));
    }
    if name_lower == "target" && parent.join("Cargo.toml").is_file() {
        return Some((
            CleanCategory::BuildArtifact,
            "Rust 编译产物目录（存在 Cargo.toml，可重新编译）",
            "Rust build output (Cargo.toml found, rebuildable)",
        ));
    }

    None
}

fn classify_cleanable_file(
    name_lower: &str,
    age_secs: i64,
    in_log_or_temp_parent: bool,
) -> Option<(&'static str, &'static str)> {
    if name_lower == "thumbs.db" || name_lower == ".ds_store" {
        return Some(("系统缩略图缓存文件", "System thumbnail cache file"));
    }
    if name_lower.starts_with("~$") && age_secs > 86_400 {
        return Some(("残留 Office 临时锁文件（超 24 小时）", "Orphaned Office lock file (>24h)"));
    }
    if name_lower.ends_with(".tmp") || name_lower.ends_with(".temp") {
        if age_secs > 600 {
            return Some(("临时文件 (.tmp)", "Temporary file (.tmp)"));
        }
        return None;
    }
    if name_lower.ends_with(".dmp")
        || name_lower.ends_with(".hdmp")
        || name_lower.ends_with(".mdmp")
    {
        return Some(("崩溃内存转储文件 (.dmp)", "Crash memory dump (.dmp)"));
    }
    if name_lower.ends_with(".bak") || name_lower.ends_with(".old") || name_lower.ends_with(".chk") {
        if age_secs > 86_400 {
            return Some(("历史备份/残余文件", "Old backup / leftover file"));
        }
        return None;
    }
    if name_lower.ends_with(".log") && (in_log_or_temp_parent || age_secs > 3 * 86_400) {
        return Some(("运行日志文件 (.log)", "Log file (.log)"));
    }
    if (name_lower.ends_with(".crdownload") || name_lower.ends_with(".part"))
        && age_secs > 7 * 86_400
    {
        return Some(("超过 7 天未完成的下载残留", "Stale partial download (>7d)"));
    }
    None
}

fn measure_dir_quiet(dir: &Path, cancel: &AtomicBool) -> (u64, u64) {
    let mut stack = vec![dir.to_path_buf()];
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut ops: u32 = 0;

    while let Some(cur) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else { continue };
            let Ok(meta) = entry.metadata() else { continue };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total_bytes = total_bytes.saturating_add(meta.len());
                total_files += 1;
            }
            ops += 1;
            if ops % 200 == 0 {
                std::thread::sleep(Duration::from_micros(120));
            }
        }
    }
    (total_bytes, total_files)
}

fn is_forbidden_system_path(path: &str) -> bool {
    let lower = path.to_lowercase().replace('/', "\\");
    let protected = [
        "\\windows\\system32",
        "\\windows\\syswow64",
        "\\windows\\winsxs",
        "\\windows\\boot",
        "\\windows\\servicing",
        "\\program files\\windowsapps",
        "\\system volume information",
        "\\$recycle.bin",
        "\\recovery",
    ];
    for p in protected {
        if lower.ends_with(p) || lower.contains(&format!("{}\\", p)) {
            return true;
        }
    }
    false
}

fn make_rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string_lossy().to_string())
}
