use crate::rules::{FolderInsight, analyze_folder_path};
use chrono::{DateTime, Local, TimeZone};
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const SECS_24H: i64 = 86_400;
const SECS_7D: i64 = 7 * 86_400;
const SECS_30D: i64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Eco,  // 护盘柔和模式：2 线程 + Windows 后台 I/O 优先级 + 间隙让步
    Fast, // 快速模式：4 线程 + Windows 后台 I/O 优先级
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub running: bool,
    pub target_path: String,
    pub mode: ScanMode,
    pub io_priority_label: String,
    pub scanned_dirs: u64,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub skipped_dirs: u64,
    pub elapsed_ms: u64,
    pub current_dir: String,
    pub finished: bool,
    pub cancelled: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
struct FolderNode {
    id: usize,
    parent_id: Option<usize>,
    depth: u16,
    path: String,
    name: String,
    children: Vec<usize>,

    // 本目录直接文件统计
    direct_size_bytes: u64,
    direct_file_count: u64,
    direct_added_24h_bytes: u64,
    direct_added_7d_bytes: u64,
    direct_added_30d_bytes: u64,

    // 递归聚合统计（含全部子目录）
    total_size_bytes: u64,
    total_file_count: u64,
    total_dir_count: u64,
    added_24h_bytes: u64,
    added_7d_bytes: u64,
    added_30d_bytes: u64,

    // 时间维度（Unix 秒）
    created_ts: i64,         // 文件夹自身创建时间
    latest_added_ts: i64,    // 目录树内最新文件的创建时间（什么时间新添加的）
    latest_modified_ts: i64, // 目录树内最新文件的修改时间
}

#[derive(Debug, Clone)]
pub struct FolderRowDto {
    pub path: String,
    pub name: String,
    pub depth: u16,
    pub total_size_bytes: u64,
    pub direct_size_bytes: u64,
    pub share_percent: f64,
    pub file_count: u64,
    pub dir_count: u64,
    pub created_ts: i64,
    pub created_at: String,
    pub latest_added_ts: i64,
    pub latest_added_at: String,
    pub latest_modified_at: String,
    pub added_24h_bytes: u64,
    pub added_7d_bytes: u64,
    pub added_30d_bytes: u64,
    pub direct_added_24h_bytes: u64,
    pub direct_added_7d_bytes: u64,
    pub insight: Option<FolderInsight>,
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub root_path: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub mode: ScanMode,
    pub total_size_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub added_24h_bytes: u64,
    pub added_7d_bytes: u64,
    pub added_30d_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct FolderChildrenResponse {
    pub root_path: String,
    pub current_path: String,
    pub parent_path: Option<String>,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub current_info: FolderRowDto,
    pub children: Vec<FolderRowDto>,
}

#[derive(Debug, Clone)]
pub struct BreadcrumbItem {
    pub name: String,
    pub path: String,
}

struct ScanTree {
    summary: ScanSummary,
    nodes: Vec<FolderNode>,
    path_to_id: HashMap<String, usize>,
}

struct ActiveJob {
    cancel: Arc<AtomicBool>,
    target_path: String,
    mode: ScanMode,
    started_at: Instant,
    scanned_dirs: Arc<AtomicU64>,
    scanned_files: Arc<AtomicU64>,
    scanned_bytes: Arc<AtomicU64>,
    skipped_dirs: Arc<AtomicU64>,
    current_dir: Arc<RwLock<String>>,
    running: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    error: Arc<RwLock<Option<String>>>,
}

pub struct ScannerManager {
    active: RwLock<Option<Arc<ActiveJob>>>,
    trees: Arc<RwLock<HashMap<String, Arc<ScanTree>>>>,
}

impl ScannerManager {
    pub fn new() -> Self {
        Self {
            active: RwLock::new(None),
            trees: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn start_scan(&self, target: &str, mode: ScanMode) -> Result<ScanProgress, String> {
        let normalized = normalize_scan_path(target);
        let root_pb = PathBuf::from(&normalized);
        if !root_pb.exists() || !root_pb.is_dir() {
            return Err(format!("路径不存在或不是文件夹: {}", normalized));
        }

        // 若已有正在运行的扫描，先发取消信号
        if let Some(prev) = self.active.read().as_ref() {
            if prev.running.load(Ordering::Relaxed) {
                return Err("当前已有扫描任务正在运行，请先等待完成或点击停止".to_string());
            }
        }

        let job = Arc::new(ActiveJob {
            cancel: Arc::new(AtomicBool::new(false)),
            target_path: normalized.clone(),
            mode,
            started_at: Instant::now(),
            scanned_dirs: Arc::new(AtomicU64::new(0)),
            scanned_files: Arc::new(AtomicU64::new(0)),
            scanned_bytes: Arc::new(AtomicU64::new(0)),
            skipped_dirs: Arc::new(AtomicU64::new(0)),
            current_dir: Arc::new(RwLock::new(normalized.clone())),
            running: Arc::new(AtomicBool::new(true)),
            cancelled: Arc::new(AtomicBool::new(false)),
            error: Arc::new(RwLock::new(None)),
        });

        *self.active.write() = Some(Arc::clone(&job));
        let trees_ref = Arc::clone(&self.trees);
        let job_bg = Arc::clone(&job);

        std::thread::Builder::new()
            .name("tracer-scan-coordinator".to_string())
            .spawn(move || {
                run_scan_job(job_bg, trees_ref);
            })
            .map_err(|e| format!("无法启动扫描线程: {}", e))?;

        Ok(self.progress())
    }

    pub fn cancel_scan(&self) {
        if let Some(job) = self.active.read().as_ref() {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn progress(&self) -> ScanProgress {
        if let Some(job) = self.active.read().as_ref() {
            let running = job.running.load(Ordering::Relaxed);
            let cancelled = job.cancelled.load(Ordering::Relaxed);
            ScanProgress {
                running,
                target_path: job.target_path.clone(),
                mode: job.mode,
                io_priority_label: match job.mode {
                    ScanMode::Eco => "后台极低 I/O 优先级（2 线程柔和限速）".to_string(),
                    ScanMode::Fast => "后台低 I/O 优先级（4 线程加速）".to_string(),
                },
                scanned_dirs: job.scanned_dirs.load(Ordering::Relaxed),
                scanned_files: job.scanned_files.load(Ordering::Relaxed),
                scanned_bytes: job.scanned_bytes.load(Ordering::Relaxed),
                skipped_dirs: job.skipped_dirs.load(Ordering::Relaxed),
                elapsed_ms: job.started_at.elapsed().as_millis() as u64,
                current_dir: job.current_dir.read().clone(),
                finished: !running && !cancelled && job.error.read().is_none(),
                cancelled,
                error: job.error.read().clone(),
            }
        } else {
            ScanProgress {
                running: false,
                target_path: String::new(),
                mode: ScanMode::Eco,
                io_priority_label: "待命（按需触发，绝不后台偷跑扫盘）".to_string(),
                scanned_dirs: 0,
                scanned_files: 0,
                scanned_bytes: 0,
                skipped_dirs: 0,
                elapsed_ms: 0,
                current_dir: String::new(),
                finished: false,
                cancelled: false,
                error: None,
            }
        }
    }

    pub fn list_summaries(&self) -> Vec<ScanSummary> {
        let mut list: Vec<ScanSummary> = self
            .trees
            .read()
            .values()
            .map(|t| t.summary.clone())
            .collect();
        list.sort_by(|a, b| a.root_path.cmp(&b.root_path));
        list
    }

    pub fn query_children(
        &self,
        root: &str,
        path: Option<&str>,
        sort: &str,
        search: Option<&str>,
    ) -> Result<FolderChildrenResponse, String> {
        let root_key = normalize_key(root);
        let tree = self
            .trees
            .read()
            .get(&root_key)
            .cloned()
            .ok_or_else(|| format!("尚未扫描 {}，请先点击扫描按钮", root))?;

        let target_key = path.map(normalize_key).unwrap_or_else(|| root_key.clone());
        let node_id = *tree
            .path_to_id
            .get(&target_key)
            .ok_or_else(|| format!("在扫描结果中未找到目录: {}", path.unwrap_or(root)))?;

        let current = &tree.nodes[node_id];
        let parent_path = current.parent_id.map(|pid| tree.nodes[pid].path.clone());
        let denom = current.total_size_bytes.max(1);

        let search_lower = search
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());

        let mut children: Vec<FolderRowDto> = current
            .children
            .iter()
            .map(|&cid| &tree.nodes[cid])
            .filter(|n| {
                if let Some(ref q) = search_lower {
                    n.name.to_lowercase().contains(q)
                        || n.path.to_lowercase().contains(q)
                        || analyze_folder_path(&n.path)
                            .map(|i| i.label.to_lowercase().contains(q))
                            .unwrap_or(false)
                } else {
                    true
                }
            })
            .map(|n| node_to_dto(n, denom))
            .collect();

        sort_rows(&mut children, sort);

        // 生成面包屑导航
        let mut breadcrumbs = Vec::new();
        let mut cur = Some(node_id);
        while let Some(id) = cur {
            let n = &tree.nodes[id];
            breadcrumbs.push(BreadcrumbItem {
                name: n.name.clone(),
                path: n.path.clone(),
            });
            cur = n.parent_id;
        }
        breadcrumbs.reverse();

        let root_total = tree.nodes[0].total_size_bytes.max(1);
        Ok(FolderChildrenResponse {
            root_path: tree.summary.root_path.clone(),
            current_path: current.path.clone(),
            parent_path,
            breadcrumbs,
            current_info: node_to_dto(current, root_total),
            children,
        })
    }

    /// 跨层级直达发现：不用层层点开目录，直接定位全盘最近新增/暴涨/最新创建/可安全清理的文件夹
    pub fn discover(
        &self,
        root: &str,
        mode: &str,
        limit: usize,
        search: Option<&str>,
    ) -> Result<Vec<FolderRowDto>, String> {
        let root_key = normalize_key(root);
        let tree = self
            .trees
            .read()
            .get(&root_key)
            .cloned()
            .ok_or_else(|| format!("尚未扫描 {}，请先点击扫描按钮", root))?;

        let root_total = tree.nodes[0].total_size_bytes.max(1);
        let search_lower = search
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());

        let mut rows: Vec<FolderRowDto> = Vec::new();

        for node in tree.nodes.iter().skip(1) {
            if let Some(ref q) = search_lower {
                let insight_hit = analyze_folder_path(&node.path)
                    .map(|i| i.label.to_lowercase().contains(q))
                    .unwrap_or(false);
                if !node.name.to_lowercase().contains(q)
                    && !node.path.to_lowercase().contains(q)
                    && !insight_hit
                {
                    continue;
                }
            }

            let include = match mode {
                "added_24h" => node.direct_added_24h_bytes > 0,
                "added_7d" => node.direct_added_7d_bytes > 0,
                "newest_folders" => node.created_ts > 0 && node.total_size_bytes > 0,
                "safe_clean" => {
                    node.total_size_bytes >= 1024 * 1024
                        && analyze_folder_path(&node.path)
                            .map(|i| i.safety == "safe")
                            .unwrap_or(false)
                }
                "largest_leaf" => node.direct_size_bytes >= 5 * 1024 * 1024,
                _ => node.total_size_bytes > 0,
            };

            if include {
                rows.push(node_to_dto(node, root_total));
            }
        }

        match mode {
            "added_24h" => rows.sort_by(|a, b| {
                b.direct_added_24h_bytes
                    .cmp(&a.direct_added_24h_bytes)
                    .then_with(|| b.latest_added_ts.cmp(&a.latest_added_ts))
            }),
            "added_7d" => rows.sort_by(|a, b| {
                b.direct_added_7d_bytes
                    .cmp(&a.direct_added_7d_bytes)
                    .then_with(|| b.latest_added_ts.cmp(&a.latest_added_ts))
            }),
            "newest_folders" => rows.sort_by(|a, b| {
                b.created_ts
                    .cmp(&a.created_ts)
                    .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
            }),
            "safe_clean" => rows.sort_by(|a, b| b.total_size_bytes.cmp(&a.total_size_bytes)),
            "largest_leaf" => rows.sort_by(|a, b| b.direct_size_bytes.cmp(&a.direct_size_bytes)),
            _ => rows.sort_by(|a, b| b.total_size_bytes.cmp(&a.total_size_bytes)),
        }

        rows.truncate(limit.clamp(10, 300));
        Ok(rows)
    }
}

struct WorkQueueState {
    queue: VecDeque<usize>,
    active_workers: usize,
    finished: bool,
}

fn run_scan_job(job: Arc<ActiveJob>, trees: Arc<RwLock<HashMap<String, Arc<ScanTree>>>>) {
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cutoff_24h = now_ts - SECS_24H;
    let cutoff_7d = now_ts - SECS_7D;
    let cutoff_30d = now_ts - SECS_30D;

    let root_path = job.target_path.clone();
    let root_meta = std::fs::symlink_metadata(&root_path).ok();
    let root_created = root_meta
        .as_ref()
        .and_then(|m| m.created().ok())
        .map(systime_to_unix)
        .unwrap_or(0);
    let root_modified = root_meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .map(systime_to_unix)
        .unwrap_or(0);

    let root_name = folder_display_name(&root_path);
    let root_node = FolderNode {
        id: 0,
        parent_id: None,
        depth: 0,
        path: root_path.clone(),
        name: root_name,
        children: Vec::new(),
        direct_size_bytes: 0,
        direct_file_count: 0,
        direct_added_24h_bytes: 0,
        direct_added_7d_bytes: 0,
        direct_added_30d_bytes: 0,
        total_size_bytes: 0,
        total_file_count: 0,
        total_dir_count: 0,
        added_24h_bytes: 0,
        added_7d_bytes: 0,
        added_30d_bytes: 0,
        created_ts: root_created,
        latest_added_ts: root_created,
        latest_modified_ts: root_modified,
    };

    let nodes = Arc::new(Mutex::new(vec![root_node]));
    let work = Arc::new((
        Mutex::new(WorkQueueState {
            queue: VecDeque::from([0usize]),
            active_workers: 0,
            finished: false,
        }),
        Condvar::new(),
    ));

    let worker_count = match job.mode {
        ScanMode::Eco => 2,
        ScanMode::Fast => 4,
    };
    let eco_mode = job.mode == ScanMode::Eco;

    let mut handles = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let nodes = Arc::clone(&nodes);
        let work = Arc::clone(&work);
        let job = Arc::clone(&job);

        let handle = std::thread::Builder::new()
            .name(format!("tracer-scanner-{}", idx))
            .spawn(move || {
                // 核心护盘保障：设置 Windows 原生后台 I/O 优先级，绝不抢占游戏或前台软件磁盘带宽
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN as i32);
                }

                let mut local_dirs_since_yield: u32 = 0;

                loop {
                    if job.cancel.load(Ordering::Relaxed) {
                        let (lock, cvar) = &*work;
                        let mut st = lock.lock().unwrap();
                        st.finished = true;
                        cvar.notify_all();
                        break;
                    }

                    let next_id = {
                        let (lock, cvar) = &*work;
                        let mut st = lock.lock().unwrap();
                        loop {
                            if job.cancel.load(Ordering::Relaxed) || st.finished {
                                break None;
                            }
                            if let Some(id) = st.queue.pop_front() {
                                st.active_workers += 1;
                                break Some(id);
                            }
                            if st.active_workers == 0 {
                                st.finished = true;
                                cvar.notify_all();
                                break None;
                            }
                            st = cvar.wait(st).unwrap();
                        }
                    };

                    let Some(dir_id) = next_id else {
                        break;
                    };

                    let (dir_path, depth) = {
                        let guard = nodes.lock().unwrap();
                        let n = &guard[dir_id];
                        (n.path.clone(), n.depth)
                    };

                    let dirs_now = job.scanned_dirs.fetch_add(1, Ordering::Relaxed) + 1;
                    if dirs_now % 32 == 1 {
                        *job.current_dir.write() = dir_path.clone();
                    }

                    // 柔和模式：每扫 25 个目录主动让步 250 微秒，保持 SSD/HDD 低温静音零卡顿
                    if eco_mode {
                        local_dirs_since_yield += 1;
                        if local_dirs_since_yield >= 25 {
                            local_dirs_since_yield = 0;
                            std::thread::sleep(Duration::from_micros(250));
                        }
                    }

                    let mut direct_size: u64 = 0;
                    let mut direct_files: u64 = 0;
                    let mut direct_24h: u64 = 0;
                    let mut direct_7d: u64 = 0;
                    let mut direct_30d: u64 = 0;
                    let mut latest_added: i64 = 0;
                    let mut latest_modified: i64 = 0;
                    let mut discovered_subdirs: Vec<(String, String, i64, i64)> = Vec::new();

                    match std::fs::read_dir(&dir_path) {
                        Ok(entries) => {
                            for entry_res in entries {
                                if job.cancel.load(Ordering::Relaxed) {
                                    break;
                                }
                                let Ok(entry) = entry_res else {
                                    continue;
                                };
                                // Windows 下 entry.metadata() 直接复用 FindNextFileW 结构体，不打开文件、零读内容、不触发云盘回源！
                                let Ok(meta) = entry.metadata() else {
                                    continue;
                                };

                                let attrs = meta.file_attributes();
                                let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                                let c_ts = meta.created().ok().map(systime_to_unix).unwrap_or(0);
                                let m_ts = meta.modified().ok().map(systime_to_unix).unwrap_or(0);

                                if meta.is_dir() {
                                    // 跳过符号链接/目录联接点，彻底杜绝死循环或跨盘重复计数
                                    if is_reparse {
                                        continue;
                                    }
                                    let child_path = entry.path().to_string_lossy().to_string();
                                    let child_name = entry.file_name().to_string_lossy().to_string();
                                    if should_skip_special_dir(&child_name) {
                                        continue;
                                    }
                                    discovered_subdirs.push((child_path, child_name, c_ts, m_ts));
                                } else {
                                    let fsize = meta.len();
                                    direct_size = direct_size.saturating_add(fsize);
                                    direct_files += 1;

                                    let effective_added_ts = if c_ts > 0 { c_ts } else { m_ts };
                                    if effective_added_ts > latest_added {
                                        latest_added = effective_added_ts;
                                    }
                                    if m_ts > latest_modified {
                                        latest_modified = m_ts;
                                    }

                                    // 同时考虑新建文件或近段时间写入更新的文件
                                    let recent_ts = effective_added_ts.max(m_ts);
                                    if recent_ts >= cutoff_24h {
                                        direct_24h = direct_24h.saturating_add(fsize);
                                    }
                                    if recent_ts >= cutoff_7d {
                                        direct_7d = direct_7d.saturating_add(fsize);
                                    }
                                    if recent_ts >= cutoff_30d {
                                        direct_30d = direct_30d.saturating_add(fsize);
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            job.skipped_dirs.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    if direct_files > 0 {
                        job.scanned_files.fetch_add(direct_files, Ordering::Relaxed);
                        job.scanned_bytes.fetch_add(direct_size, Ordering::Relaxed);
                    }

                    let mut new_child_ids = Vec::with_capacity(discovered_subdirs.len());
                    {
                        let mut guard = nodes.lock().unwrap();
                        for (cpath, cname, c_ts, m_ts) in discovered_subdirs {
                            let cid = guard.len();
                            guard.push(FolderNode {
                                id: cid,
                                parent_id: Some(dir_id),
                                depth: depth.saturating_add(1),
                                path: cpath,
                                name: cname,
                                children: Vec::new(),
                                direct_size_bytes: 0,
                                direct_file_count: 0,
                                direct_added_24h_bytes: 0,
                                direct_added_7d_bytes: 0,
                                direct_added_30d_bytes: 0,
                                total_size_bytes: 0,
                                total_file_count: 0,
                                total_dir_count: 0,
                                added_24h_bytes: 0,
                                added_7d_bytes: 0,
                                added_30d_bytes: 0,
                                created_ts: c_ts,
                                latest_added_ts: c_ts,
                                latest_modified_ts: m_ts,
                            });
                            new_child_ids.push(cid);
                        }
                        let cur = &mut guard[dir_id];
                        cur.direct_size_bytes = direct_size;
                        cur.direct_file_count = direct_files;
                        cur.direct_added_24h_bytes = direct_24h;
                        cur.direct_added_7d_bytes = direct_7d;
                        cur.direct_added_30d_bytes = direct_30d;
                        if latest_added > cur.latest_added_ts {
                            cur.latest_added_ts = latest_added;
                        }
                        if latest_modified > cur.latest_modified_ts {
                            cur.latest_modified_ts = latest_modified;
                        }
                        cur.children = new_child_ids.clone();
                    }

                    {
                        let (lock, cvar) = &*work;
                        let mut st = lock.lock().unwrap();
                        for cid in new_child_ids {
                            st.queue.push_back(cid);
                        }
                        st.active_workers -= 1;
                        if st.queue.is_empty() && st.active_workers == 0 {
                            st.finished = true;
                        }
                        cvar.notify_all();
                    }
                }

                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END as i32);
                }
            })
            .expect("spawn scanner worker");
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }

    if job.cancel.load(Ordering::Relaxed) {
        job.cancelled.store(true, Ordering::Relaxed);
        job.running.store(false, Ordering::Relaxed);
        return;
    }

    // 自底向上 O(N) 一次聚合全部目录大小与时间维度
    let mut final_nodes = match Arc::try_unwrap(nodes) {
        Ok(m) => m.into_inner().unwrap(),
        Err(arc) => arc.lock().unwrap().clone(),
    };

    for n in &mut final_nodes {
        n.total_size_bytes = n.direct_size_bytes;
        n.total_file_count = n.direct_file_count;
        n.total_dir_count = n.children.len() as u64;
        n.added_24h_bytes = n.direct_added_24h_bytes;
        n.added_7d_bytes = n.direct_added_7d_bytes;
        n.added_30d_bytes = n.direct_added_30d_bytes;
    }

    let mut order: Vec<usize> = (0..final_nodes.len()).collect();
    order.sort_by(|&a, &b| final_nodes[b].depth.cmp(&final_nodes[a].depth));

    for idx in order {
        let Some(pid) = final_nodes[idx].parent_id else {
            continue;
        };
        let child_size = final_nodes[idx].total_size_bytes;
        let child_files = final_nodes[idx].total_file_count;
        let child_dirs = final_nodes[idx].total_dir_count;
        let child_24h = final_nodes[idx].added_24h_bytes;
        let child_7d = final_nodes[idx].added_7d_bytes;
        let child_30d = final_nodes[idx].added_30d_bytes;
        let child_latest_added = final_nodes[idx].latest_added_ts;
        let child_latest_mod = final_nodes[idx].latest_modified_ts;

        let parent = &mut final_nodes[pid];
        parent.total_size_bytes = parent.total_size_bytes.saturating_add(child_size);
        parent.total_file_count = parent.total_file_count.saturating_add(child_files);
        parent.total_dir_count = parent.total_dir_count.saturating_add(child_dirs);
        parent.added_24h_bytes = parent.added_24h_bytes.saturating_add(child_24h);
        parent.added_7d_bytes = parent.added_7d_bytes.saturating_add(child_7d);
        parent.added_30d_bytes = parent.added_30d_bytes.saturating_add(child_30d);
        if child_latest_added > parent.latest_added_ts {
            parent.latest_added_ts = child_latest_added;
        }
        if child_latest_mod > parent.latest_modified_ts {
            parent.latest_modified_ts = child_latest_mod;
        }
    }

    let mut path_to_id = HashMap::with_capacity(final_nodes.len());
    for n in &final_nodes {
        path_to_id.insert(normalize_key(&n.path), n.id);
    }

    let root = &final_nodes[0];
    let summary = ScanSummary {
        root_path: root_path.clone(),
        completed_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms: job.started_at.elapsed().as_millis() as u64,
        mode: job.mode,
        total_size_bytes: root.total_size_bytes,
        total_files: root.total_file_count,
        total_dirs: final_nodes.len() as u64,
        added_24h_bytes: root.added_24h_bytes,
        added_7d_bytes: root.added_7d_bytes,
        added_30d_bytes: root.added_30d_bytes,
    };

    let tree = Arc::new(ScanTree {
        summary,
        nodes: final_nodes,
        path_to_id,
    });

    trees.write().insert(normalize_key(&root_path), tree);
    job.running.store(false, Ordering::Relaxed);
}

fn node_to_dto(n: &FolderNode, denom: u64) -> FolderRowDto {
    let share = ((n.total_size_bytes as f64 / denom.max(1) as f64) * 10000.0).round() / 100.0;
    FolderRowDto {
        path: n.path.clone(),
        name: n.name.clone(),
        depth: n.depth,
        total_size_bytes: n.total_size_bytes,
        direct_size_bytes: n.direct_size_bytes,
        share_percent: share.min(100.0),
        file_count: n.total_file_count,
        dir_count: n.total_dir_count,
        created_ts: n.created_ts,
        created_at: format_unix_ts(n.created_ts),
        latest_added_ts: n.latest_added_ts,
        latest_added_at: format_unix_ts(n.latest_added_ts),
        latest_modified_at: format_unix_ts(n.latest_modified_ts),
        added_24h_bytes: n.added_24h_bytes,
        added_7d_bytes: n.added_7d_bytes,
        added_30d_bytes: n.added_30d_bytes,
        direct_added_24h_bytes: n.direct_added_24h_bytes,
        direct_added_7d_bytes: n.direct_added_7d_bytes,
        insight: analyze_folder_path(&n.path),
    }
}

fn sort_rows(rows: &mut [FolderRowDto], sort: &str) {
    match sort {
        "added_24h" => rows.sort_by(|a, b| {
            b.added_24h_bytes
                .cmp(&a.added_24h_bytes)
                .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
        }),
        "added_7d" => rows.sort_by(|a, b| {
            b.added_7d_bytes
                .cmp(&a.added_7d_bytes)
                .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
        }),
        "latest_added" => rows.sort_by(|a, b| {
            b.latest_added_ts
                .cmp(&a.latest_added_ts)
                .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
        }),
        "created_at" => rows.sort_by(|a, b| {
            b.created_ts
                .cmp(&a.created_ts)
                .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
        }),
        "name" => rows.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
        _ => rows.sort_by(|a, b| b.total_size_bytes.cmp(&a.total_size_bytes)),
    }
}

fn should_skip_special_dir(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == "system volume information" || lower == "$recycle.bin" || lower == "$winreagent"
}

fn systime_to_unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_unix_ts(ts: i64) -> String {
    if ts <= 0 {
        return "-".to_string();
    }
    match Local.timestamp_opt(ts, 0).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => {
            let utc: DateTime<chrono::Utc> =
                DateTime::from_timestamp(ts, 0).unwrap_or_default();
            utc.format("%Y-%m-%d %H:%M:%S").to_string()
        }
    }
}

fn normalize_scan_path(path: &str) -> String {
    let trimmed = path.trim().replace('/', "\\");
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{}\\", trimmed.to_uppercase())
    } else if trimmed.len() == 3 && trimmed.ends_with(":\\") {
        trimmed.to_uppercase()
    } else {
        trimmed.trim_end_matches('\\').to_string()
    }
}

fn normalize_key(path: &str) -> String {
    normalize_scan_path(path).to_lowercase()
}

fn folder_display_name(path: &str) -> String {
    if path.len() == 3 && path.ends_with(":\\") {
        path[..2].to_string()
    } else {
        PathBuf::from(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.to_string())
    }
}
