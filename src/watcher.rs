use crate::rules::{FolderInsight, analyze_folder_path};
use chrono::Local;
use notify::event::{CreateKind, ModifyKind, RemoveKind};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_TIMELINE_EVENTS: usize = 400;
const MAX_HOTSPOTS: usize = 200;
const MAX_FILE_SIZE_CACHE: usize = 30_000;
/// 每秒最多主动 stat 的文件路径数，彻底杜绝游戏解压/大量小文件时的 I/O 风暴
const MAX_STATS_PER_FLUSH: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventAction {
    NewFolder,
    SpaceSurge,
    NewFile,
    FileGrowth,
    FileRemoved,
    FolderUpdated,
}

impl EventAction {
    pub fn display(self, is_en: bool) -> &'static str {
        match (self, is_en) {
            (EventAction::NewFolder, true) => "New folder",
            (EventAction::NewFolder, false) => "新建文件夹",
            (EventAction::SpaceSurge, true) => "Large write",
            (EventAction::SpaceSurge, false) => "大体积写入",
            (EventAction::NewFile, true) => "New file",
            (EventAction::NewFile, false) => "新增文件",
            (EventAction::FileGrowth, true) => "File growth",
            (EventAction::FileGrowth, false) => "文件增长",
            (EventAction::FileRemoved, true) => "Removed",
            (EventAction::FileRemoved, false) => "文件删除",
            (EventAction::FolderUpdated, true) => "Updated",
            (EventAction::FolderUpdated, false) => "目录更新",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TimelineEvent {
    pub id: u64,
    pub timestamp: String,      // YYYY-MM-DD HH:MM:SS
    pub time_short: String,     // HH:MM:SS
    pub drive: String,          // e.g. "C:"
    pub folder_path: String,
    pub action: EventAction,
    pub delta_bytes: i64,       // 正数=新增占用，负数=释放空间
    pub file_count: u32,
    pub sample_name: String,
    pub insight: Option<FolderInsight>,
}

#[derive(Debug, Clone)]
pub struct FolderHotspot {
    pub drive: String,
    pub folder_path: String,
    pub first_seen_at: String,
    pub last_event_at: String,
    pub net_delta_bytes: i64,
    pub added_bytes: u64,
    pub event_count: u64,
    pub last_sample: String,
    pub insight: Option<FolderInsight>,
}

#[derive(Debug, Clone)]
pub struct WatcherStats {
    pub paused: bool,
    pub watched_drives: Vec<String>,
    pub events_received: u64,
    pub events_filtered: u64,
    pub events_throttled: u64,
    pub cached_files: usize,
    pub disk_bytes_written: u64, // 永远为 0：纯内存运行，不落盘写日志
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    CreateDir,
    CreateFile,
    ModifyFile,
    Remove,
}

struct PendingEntry {
    kind: PendingKind,
}

struct SharedState {
    paused: AtomicBool,
    events_received: AtomicU64,
    events_filtered: AtomicU64,
    events_throttled: AtomicU64,
    next_event_id: AtomicU64,
    /// 聚合缓冲：先在内存中去重合并，再定时批量温柔处理，绝不瞬时风暴
    pending: Mutex<HashMap<PathBuf, PendingEntry>>,
    /// 仅记录监听期间观测过的文件大小（用于计算增长增量，有上限防止占内存）
    file_sizes: Mutex<HashMap<PathBuf, u64>>,
    timeline: RwLock<VecDeque<TimelineEvent>>,
    hotspots: RwLock<HashMap<String, FolderHotspot>>,
    watched_drives: RwLock<HashSet<String>>,
}

pub struct LiveWatcher {
    state: Arc<SharedState>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl LiveWatcher {
    pub fn new(initial_drives: &[String]) -> Self {
        let state = Arc::new(SharedState {
            paused: AtomicBool::new(false),
            events_received: AtomicU64::new(0),
            events_filtered: AtomicU64::new(0),
            events_throttled: AtomicU64::new(0),
            next_event_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            file_sizes: Mutex::new(HashMap::new()),
            timeline: RwLock::new(VecDeque::with_capacity(MAX_TIMELINE_EVENTS)),
            hotspots: RwLock::new(HashMap::new()),
            watched_drives: RwLock::new(HashSet::new()),
        });

        let cb_state = Arc::clone(&state);
        let watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                if cb_state.paused.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(event) = res {
                    handle_raw_event(&cb_state, event);
                }
            },
            Config::default(),
        )
        .ok();

        let live = Self {
            state: Arc::clone(&state),
            watcher: Mutex::new(watcher),
        };

        // 默认开启传入盘符的事件驱动监听（纯内核通知，无轮询、无扫盘）
        for drive in initial_drives {
            let _ = live.set_drive_watched(drive, true);
        }

        // 启动温和聚合线程：每 1.2 秒批量聚合一次内存中的变更事件
        let flush_state = Arc::clone(&state);
        std::thread::Builder::new()
            .name("tracer-event-aggregator".to_string())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(1200));
                    if flush_state.paused.load(Ordering::Relaxed) {
                        flush_state.pending.lock().clear();
                        continue;
                    }
                    flush_pending(&flush_state);
                }
            })
            .ok();

        live
    }

    pub fn set_paused(&self, paused: bool) {
        self.state.paused.store(paused, Ordering::Relaxed);
        if paused {
            self.state.pending.lock().clear();
        }
    }

    pub fn set_drive_watched(&self, drive_root: &str, enable: bool) -> Result<(), String> {
        let normalized = normalize_drive_root(drive_root);
        let mut guard = self.watcher.lock();
        let watcher = guard
            .as_mut()
            .ok_or_else(|| "实时文件监听子系统不可用".to_string())?;

        let mut set = self.state.watched_drives.write();
        if enable {
            if set.contains(&normalized) {
                return Ok(());
            }
            watcher
                .watch(Path::new(&normalized), RecursiveMode::Recursive)
                .map_err(|e| format!("无法监听 {}: {}", normalized, e))?;
            set.insert(normalized);
        } else {
            if !set.contains(&normalized) {
                return Ok(());
            }
            let _ = watcher.unwatch(Path::new(&normalized));
            set.remove(&normalized);
        }
        Ok(())
    }

    pub fn clear_history(&self) {
        self.state.timeline.write().clear();
        self.state.hotspots.write().clear();
        self.state.file_sizes.lock().clear();
    }

    pub fn stats(&self) -> WatcherStats {
        let mut drives: Vec<String> = self
            .state
            .watched_drives
            .read()
            .iter()
            .cloned()
            .collect();
        drives.sort();
        WatcherStats {
            paused: self.state.paused.load(Ordering::Relaxed),
            watched_drives: drives,
            events_received: self.state.events_received.load(Ordering::Relaxed),
            events_filtered: self.state.events_filtered.load(Ordering::Relaxed),
            events_throttled: self.state.events_throttled.load(Ordering::Relaxed),
            cached_files: self.state.file_sizes.lock().len(),
            disk_bytes_written: 0,
        }
    }

    pub fn timeline(&self, limit: usize) -> Vec<TimelineEvent> {
        self.state
            .timeline
            .read()
            .iter()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn hotspots(&self, limit: usize) -> Vec<FolderHotspot> {
        let mut list: Vec<FolderHotspot> =
            self.state.hotspots.read().values().cloned().collect();
        list.sort_by(|a, b| {
            b.added_bytes
                .cmp(&a.added_bytes)
                .then_with(|| b.event_count.cmp(&a.event_count))
        });
        list.truncate(limit);
        list
    }
}

fn handle_raw_event(state: &SharedState, event: Event) {
    let kind = match event.kind {
        EventKind::Create(CreateKind::Folder) => PendingKind::CreateDir,
        EventKind::Create(_) => PendingKind::CreateFile,
        EventKind::Modify(ModifyKind::Data(_))
        | EventKind::Modify(ModifyKind::Any)
        | EventKind::Modify(ModifyKind::Name(_)) => PendingKind::ModifyFile,
        EventKind::Remove(RemoveKind::File)
        | EventKind::Remove(RemoveKind::Folder)
        | EventKind::Remove(RemoveKind::Any) => PendingKind::Remove,
        // 忽略纯读取/访问时间变化/属性微调事件，避免零意义开销
        _ => return,
    };

    let mut pending = state.pending.lock();
    for path in event.paths {
        state.events_received.fetch_add(1, Ordering::Relaxed);
        if is_noisy_system_path(&path) {
            state.events_filtered.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // 限制内存 pending 队列上限，防止极端解压风暴撑爆内存
        if pending.len() >= 4000 && !pending.contains_key(&path) {
            state.events_throttled.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        pending
            .entry(path)
            .and_modify(|e| {
                // 新建目录/文件优先级高于后续修改事件
                if matches!(kind, PendingKind::CreateDir | PendingKind::CreateFile | PendingKind::Remove) {
                    e.kind = kind;
                }
            })
            .or_insert(PendingEntry { kind });
    }
}

struct FolderBatch {
    drive: String,
    folder_path: String,
    delta_bytes: i64,
    added_bytes: u64,
    file_count: u32,
    has_new_dir: bool,
    has_new_file: bool,
    has_remove: bool,
    sample_name: String,
}

fn flush_pending(state: &SharedState) {
    let drained: Vec<(PathBuf, PendingEntry)> = {
        let mut pending = state.pending.lock();
        if pending.is_empty() {
            return;
        }
        pending.drain().collect()
    };

    let started = Instant::now();
    let mut stats_done = 0usize;
    let mut batches: HashMap<String, FolderBatch> = HashMap::new();
    let mut file_sizes = state.file_sizes.lock();

    if file_sizes.len() > MAX_FILE_SIZE_CACHE {
        // 简单温和清理一半旧缓存，防止常驻内存增长
        let keys: Vec<PathBuf> = file_sizes
            .keys()
            .take(MAX_FILE_SIZE_CACHE / 2)
            .cloned()
            .collect();
        for k in keys {
            file_sizes.remove(&k);
        }
    }

    for (path, entry) in drained {
        // 如果本批 stat 已达保护阈值或超过 40ms，停止主动 stat，仅统计事件计数，绝不卡盘
        let allow_stat = stats_done < MAX_STATS_PER_FLUSH && started.elapsed() < Duration::from_millis(40);

        let (folder_path, sample_name, delta_bytes, is_dir_created) = match entry.kind {
            PendingKind::Remove => {
                let prev = file_sizes.remove(&path).unwrap_or(0);
                let parent = parent_dir_string(&path);
                let name = file_name_string(&path);
                (parent, name, -(prev as i64), false)
            }
            PendingKind::CreateDir => {
                let folder = path.to_string_lossy().to_string();
                let name = file_name_string(&path);
                (folder, name, 0, true)
            }
            PendingKind::CreateFile | PendingKind::ModifyFile => {
                if !allow_stat {
                    state.events_throttled.fetch_add(1, Ordering::Relaxed);
                    let parent = parent_dir_string(&path);
                    let name = file_name_string(&path);
                    (parent, name, 0, false)
                } else {
                    stats_done += 1;
                    match std::fs::symlink_metadata(&path) {
                        Ok(meta) => {
                            if meta.is_dir() {
                                if entry.kind == PendingKind::CreateFile {
                                    (
                                        path.to_string_lossy().to_string(),
                                        file_name_string(&path),
                                        0,
                                        true,
                                    )
                                } else {
                                    // 目录本身 mtime 变更忽略，避免重复统计
                                    continue;
                                }
                            } else {
                                let new_size = meta.len();
                                let prev = file_sizes.insert(path.clone(), new_size);
                                let delta = match (entry.kind, prev) {
                                    (PendingKind::CreateFile, None) => new_size as i64,
                                    (_, Some(old)) => new_size as i64 - old as i64,
                                    (PendingKind::ModifyFile, None) => {
                                        // 首次看到已有大文件被修改：若文件刚创建(<=30秒内)才按全量计入，否则只建基线不虚报
                                        let is_fresh = meta
                                            .created()
                                            .ok()
                                            .and_then(|c| c.elapsed().ok())
                                            .map(|d| d < Duration::from_secs(30))
                                            .unwrap_or(false);
                                        if is_fresh { new_size as i64 } else { 0 }
                                    }
                                    (_, None) => 0,
                                };
                                (parent_dir_string(&path), file_name_string(&path), delta, false)
                            }
                        }
                        Err(_) => continue,
                    }
                }
            }
        };

        if folder_path.is_empty() {
            continue;
        }
        // 过滤无实质体积变化且非新建目录的纯触碰噪音
        if delta_bytes == 0 && !is_dir_created && entry.kind == PendingKind::ModifyFile {
            continue;
        }

        let drive = extract_drive(&folder_path);
        let batch = batches
            .entry(folder_path.clone())
            .or_insert_with(|| FolderBatch {
                drive,
                folder_path: folder_path.clone(),
                delta_bytes: 0,
                added_bytes: 0,
                file_count: 0,
                has_new_dir: false,
                has_new_file: false,
                has_remove: false,
                sample_name: sample_name.clone(),
            });

        batch.delta_bytes += delta_bytes;
        if delta_bytes > 0 {
            batch.added_bytes += delta_bytes as u64;
        }
        batch.file_count = batch.file_count.saturating_add(1);
        if is_dir_created {
            batch.has_new_dir = true;
        } else if entry.kind == PendingKind::CreateFile {
            batch.has_new_file = true;
        } else if entry.kind == PendingKind::Remove {
            batch.has_remove = true;
        }
        if batch.sample_name.is_empty() {
            batch.sample_name = sample_name;
        }
    }

    drop(file_sizes);

    if batches.is_empty() {
        return;
    }

    let now = Local::now();
    let timestamp = now.format("%Y-%m-%d %H:%M:%S").to_string();
    let time_short = now.format("%H:%M:%S").to_string();

    let mut timeline = state.timeline.write();
    let mut hotspots = state.hotspots.write();

    for (_, batch) in batches {
        let action = if batch.has_new_dir && batch.delta_bytes == 0 {
            EventAction::NewFolder
        } else if batch.delta_bytes >= 10 * 1024 * 1024 {
            EventAction::SpaceSurge
        } else if batch.has_new_file {
            EventAction::NewFile
        } else if batch.delta_bytes > 0 {
            EventAction::FileGrowth
        } else if batch.has_remove || batch.delta_bytes < 0 {
            EventAction::FileRemoved
        } else {
            EventAction::FolderUpdated
        };

        let insight = analyze_folder_path(&batch.folder_path);
        let id = state.next_event_id.fetch_add(1, Ordering::Relaxed);

        if timeline.len() >= MAX_TIMELINE_EVENTS {
            timeline.pop_back();
        }
        timeline.push_front(TimelineEvent {
            id,
            timestamp: timestamp.clone(),
            time_short: time_short.clone(),
            drive: batch.drive.clone(),
            folder_path: batch.folder_path.clone(),
            action,
            delta_bytes: batch.delta_bytes,
            file_count: batch.file_count,
            sample_name: batch.sample_name.clone(),
            insight: insight.clone(),
        });

        // 维护会话期“暴涨目录排行榜”
        if batch.added_bytes > 0 || batch.has_new_dir {
            if hotspots.len() >= MAX_HOTSPOTS && !hotspots.contains_key(&batch.folder_path) {
                // 淘汰新增最小的条目
                if let Some(min_key) = hotspots
                    .iter()
                    .min_by_key(|(_, h)| h.added_bytes)
                    .map(|(k, _)| k.clone())
                {
                    hotspots.remove(&min_key);
                }
            }
            hotspots
                .entry(batch.folder_path.clone())
                .and_modify(|h| {
                    h.last_event_at = timestamp.clone();
                    h.net_delta_bytes += batch.delta_bytes;
                    h.added_bytes = h.added_bytes.saturating_add(batch.added_bytes);
                    h.event_count = h.event_count.saturating_add(batch.file_count as u64);
                    if !batch.sample_name.is_empty() {
                        h.last_sample = batch.sample_name.clone();
                    }
                })
                .or_insert_with(|| FolderHotspot {
                    drive: batch.drive,
                    folder_path: batch.folder_path,
                    first_seen_at: timestamp.clone(),
                    last_event_at: timestamp.clone(),
                    net_delta_bytes: batch.delta_bytes,
                    added_bytes: batch.added_bytes,
                    event_count: batch.file_count as u64,
                    last_sample: batch.sample_name,
                    insight,
                });
        }
    }
}

fn is_noisy_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_lowercase();
    s.contains("\\system volume information\\")
        || s.contains("\\$recycle.bin\\")
        || s.contains("\\windows\\prefetch\\")
        || s.contains("\\windows\\serviceprofiles\\")
        || s.contains("\\windows\\logs\\")
        || s.contains("\\windows\\system32\\winevt\\")
        || s.contains("\\windows\\system32\\config\\")
        || s.contains("\\programdata\\microsoft\\windows defender\\")
        || s.ends_with("\\pagefile.sys")
        || s.ends_with("\\hiberfil.sys")
        || s.ends_with("\\swapfile.sys")
        || s.ends_with(".tmp")
}

fn parent_dir_string(path: &Path) -> String {
    path.parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn file_name_string(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn extract_drive(path: &str) -> String {
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        path[..2].to_uppercase()
    } else {
        "Local".to_string()
    }
}

fn normalize_drive_root(drive: &str) -> String {
    let trimmed = drive.trim();
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{}\\", trimmed.to_uppercase())
    } else if trimmed.len() == 3 && trimmed.ends_with(":\\") {
        trimmed.to_uppercase()
    } else {
        trimmed.to_string()
    }
}
